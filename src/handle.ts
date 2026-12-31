// The key-handle contract mirrors the Elixir adapter's {module(), term()}
// callbacks (the protocol's invariant: the private key NEVER enters this library).
//
// The caller supplies an object whose methods reach their own custody (an HSM
// client, a KMS, or an in-process key in tests). Every method may return a
// Promise; the library awaits, so remote custodians are first-class.
//
//   - sign(message) -> Uint8Array(64)          required, every operation
//   - publicKey()    -> Uint8Array(32)         required, every operation
//   - thumbprint()   -> string (RFC 7638 b64)  required (caller-side self-check)
//   - keyIdentity()  -> {keyId, publicKey}     required by anchor + transition:
//                                              kid AND public key as ONE atomic
//                                              snapshot, so a stateful handle
//                                              cannot split them across a
//                                              rotation race
//   - signingIdentity() -> {role, keyId, publicKey}
//                                              required by grant signing: role
//                                              AND kid AND public key as ONE
//                                              atomic snapshot. A holder-role
//                                              handle cannot sign a grant because of
//                                              the issuer-role gate.

import { acceptablePublicKey, torsionFree } from "@bounded-authority-protocol/verifier";

/** A handle's role. Only an `"issuer"` identity can sign a grant (the issuer-role gate).
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/key-custody.md)
 */
export type KeyRole = "issuer" | "holder";

/** A key id and public key returned together by `keyIdentity()`, so a rotating handle cannot split them. Read from own data properties only.
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/key-custody.md)
 */
export interface AtomicKeyIdentity {
  /** A non-empty key identifier, resolved atomically with the public key. */
  readonly keyId: string;
  /** The raw public key in the selected suite’s format: 32-byte Ed25519 or 65-byte uncompressed SEC1 P-256. */
  readonly publicKey: Uint8Array;
}

/** `AtomicKeyIdentity` plus the role, returned together by `signingIdentity()` (grants).
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/key-custody.md)
 */
export interface AtomicSigningIdentity extends AtomicKeyIdentity {
  /** The claimed key role; grant signing requires "issuer". The host selects which issuer identities to trust. */
  readonly role: KeyRole;
}

/**
 * The Ed25519 key-handle contract (contract-majors 1 and 2, and the local-loopback profile). The caller
 * implements it over their own custody (an HSM, a KMS, a WebCrypto key, or an in-process key in tests);
 * the private key never enters this library. Every method may return a Promise.
 *
 * - `sign(message)`: the 64-byte Ed25519 signature over `message` (a copy of the JWS signing input).
 * - `publicKey()`: the 32-byte raw public key; it must be canonical and not small-order.
 * - `thumbprint()`: the RFC 7638 JWK thumbprint, base64url.
 * - `keyIdentity()`: required by the anchor and key-transition signers.
 * - `signingIdentity()`: required by the grant signers, with `role: "issuer"`.
 *
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/key-custody.md)
 */
export interface KeyHandle {
  /** Sign a copy of the standard JWS signing input using caller-owned custody. Return a 64-byte raw Ed25519 signature. */
  sign(message: Uint8Array): Uint8Array | Promise<Uint8Array>;
  /** Return the 32-byte canonical, non-small-order raw Ed25519 public key. */
  publicKey(): Uint8Array | Promise<Uint8Array>;
  /** Return the RFC 7638 OKP JWK thumbprint as unpadded base64url. */
  thumbprint(): string | Promise<string>;
  /** Return a key identifier and public key in one atomic snapshot; required for anchors and key transitions. */
  keyIdentity?(): AtomicKeyIdentity | Promise<AtomicKeyIdentity>;
  /** Return role, key identifier, and public key atomically; grant signing requires the issuer role. */
  signingIdentity?(): AtomicSigningIdentity | Promise<AtomicSigningIdentity>;
}

/**
 * The closed set of signer error codes. No error carries key material, nonce values or report content.
 *
 * @see [Diagnose signing errors](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/errors.md)
 */
export type SignerErrorCode =
  | "invalid_report"
  | "invalid_anchor"
  | "invalid_grant"
  | "invalid_transition"
  | "invalid_key_handle"
  | "signing_failed"
  | "producer_error";

/** Every signer and factory result: check `ok` before reading `value`.
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/key-custody.md)
 */
export type SignerResult<T> = {
  /** True when signing or handle construction succeeded. */
  readonly ok: true;
  /** The signed artifact or constructed handle; available only on success. */
  readonly value: T
} | {
  /** False when the operation failed; no partial artifact is returned. */
  readonly ok: false;
  /** A closed error code without key material or request content. */
  readonly error: SignerErrorCode
};

/** @internal */
export const ok = <T>(value: T): SignerResult<T> => ({ ok: true, value });
/** @internal */
export const err = <T = never>(error: SignerErrorCode): SignerResult<T> => ({ ok: false, error });

// --- resolution: every read of a handle happens inside one try, and what comes back is a COPY ---
//
// A handle is caller code. Any of its methods or getters may throw, return null, return a Proxy, or keep
// a reference to the array it returned and rewrite it later. So each resolver reads the snapshot's
// fields once, inside a try, validates them there, and returns its own fresh object with a private
// copy of the key: a later rewrite of the handle's array cannot change the key the library composes
// with and checks against. Snapshot fields are read from OWN data properties only (ownValue), so an
// inherited or polluted role, key id or key never counts. Any fault is undefined, which the signers map
// to invalid_key_handle.

/** A key check over the library's own copy (width, and for Ed25519 the verifier's acceptability).
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/key-custody.md)
 * @internal
 */
export type KeyCheck = (key: Uint8Array) => boolean;

// Action approvals require the verifier's enrollment rule: canonical on-curve encoding,
// outside the small-order set and in the prime-order subgroup.
/** @internal */
export function ed25519Key(key: Uint8Array, forApproval = false): boolean {
  return forApproval ? torsionFree(key) : acceptablePublicKey(key);
}

/** Copy a handle-supplied typed-array key; return undefined for other values or a failed check. Copying a Proxy may throw; callers catch it. */
function copyKey(value: unknown, check: KeyCheck): Uint8Array | undefined {
  if (!(value instanceof Uint8Array)) return undefined;
  const copy = new Uint8Array(value);
  return check(copy) ? copy : undefined;
}

const isKeyId = (v: unknown): v is string => typeof v === "string" && v.length > 0;

/**
 * An OWN data property's value, or undefined: never an inherited property (a polluted Object.prototype
 * cannot supply a role or a key id) and never a getter's result.
 * @internal
 */
export const ownValue = (object: object, key: string): unknown => Object.getOwnPropertyDescriptor(object, key)?.value;

/** @internal */
export async function resolveKeyWith(read: () => unknown, check: KeyCheck): Promise<Uint8Array | undefined> {
  try {
    return copyKey(await read(), check);
  } catch {
    return undefined;
  }
}

/** @internal */
export async function resolveIdentityWith(read: () => unknown, check: KeyCheck): Promise<AtomicKeyIdentity | undefined> {
  try {
    const snap: unknown = await read();
    if (snap === null || typeof snap !== "object") return undefined;
    const keyId = ownValue(snap, "keyId");
    const publicKey = ownValue(snap, "publicKey");
    if (!isKeyId(keyId)) return undefined;
    const key = copyKey(publicKey, check);
    return key === undefined ? undefined : { keyId, publicKey: key };
  } catch {
    return undefined;
  }
}

/** The issuer-role gate: grants require an issuer-role identity resolved atomically.
 * @internal
 */
export async function resolveIssuerWith(read: () => unknown, check: KeyCheck): Promise<AtomicKeyIdentity | undefined> {
  try {
    const snap: unknown = await read();
    if (snap === null || typeof snap !== "object") return undefined;
    const role = ownValue(snap, "role");
    const keyId = ownValue(snap, "keyId");
    const publicKey = ownValue(snap, "publicKey");
    if (role !== "issuer" || !isKeyId(keyId)) return undefined;
    const key = copyKey(publicKey, check);
    return key === undefined ? undefined : { keyId, publicKey: key };
  } catch {
    return undefined;
  }
}

/** @internal */
export function resolvePublicKey(handle: KeyHandle): Promise<Uint8Array | undefined> {
  return resolveKeyWith(() => handle.publicKey(), ed25519Key);
}

/** @internal */
export function resolveKeyIdentity(handle: KeyHandle): Promise<AtomicKeyIdentity | undefined> {
  return resolveIdentityWith(() => handle.keyIdentity?.(), ed25519Key);
}

/** @internal */
export function resolveIssuerIdentity(handle: KeyHandle): Promise<AtomicKeyIdentity | undefined> {
  return resolveIssuerWith(() => handle.signingIdentity?.(), ed25519Key);
}

// --- events: a listener is caller code too; its exceptions are swallowed, never change a result ---

/** @internal */
export type Phase = "start" | "stop" | "error";

/** @internal */
export function emitter<K extends string>(opts: unknown, kind: K): (phase: Phase) => void {
  return (phase) => {
    try {
      (opts as { onEvent?: (event: { kind: K; phase: Phase }) => void } | undefined)?.onEvent?.({ kind, phase });
    } catch {
      // A throwing listener is ignored: the signing result is the same with or without it.
    }
  };
}

/** @internal */
export function capturePublicIdentity(snapshot: object, check: KeyCheck) {
  const keyVersion = ownValue(snapshot, "keyVersion");
  const keyId = ownValue(snapshot, "keyId");
  const raw = ownValue(snapshot, "publicKey");
  if (typeof keyVersion !== "string" || keyVersion.length === 0 ||
      typeof keyId !== "string" || keyId.length === 0 || !(raw instanceof Uint8Array)) return undefined;
  const publicKey = new Uint8Array(raw);
  return check(publicKey) ? { keyVersion, keyId, publicKey } : undefined;
}

/** @internal */
export function copyCustodySnapshot<T extends { readonly publicKey: Uint8Array }>(key: T): T {
  return Object.freeze({ ...key, publicKey: new Uint8Array(key.publicKey) });
}

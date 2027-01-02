// The contract-major-3 companion signers mirror the
// v1 five-function surface (the local-loopback profile is contract-major-1
// bound and has no v3 form). Same structure as api.ts: validate the input →
// resolve the handle's identity atomically → compose through the v3 producers
// (src/v3.ts, the in-repo producing profile) → sign through the ES256 tail
// (src/es256.ts: sign → low-S normalize → wrong-key verify → assemble).
import { roleAttestationEs256, type Bounds, type Tagged } from "@bounded-authority-protocol/verifier";
import type { AnchorCompact, Envelope, GrantCompact, TransitionCompact } from "./api.js";
import { dataObject, fields } from "./capture.js";
import {
  boundaryAnchorSigningInput,
  grantSigningInput,
  keyTransitionSigningInput,
  proofSigningInput,
  type V3OperationInput,
} from "./v3.js";
import { p256Key, signV3AndAssemble } from "./es256.js";
import {
  emitter,
  err,
  ok,
  ownValue,
  resolveIdentityWith,
  resolveIssuerWith,
  resolveKeyWith,
  type AtomicSigningIdentity,
  type SignerResult,
} from "./handle.js";
import { grantFields } from "./profile-grants.js";
import { captureOptions, profileError, type ProfileSignerResult, type RoleAttestationInput } from "./profile-signing.js";
import { defaultProofId } from "./proof-id.js";
import { projectedCompactFits } from "./sign.js";

/**
 * The ES256 key-handle contract (contract-major 3): the same caller-owned custody as `KeyHandle`, with
 * the suite's widths. `sign()` returns the 64-byte raw `r || s` (a high `s` is fine: the library
 * normalizes it to low-S before emission), `publicKey()` the 65-byte uncompressed SEC1 point
 * (`0x04 || x || y`, on P-256), and `thumbprint()` the RFC 7638 EC thumbprint (base64url). Every method
 * may return a Promise. The private key never enters this library.
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/api-overview.md)
 */
export interface Es256KeyHandle {
  /** Sign a copy of the standard JWS signing input using caller-owned custody. Return 64-byte raw `r || s`; the signer normalizes high-S signatures. */
  sign(message: Uint8Array): Uint8Array | Promise<Uint8Array>; // 64-byte raw r || s
  /** Return the 65-byte uncompressed SEC1 P-256 public key (`0x04 || x || y`). */
  publicKey(): Uint8Array | Promise<Uint8Array>;               // 65 bytes: 0x04 || x || y
  /** Return the RFC 7638 EC JWK thumbprint as unpadded base64url. */
  thumbprint(): string | Promise<string>;                      // RFC 7638 EC, base64url
  /** Return a key identifier and public key in one atomic snapshot; required for anchors and key transitions. */
  keyIdentity?(): {
    /** A non-empty key identifier. */
    keyId: string;
    /** The 65-byte uncompressed SEC1 P-256 public key. */
    publicKey: Uint8Array
  } | Promise<{
    /** A non-empty key identifier. */
    keyId: string;
    /** The 65-byte uncompressed SEC1 P-256 public key. */
    publicKey: Uint8Array
  }>;
  /** Return role, key identifier, and public key atomically; grant signing requires the issuer role. */
  signingIdentity?(): Promise<AtomicSigningIdentity> | AtomicSigningIdentity;
}

/** A telemetry event from a v3 signer, passed to {@link V3SignOpts.onEvent}.
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/api-overview.md)
 */
export interface V3SignerEvent {
  /** The signing operation that emitted this event. */
  readonly kind: "v3_report" | "v3_anchor" | "v3_grant" | "v3_key_transition";
  /** One start event, followed by one stop on success or error on failure. */
  readonly phase: "start" | "stop" | "error";
}

/** Options for the v3 signers: the same fields and defaults as `SignOpts`, with v3 event kinds.
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/api-overview.md)
 */
export interface V3SignOpts {
  /** Size limits passed to the v3 producers and assembler. */
  readonly bounds?: Bounds;
  /** The proof's `iat` in Unix seconds (`signV3Report`). Default: the wall clock. */
  readonly issuedAt?: number;
  /** The proof's `jti` (`signV3Report`). Default: `crypto.randomUUID()`; where that is absent, `producer_error`. */
  readonly proofId?: string;
  /** The anchor timestamp in Unix seconds (`signV3Anchor`). Default: the wall clock. */
  readonly anchoredAt?: number;
  /** Called with a start event and then a stop or error event. A listener that throws is ignored. */
  readonly onEvent?: (event: V3SignerEvent) => void;
}

/**
 * Options for signing a major-3 grant with a required issuer-role attestation.
 * @category Signing options
 */
export interface V3AttestedGrantOptions extends Pick<V3SignOpts, "bounds" | "onEvent"> {
  /** A `bap-role-attestation-es256/1` compact and its trusted P-256 attestor. */
  readonly roleAttestation: RoleAttestationInput;
}

/** The request a v3 holder proof binds (`signV3Report`); the fields mean what they mean in `ReportInput`.
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/api-overview.md)
 */
export interface V3ReportInput {
  /** The signed grant as ASCII compact JWS bytes; included unchanged in the returned envelope. */
  readonly grantCompact: Uint8Array;
  /** The operation name to bind; the resource must match it against a permitted grant operation. */
  readonly operation: string;
  /** RFC 9110 method token, 1 to 32 ASCII bytes (tightenable via method_bytes). Preserved exactly, without case folding. */
  readonly method: string;
  /** Already-normalized HTTPS request URI, at most 8,192 ASCII bytes (tightenable via uri_bytes). Noncanonical input is refused. */
  readonly targetUri: string;
  /** A lowercase RFC 4122 UUID identifying one logical invocation; the host runtime reserves it for single use. */
  readonly invocationId: string;
  /** Typed request arguments whose canonical projection is committed to by the proof digest. */
  readonly castArguments: Tagged;
  /** Optional server-issued nonce to bind into the proof. */
  readonly nonce?: string;
}

/** A v3 boundary anchor (`signV3Anchor`); the fields mean what they mean in `AnchorInput`.
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/api-overview.md)
 */
export interface V3AnchorInput {
  /** A non-empty identifier for this boundary anchor. */
  readonly anchorId: string;
  /** A non-empty identifier for the consumption chain. */
  readonly chainId: string;
  /** The covered chain sequence number, a non-negative integer. */
  readonly sequence: number;
  /** The chain hash at the covered sequence, exactly 32 bytes. */
  readonly chainHash: Uint8Array; // 32 bytes
}

/** A v3 capability grant (`signV3Grant`); the fields mean what they mean in `GrantInput`, with the v2 selector kinds and an EC holder thumbprint.
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/api-overview.md)
 */
export interface V3GrantInput {
  /** The issuer identifier as a StringOrURI, for example https://issuer.example. */
  readonly issuer: string;
  /** A non-empty identifier for the grant. */
  readonly grantId: string;
  /** The intended resource audiences; at least one. */
  readonly audiences: readonly string[];
  /** The issuance time (`iat`) in integer Unix seconds. */
  readonly issuedAt: number;
  /** The start of the grant validity window (`nbf`) in integer Unix seconds. */
  readonly notBefore: number;
  /** The end of the grant validity window (`exp`) in integer Unix seconds; after `notBefore`. */
  readonly expiresAt: number;
  /** The holder’s RFC 7638 EC JWK thumbprint as unpadded base64url. */
  readonly holderThumbprint: string; // RFC 7638 EC thumbprint, base64url
  /** At least one operation and its argument selectors; granting these bounds does not replace host authorization policy. */
  readonly operations: readonly V3OperationInput[];
}

/** A v3 key transition (`signV3KeyTransition`); `nextPublicKey` is a 65-byte uncompressed P-256 point.
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/api-overview.md)
 */
export interface V3TransitionInput {
  /** A non-empty identifier for the key transition. */
  readonly transitionId: string;
  /** A non-empty identifier for the consumption chain. */
  readonly chainId: string;
  /** The next key activation time in integer Unix seconds. */
  readonly effectiveAt: number;
  /** The next key’s non-empty identifier. */
  readonly nextKeyId: string;
  /** The next key’s 65-byte uncompressed SEC1 P-256 point (`0x04 || x || y`). */
  readonly nextPublicKey: Uint8Array; // 65 bytes: 0x04 || x || y
}

const nowSeconds = () => Math.floor(Date.now() / 1000);
const isStr = (v: unknown): v is string => typeof v === "string" && v.length > 0;
const isU8 = (v: unknown, n?: number): v is Uint8Array => v instanceof Uint8Array && (n === undefined || v.length === n);

// --- handle resolvers: the v1 resolvers (one try, a private copy of the key, a fresh snapshot object)
// with the suite's 65-byte uncompressed-SEC1 width -----------------------------------------------

// A handle's P-256 public key must be the 65-byte uncompressed SEC1 point (0x04 || x || y) with x, y < p
// on the curve: refused here, at resolution, before sign() is ever called, matching Ed25519's resolution
// check (handle.ts ed25519Key). es256VerifyStrict re-validates the key at every signature.
type Es256KeyIdentity = { keyId: string; publicKey: Uint8Array };

const resolveEs256PublicKey = (handle: Es256KeyHandle): Promise<Uint8Array | undefined> => resolveKeyWith(() => handle.publicKey(), p256Key);
const resolveEs256KeyIdentity = (handle: Es256KeyHandle): Promise<Es256KeyIdentity | undefined> => resolveIdentityWith(() => handle.keyIdentity?.(), p256Key);
/** The issuer-role gate, ES256 form: grants require an issuer-role identity resolved atomically. */
const resolveEs256IssuerIdentity = (handle: Es256KeyHandle): Promise<Es256KeyIdentity | undefined> => resolveIssuerWith(() => handle.signingIdentity?.(), p256Key);

// --- the four signers --------------------------------------------------------

function validateReport(report: V3ReportInput): SignerResult<V3ReportInput> {
  if (!isU8(report?.grantCompact) || !isStr(report?.operation) || !isStr(report?.method) ||
      !isStr(report?.targetUri) || !isStr(report?.invocationId) || report?.castArguments === undefined) {
    return err("invalid_report");
  }
  if (report.nonce !== undefined && typeof report.nonce !== "string") return err("invalid_report");
  return ok(report);
}

/**
 * Sign a contract-major-3 (ES256) holder proof. The signature is normalized to low-S and verified
 * strictly against the handle's public key before assembly.
 *
 * @returns `{ ok: true, value: { grant, proof } }`, or `invalid_report`, `invalid_key_handle`
 *   (including a public key that is not an uncompressed point on P-256), `producer_error` or `signing_failed`.
 * @category Grant and proof, major 3
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/contract-major-3.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { es256KeyHandle, signV3Grant, signV3Report } from "@bounded-authority-protocol/signer";
 * // WebKit for Linux can transiently refuse key generation; retry only OperationError.
 * async function generatePair(algorithm: Algorithm | EcKeyGenParams, extractable = false): Promise<CryptoKeyPair> {
 *   for (let attempt = 0; attempt < 3; attempt++) {
 *     try { return await crypto.subtle.generateKey(algorithm, extractable, ["sign", "verify"]) as CryptoKeyPair; }
 *     catch (error) { if ((error as { name?: string }).name !== "OperationError" || attempt === 2) throw error; }
 *   }
 *   throw new Error("key generation failed");
 * }
 *
 * const pair = await generatePair({ name: "ECDSA", namedCurve: "P-256" });
 * const made = await es256KeyHandle(pair, { keyId: "example-key", role: "issuer" });
 * if (!made.ok) throw new Error(made.error);
 * const grant = await signV3Grant({ issuer: "https://issuer.example", grantId: "urn:example:grant:1",
 *   audiences: ["https://resource.example"], issuedAt: 1000, notBefore: 1000, expiresAt: 2000,
 *   holderThumbprint: await made.value.thumbprint(),
 *   operations: [{ name: "read", selectors: [{ kind: "all" }] }] }, made.value);
 * if (!grant.ok) throw new Error(grant.error);
 * const result = await signV3Report({ grantCompact: grant.value.grant, operation: "read", method: "POST",
 *   targetUri: "https://resource.example/read", invocationId: "550e8400-e29b-41d4-a716-446655440000",
 *   castArguments: { t: "null" } }, made.value, { issuedAt: 1500, proofId: "urn:example:proof:1" });
 * if (!result.ok) throw new Error(result.error);
 * if (new TextDecoder().decode(result.value.proof).split(".").length !== 3) throw new Error("missing compact");
 * console.log("signV3Report: compact assembled");
 * ```
 * <!-- readme-output -->
 * ```text
 * signV3Report: compact assembled
 * ```
 */
export async function signV3Report(report: V3ReportInput, handle: Es256KeyHandle, opts: V3SignOpts = {}): Promise<SignerResult<Envelope>> {
  const emit = emitter(opts, "v3_report");
  emit("start");
  const validated = validateReport(report);
  if (!validated.ok) { emit("error"); return validated; }

  const holderPublicKey = await resolveEs256PublicKey(handle);
  if (holderPublicKey === undefined) { emit("error"); return err("invalid_key_handle"); }

  const proofId = defaultProofId(opts.proofId);
  if (proofId === undefined) { emit("error"); return err("producer_error"); }

  const proof = {
    holderPublicKey, proofId, method: report.method,
    targetUri: report.targetUri, issuedAt: opts.issuedAt ?? nowSeconds(),
    invocationId: report.invocationId, operation: report.operation,
    grantCompact: report.grantCompact, castArguments: report.castArguments,
    ...(report.nonce === undefined ? {} : { nonce: report.nonce }),
  };
  const produced = proofSigningInput(proof, opts.bounds);
  if (!produced.ok) { emit("error"); return err("producer_error"); }

  const assembled = await signV3AndAssemble((m) => handle.sign(m), produced.value, holderPublicKey, opts.bounds);
  if (!assembled.ok) { emit("error"); return assembled; }
  emit("stop");
  return ok({ grant: report.grantCompact, proof: assembled.value });
}

/**
 * Sign a contract-major-3 (ES256) boundary anchor. Needs `handle.keyIdentity()`.
 *
 * @returns `{ ok: true, value: { anchor } }`, or `invalid_anchor`, `invalid_key_handle`, `producer_error` or `signing_failed`.
 * @category Anchors and transitions, major 3
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/rotate-keys.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { es256KeyHandle, signV3Anchor } from "@bounded-authority-protocol/signer";
 * // WebKit for Linux can transiently refuse key generation; retry only OperationError.
 * async function generatePair(algorithm: Algorithm | EcKeyGenParams, extractable = false): Promise<CryptoKeyPair> {
 *   for (let attempt = 0; attempt < 3; attempt++) {
 *     try { return await crypto.subtle.generateKey(algorithm, extractable, ["sign", "verify"]) as CryptoKeyPair; }
 *     catch (error) { if ((error as { name?: string }).name !== "OperationError" || attempt === 2) throw error; }
 *   }
 *   throw new Error("key generation failed");
 * }
 *
 * const pair = await generatePair({ name: "ECDSA", namedCurve: "P-256" });
 * const made = await es256KeyHandle(pair, { keyId: "example-key", role: "issuer" });
 * if (!made.ok) throw new Error(made.error);
 * const result = await signV3Anchor({ anchorId: "urn:example:anchor:0", chainId: "urn:example:chain:1",
 *   sequence: 0, chainHash: new Uint8Array(32) }, made.value, { anchoredAt: 1500 });
 * if (!result.ok) throw new Error(result.error);
 * if (new TextDecoder().decode(result.value.anchor).split(".").length !== 3) throw new Error("missing compact");
 * console.log("signV3Anchor: compact assembled");
 * ```
 * <!-- readme-output -->
 * ```text
 * signV3Anchor: compact assembled
 * ```
 */
export async function signV3Anchor(input: V3AnchorInput, handle: Es256KeyHandle, opts: V3SignOpts = {}): Promise<SignerResult<AnchorCompact>> {
  const emit = emitter(opts, "v3_anchor");
  emit("start");
  if (!isStr(input?.anchorId) || !isStr(input?.chainId) || !Number.isInteger(input?.sequence) || !isU8(input?.chainHash, 32)) {
    emit("error");
    return err("invalid_anchor");
  }
  const identity = await resolveEs256KeyIdentity(handle);
  if (identity === undefined) { emit("error"); return err("invalid_key_handle"); }

  const produced = boundaryAnchorSigningInput({
    anchorId: input.anchorId, anchoredAt: opts.anchoredAt ?? nowSeconds(), chainId: input.chainId,
    sequence: input.sequence, chainHash: input.chainHash, keyId: identity.keyId, publicKey: identity.publicKey,
  }, opts.bounds);
  if (!produced.ok) { emit("error"); return err("producer_error"); }

  const assembled = await signV3AndAssemble((m) => handle.sign(m), produced.value, identity.publicKey, opts.bounds);
  if (!assembled.ok) { emit("error"); return assembled; }
  emit("stop");
  return ok({ anchor: assembled.value });
}

function validV3Grant(input: V3GrantInput): boolean {
  return isStr(input?.issuer) && isStr(input?.grantId) && Array.isArray(input?.audiences) &&
    [input?.issuedAt, input?.notBefore, input?.expiresAt].every(Number.isInteger) &&
    isStr(input?.holderThumbprint) && Array.isArray(input?.operations);
}

function produceV3Grant(input: V3GrantInput, keyId: string, bounds?: Bounds) {
  return grantSigningInput({
    keyId, issuer: input.issuer, grantId: input.grantId, audiences: [...input.audiences],
    issuedAt: input.issuedAt, notBefore: input.notBefore, expiresAt: input.expiresAt,
    holderThumbprint: input.holderThumbprint, operations: [...input.operations],
  }, bounds);
}

/**
 * Sign a contract-major-3 (ES256) capability grant. Issuer-only: the issuer-role gate of `signGrant` applies.
 *
 * The `roleAttestation` option has no effect here. Use {@link signV3AttestedGrant} to require
 * an issuer-role attestation. Signer 4.0.0 will refuse the option here.
 *
 * @returns `{ ok: true, value: { grant } }`, or `invalid_grant`, `invalid_key_handle`, `producer_error` or `signing_failed`.
 * @category Grant and proof, major 3
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/contract-major-3.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { es256KeyHandle, signV3Grant } from "@bounded-authority-protocol/signer";
 * // WebKit for Linux can transiently refuse key generation; retry only OperationError.
 * async function generatePair(algorithm: Algorithm | EcKeyGenParams, extractable = false): Promise<CryptoKeyPair> {
 *   for (let attempt = 0; attempt < 3; attempt++) {
 *     try { return await crypto.subtle.generateKey(algorithm, extractable, ["sign", "verify"]) as CryptoKeyPair; }
 *     catch (error) { if ((error as { name?: string }).name !== "OperationError" || attempt === 2) throw error; }
 *   }
 *   throw new Error("key generation failed");
 * }
 *
 * const pair = await generatePair({ name: "ECDSA", namedCurve: "P-256" });
 * const made = await es256KeyHandle(pair, { keyId: "example-key", role: "issuer" });
 * if (!made.ok) throw new Error(made.error);
 * const result = await signV3Grant({ issuer: "https://issuer.example", grantId: "urn:example:grant:1",
 *   audiences: ["https://resource.example"], issuedAt: 1000, notBefore: 1000, expiresAt: 2000,
 *   holderThumbprint: await made.value.thumbprint(),
 *   operations: [{ name: "read", selectors: [{ kind: "all" }] }] }, made.value);
 * if (!result.ok) throw new Error(result.error);
 * if (new TextDecoder().decode(result.value.grant).split(".").length !== 3) throw new Error("missing compact");
 * console.log("signV3Grant: compact assembled");
 * ```
 * <!-- readme-output -->
 * ```text
 * signV3Grant: compact assembled
 * ```
 */
export async function signV3Grant(input: V3GrantInput, handle: Es256KeyHandle, opts: V3SignOpts = {}): Promise<SignerResult<GrantCompact>> {
  const emit = emitter(opts, "v3_grant");
  emit("start");
  if (!validV3Grant(input)) {
    emit("error");
    return err("invalid_grant");
  }
  // The issuer-role gate (ES256 form): only an issuer-role identity (resolved
  // atomically) may sign a grant. A holder handle fails closed BEFORE
  // sign() is ever called.
  const identity = await resolveEs256IssuerIdentity(handle);
  if (identity === undefined) { emit("error"); return err("invalid_key_handle"); }

  const produced = produceV3Grant(input, identity.keyId, opts.bounds);
  if (!produced.ok) { emit("error"); return err("producer_error"); }

  const assembled = await signV3AndAssemble((m) => handle.sign(m), produced.value, identity.publicKey, opts.bounds);
  if (!assembled.ok) { emit("error"); return assembled; }
  emit("stop");
  return ok({ grant: assembled.value });
}

/**
 * Sign a contract-major-3 grant after verifying an ES256 issuer-role attestation.
 * The attestation must bind the key ID and public key from `handle.signingIdentity()`
 * to the issuer role at the evaluation time. Custody must also report the issuer role.
 *
 * @returns The same grant compact as {@link signV3Grant} for the same signature.
 * A missing or invalid attestation returns `invalid_role_attestation` before signing.
 * @category Grant and proof, major 3
 * @see [Role attestation](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/key-custody.md#require-an-issuer-role-attestation)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signV3AttestedGrant } from "@bounded-authority-protocol/signer";
 * const refused = await signV3AttestedGrant({} as never, {} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_role_attestation") throw new Error("expected refusal");
 * console.log("signV3AttestedGrant: missing attestation refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signV3AttestedGrant: missing attestation refused
 * ```
 */
export async function signV3AttestedGrant(
  input: V3GrantInput, handle: Es256KeyHandle, options: V3AttestedGrantOptions,
): Promise<ProfileSignerResult<GrantCompact>> {
  let listener: V3SignOpts["onEvent"];
  let captured: ReturnType<typeof captureOptions> = profileError("invalid_grant");
  let grant: V3GrantInput | undefined;
  try {
    if (dataObject(options) && Object.hasOwn(options, "onEvent")) {
      const candidate = ownValue(options, "onEvent");
      if (typeof candidate !== "function") throw new TypeError("invalid listener");
      listener = candidate as NonNullable<V3SignOpts["onEvent"]>;
    }
    captured = captureOptions(options, ["bounds", "roleAttestation"], "invalid_grant", true, p256Key);
    if (captured.ok) {
      // A private copy, taken before the first await: a caller that changes its input while the handle
      // resolves cannot change what is signed.
      const copy = fields<V3GrantInput>(input, grantFields(2));
      if (validV3Grant(copy)) grant = copy;
    }
  } catch {
    // Invalid caller data is returned as a closed refusal.
  }

  const emit = emitter({ onEvent: listener }, "v3_grant");
  emit("start");
  let result: ProfileSignerResult<GrantCompact>;
  if (!captured.ok) result = captured;
  else if (grant === undefined) result = profileError("invalid_grant");
  else {
    const { bounds, roleAttestation } = captured.value;
    try {
      result = await signVerifiedV3Grant(grant, handle, roleAttestation, bounds);
    } catch {
      result = profileError("producer_error");
    }
  }
  emit(result.ok ? "stop" : "error");
  return result;
}

async function signVerifiedV3Grant(
  grant: V3GrantInput, handle: Es256KeyHandle,
  attestation: (RoleAttestationInput & { readonly now: number }) | undefined, bounds: Bounds | undefined,
): Promise<ProfileSignerResult<GrantCompact>> {
  if (attestation === undefined) return profileError("invalid_role_attestation");
  const identity = await resolveEs256IssuerIdentity(handle);
  if (identity === undefined) return profileError("invalid_key_handle");

  const verified = roleAttestationEs256.verifyAttestation(attestation.compact, {
    attestor: attestation.attestor, subjectKeyId: identity.keyId, subjectPublicKey: identity.publicKey, now: attestation.now,
    ...(bounds === undefined ? {} : { bounds }),
  });
  if (!verified.ok || verified.value.role !== "issuer") return profileError("invalid_role_attestation");

  const produced = produceV3Grant(grant, identity.keyId, bounds);
  if (!produced.ok || !projectedCompactFits(produced.value, bounds)) return profileError("producer_error");

  const assembled = await signV3AndAssemble(message => handle.sign(message), produced.value, identity.publicKey, bounds);
  return assembled.ok ? ok({ grant: assembled.value }) : assembled;
}

/**
 * Sign a contract-major-3 (ES256) key transition. Needs `handle.keyIdentity()`; `nextPublicKey` is 65 bytes.
 *
 * @returns `{ ok: true, value: { keyTransition } }`, or `invalid_transition`, `invalid_key_handle`, `producer_error` or `signing_failed`.
 * @category Anchors and transitions, major 3
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/rotate-keys.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { es256KeyHandle, signV3KeyTransition } from "@bounded-authority-protocol/signer";
 * // WebKit for Linux can transiently refuse key generation; retry only OperationError.
 * async function generatePair(algorithm: Algorithm | EcKeyGenParams, extractable = false): Promise<CryptoKeyPair> {
 *   for (let attempt = 0; attempt < 3; attempt++) {
 *     try { return await crypto.subtle.generateKey(algorithm, extractable, ["sign", "verify"]) as CryptoKeyPair; }
 *     catch (error) { if ((error as { name?: string }).name !== "OperationError" || attempt === 2) throw error; }
 *   }
 *   throw new Error("key generation failed");
 * }
 *
 * const pair = await generatePair({ name: "ECDSA", namedCurve: "P-256" });
 * const made = await es256KeyHandle(pair, { keyId: "example-key", role: "issuer" });
 * if (!made.ok) throw new Error(made.error);
 * const nextPair = await generatePair({ name: "ECDSA", namedCurve: "P-256" });
 * const next = await es256KeyHandle(nextPair, { keyId: "next-key" });
 * if (!next.ok) throw new Error(next.error);
 * const result = await signV3KeyTransition({ transitionId: "urn:example:transition:1", chainId: "urn:example:chain:1",
 *   effectiveAt: 1600, nextKeyId: "next-key", nextPublicKey: await next.value.publicKey() }, made.value);
 * if (!result.ok) throw new Error(result.error);
 * if (new TextDecoder().decode(result.value.keyTransition).split(".").length !== 3) throw new Error("missing compact");
 * console.log("signV3KeyTransition: compact assembled");
 * ```
 * <!-- readme-output -->
 * ```text
 * signV3KeyTransition: compact assembled
 * ```
 */
export async function signV3KeyTransition(input: V3TransitionInput, handle: Es256KeyHandle, opts: V3SignOpts = {}): Promise<SignerResult<TransitionCompact>> {
  const emit = emitter(opts, "v3_key_transition");
  emit("start");
  if (!isStr(input?.transitionId) || !isStr(input?.chainId) || !Number.isInteger(input?.effectiveAt) ||
      !isStr(input?.nextKeyId) || !isU8(input?.nextPublicKey, 65)) {
    emit("error");
    return err("invalid_transition");
  }
  const identity = await resolveEs256KeyIdentity(handle);
  if (identity === undefined) { emit("error"); return err("invalid_key_handle"); }

  const produced = keyTransitionSigningInput({
    transitionId: input.transitionId, chainId: input.chainId, effectiveAt: input.effectiveAt,
    currentKeyId: identity.keyId, currentPublicKey: identity.publicKey,
    nextKeyId: input.nextKeyId, nextPublicKey: input.nextPublicKey,
  }, opts.bounds);
  if (!produced.ok) { emit("error"); return err("producer_error"); }

  const assembled = await signV3AndAssemble((m) => handle.sign(m), produced.value, identity.publicKey, opts.bounds);
  if (!assembled.ok) { emit("error"); return assembled; }
  emit("stop");
  return ok({ keyTransition: assembled.value });
}

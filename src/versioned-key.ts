import { capturePublicIdentity, copyCustodySnapshot, ed25519Key, ownValue } from "./handle.js";
import { capturePurposes, signingPurpose, type SigningPurpose } from "./purpose.js";

/**
 * An immutable public key version and its permitted signing purposes.
 * @category Key custody
 */
export interface PurposeKeySnapshot {
  /** Custodian's immutable key version. */
  readonly keyVersion: string;
  /** Key ID resolved with the key version. */
  readonly keyId: string;
  /** Raw 32-byte Ed25519 public key. */
  readonly publicKey: Uint8Array;
  /** Duplicate-free list of purposes assigned to this version. */
  readonly purposes: readonly SigningPurpose[];
}

/**
 * Caller-owned Ed25519 custody scoped to immutable key versions.
 * @category Key custody
 */
export interface PurposeSigningBackend {
  /** Resolve the version, ID, public key and purposes in one atomic snapshot. */
  resolve(): PurposeKeySnapshot | Promise<PurposeKeySnapshot>;
  /**
   * Sign with exactly the captured key version. Consult custody's own record for that
   * version, refuse retired versions, and check both its assigned purposes and
   * {@link signingPurpose} before using the key. Return the raw 64-byte signature.
   * A refusal becomes `signing_failed`.
   */
  sign(snapshot: PurposeKeySnapshot, purpose: SigningPurpose, message: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** @internal */
export async function resolvePurpose(backend: PurposeSigningBackend, purpose: SigningPurpose) {
  try {
    const resolve = backend.resolve;
    if (typeof resolve !== "function") return undefined;
    const snapshot = await resolve.call(backend);
    if (snapshot === null || typeof snapshot !== "object") return undefined;
    const identity = capturePublicIdentity(snapshot, ed25519Key);
    const purposes = capturePurposes(ownValue(snapshot, "purposes"));
    if (identity === undefined || purposes === undefined || !purposes.includes(purpose)) return undefined;
    const custody = copyCustodySnapshot({ ...identity, purposes });
    return {
      ...identity,
      sign: (message: Uint8Array) => {
        if (signingPurpose(message) !== purpose) throw new TypeError("signing purpose");
        return backend.sign(custody, purpose, message);
      },
    };
  } catch {
    return undefined;
  }
}

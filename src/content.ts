import {
  actionApproval, boundsMaximum, boundsNew, contentAssertion, contentAssertionEs256,
  type Bounds,
} from "@bounded-authority-protocol/verifier";
import { es256Verifies, normalizeLowS, p256Key } from "./es256.js";
import { ed25519Key, emitter, err, ok, ownValue, type SignerResult } from "./handle.js";
import { signatureVerifies, signingInputMessage, signViaHandle } from "./sign.js";

/** Atomic public identity of an immutable key version in caller-owned custody. */
export interface SigningKeySnapshot {
  /** Suite used by this version of the key. */
  readonly suite: "eddsa" | "es256";
  /** Custodian's immutable version identifier. */
  readonly keyVersion: string;
  /** Protected-header key ID. */
  readonly keyId: string;
  /** Raw Ed25519 or uncompressed SEC1 P-256 public key. */
  readonly publicKey: Uint8Array;
  /** Assigned approver role, required when signing an approval. */
  readonly approverRole?: string;
}

/** Caller-owned custody for content assertions and action approvals. */
export interface SigningBackend {
  /** Resolve the key version, suite, public key, ID and any approver role atomically. */
  resolve(): SigningKeySnapshot | Promise<SigningKeySnapshot>;
  /**
   * Sign the exact JWS input using the captured version. Return a raw 64-byte signature.
   * For Ed25519, sign the input directly. For ES256, apply SHA-256 exactly once at the custody boundary
   * and return r || s. The signer normalizes S and verifies with the captured public key.
   */
  sign(snapshot: SigningKeySnapshot, message: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** Application claims for a standalone content assertion. The key ID comes from custody. */
export type ContentAssertionInput = Omit<contentAssertion.ContentAssertionProducer, "attestorKeyId">;

/** An exact request record and the claims shared by both approval suites. */
export type ActionApprovalInput = Pick<ContentAssertionInput, "jti" | "iss" | "aud" | "iat" | "nbf" | "exp"> & {
  /** Authoring form of the request record. */
  readonly record: actionApproval.ApprovalRecord;
};

/** Redacted lifecycle event for content signing. */
export interface ContentSigningEvent {
  /** Operation emitting the event. */
  readonly kind: "content_assertion" | "content_assertion_es256" | "action_approval" | "action_approval_es256";
  /** Lifecycle phase. */
  readonly phase: "start" | "stop" | "error";
}

/** Options for standalone content assertion signing. */
export interface ContentSignOpts {
  /** Content assertion bounds. */
  readonly bounds?: Bounds;
  /** Observe lifecycle events. Listener failures are ignored. */
  readonly onEvent?: (event: ContentSigningEvent) => void;
}

/** Options for signing an action approval. */
export interface ApprovalSignOpts extends ContentSignOpts {
  /** Tighten the approval record's independent ceilings. */
  readonly recordBounds?: actionApproval.RecordBounds;
  /** Explicit authoring opt-in to sorting and deduplicating the resource set. Defaults to false. */
  readonly canonicalizeResources?: boolean;
}

/** A compact signed content assertion. */
export interface SignedContentAssertion {
  /** ASCII compact JWS bytes. */
  readonly contentAssertion: Uint8Array;
}

/** Canonical record bytes together with the assertion that binds them. */
export interface SignedActionApproval extends SignedContentAssertion {
  /** Exact canonical bytes to present with the assertion. */
  readonly record: Uint8Array;
}

async function resolveSnapshot(
  backend: SigningBackend,
  suite: SigningKeySnapshot["suite"],
  approverRole?: string,
): Promise<SigningKeySnapshot | undefined> {
  try {
    const snapshot = await backend.resolve();
    if (snapshot === null || typeof snapshot !== "object") return undefined;
    const keyVersion = ownValue(snapshot, "keyVersion");
    const keyId = ownValue(snapshot, "keyId");
    const raw = ownValue(snapshot, "publicKey");
    const role = ownValue(snapshot, "approverRole");
    if (ownValue(snapshot, "suite") !== suite || typeof keyVersion !== "string" || keyVersion.length === 0 ||
        typeof keyId !== "string" || keyId.length === 0 || !(raw instanceof Uint8Array) ||
        (role !== undefined && (typeof role !== "string" || role.length === 0)) ||
        (approverRole !== undefined && role !== approverRole)) return undefined;
    const publicKey = new Uint8Array(raw);
    const acceptable = suite === "eddsa" ? ed25519Key : p256Key;
    if (!acceptable(publicKey)) return undefined;
    return { suite, keyVersion, keyId, publicKey, ...(role === undefined ? {} : { approverRole: role }) };
  } catch {
    return undefined;
  }
}

function captureBounds(source: Bounds | undefined): Bounds {
  if (source === undefined) return boundsMaximum();
  const { maximum, overrides } = source;
  if (maximum === null || typeof maximum !== "object" || !(overrides instanceof Map)) {
    throw new TypeError("invalid bounds");
  }
  for (const key of overrides.keys()) if (typeof key !== "string") throw new TypeError("invalid bounds");
  return boundsNew(Object.fromEntries(overrides));
}

function captureDigest(raw: Uint8Array): Uint8Array {
  if (!(raw instanceof Uint8Array) || raw.length !== 32) throw new TypeError("invalid digest");
  return new Uint8Array(raw);
}

function captureClaims(input: ActionApprovalInput | ContentAssertionInput) {
  const { jti, iss, aud, iat, nbf, exp } = input;
  return { jti, iss, aud, iat, nbf, exp };
}

async function produce(
  input: ContentAssertionInput,
  backend: SigningBackend,
  bounds: Bounds,
  suite: SigningKeySnapshot["suite"],
  role?: string,
): Promise<SignerResult<SignedContentAssertion>> {
  const key = await resolveSnapshot(backend, suite, role);
  if (key === undefined) return err("invalid_key_handle");
  const profile = suite === "es256" ? contentAssertionEs256 : contentAssertion;
  const { aud, iss, sub, profileDigest, contentDigest, iat, nbf, exp } = input;
  const signingInput = profile.assertionSigningInput({ ...input, attestorKeyId: key.keyId }, bounds);
  if (!signingInput.ok) return err("producer_error");

  const custodySnapshot = Object.freeze({ ...key, publicKey: new Uint8Array(key.publicKey) });
  const message = signingInputMessage(signingInput.value);
  const raw = await signViaHandle(bytes => backend.sign(custodySnapshot, bytes), message);
  if (raw === undefined) return err("signing_failed");
  let signature: Uint8Array;
  try {
    signature = suite === "es256" ? normalizeLowS(raw) : raw;
  } catch {
    return err("signing_failed");
  }
  const signatureIsValid = suite === "es256" ? es256Verifies : signatureVerifies;
  if (!signatureIsValid(message, signature, key.publicKey)) return err("signing_failed");

  const compact = profile.assembleCompact(signingInput.value, signature, bounds);
  if (!compact.ok) return err("producer_error");
  const verified = profile.verifyAssertion(compact.value, {
    attestor: { keyId: key.keyId, publicKey: key.publicKey, validFrom: iat, validBefore: exp },
    issuer: iss, audience: aud, subject: sub, profile: input.profile,
    profileDigest, contentDigest, now: nbf, bounds,
  });
  return verified.ok ? ok({ contentAssertion: compact.value }) : err("signing_failed");
}

async function assertion(
  input: ContentAssertionInput,
  backend: SigningBackend,
  opts: ContentSignOpts | undefined,
  suite: SigningKeySnapshot["suite"],
): Promise<SignerResult<SignedContentAssertion>> {
  const emit = emitter(opts, suite === "es256" ? "content_assertion_es256" : "content_assertion");
  emit("start");
  let result: SignerResult<SignedContentAssertion>;
  try {
    const claims = {
      ...captureClaims(input), sub: input.sub, profile: input.profile, gen: input.gen,
      profileDigest: captureDigest(input.profileDigest), contentDigest: captureDigest(input.contentDigest),
      prev: captureDigest(input.prev),
    };
    result = await produce(claims, backend, captureBounds(opts?.bounds), suite);
  } catch {
    result = err("producer_error");
  }
  emit(result.ok ? "stop" : "error");
  return result;
}

async function approval(
  input: ActionApprovalInput,
  backend: SigningBackend,
  opts: ApprovalSignOpts | undefined,
  suite: SigningKeySnapshot["suite"],
): Promise<SignerResult<SignedActionApproval>> {
  const emit = emitter(opts, suite === "es256" ? "action_approval_es256" : "action_approval");
  emit("start");
  let result: SignerResult<SignedActionApproval> = err("producer_error");
  try {
    const bounds = captureBounds(opts?.bounds);
    const recordBounds = opts?.recordBounds;
    const canonicalize = opts?.canonicalizeResources;
    if (canonicalize !== undefined && typeof canonicalize !== "boolean") throw new TypeError("invalid authoring option");
    const claims = captureClaims(input);
    const bytes = actionApproval.encodeRecord(input.record, bounds, recordBounds, canonicalize);
    if (bytes.ok) {
      const record = actionApproval.decodeRecord(bytes.value, bounds, recordBounds);
      const recordDigest = contentAssertion.contentDigest(bytes.value, bounds);
      if (record.ok && recordDigest.ok) {
        const signed = await produce({
          ...claims, sub: record.value.requestId, profile: actionApproval.PROFILE,
          profileDigest: actionApproval.profileDigest(), contentDigest: recordDigest.value, gen: 1, prev: new Uint8Array(32),
        }, backend, bounds, suite, record.value.approverRole);
        result = signed.ok ? ok({ record: bytes.value, ...signed.value }) : signed;
      }
    }
  } catch {
    result = err("producer_error");
  }
  emit(result.ok ? "stop" : "error");
  return result;
}

/** Sign and self-verify an Ed25519 content assertion using the captured custody key. */
export function signContentAssertion(input: ContentAssertionInput, backend: SigningBackend, opts?: ContentSignOpts): Promise<SignerResult<SignedContentAssertion>> {
  return assertion(input, backend, opts, "eddsa");
}

/** Sign and self-verify an ES256 content assertion using the captured custody key. */
export function signEs256ContentAssertion(input: ContentAssertionInput, backend: SigningBackend, opts?: ContentSignOpts): Promise<SignerResult<SignedContentAssertion>> {
  return assertion(input, backend, opts, "es256");
}

/** Encode an exact request record and sign its Ed25519 content assertion. */
export function signActionApproval(input: ActionApprovalInput, backend: SigningBackend, opts?: ApprovalSignOpts): Promise<SignerResult<SignedActionApproval>> {
  return approval(input, backend, opts, "eddsa");
}

/** Encode an exact request record and sign its ES256 content assertion. */
export function signEs256ActionApproval(input: ActionApprovalInput, backend: SigningBackend, opts?: ApprovalSignOpts): Promise<SignerResult<SignedActionApproval>> {
  return approval(input, backend, opts, "es256");
}

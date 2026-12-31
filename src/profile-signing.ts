import { MAXIMA, roleAttestation, type Bounds, type Result, type SigningInput } from "@bounded-authority-protocol/verifier";
import { bytes, dataObject, fields, integer, nowSeconds, ownBounds, text } from "./capture.js";
import { ed25519Key, emitter, ownValue, type SignerErrorCode } from "./handle.js";
import { signAndAssemble, type Assembler } from "./sign.js";
import { resolvePurpose, type PurposeSigningBackend } from "./versioned-key.js";
import type { SigningPurpose } from "./purpose.js";

/**
 * Closed refusal codes for the purpose-scoped signers and report preflight.
 * @category Signing results
 */
export type ProfileSignerErrorCode = SignerErrorCode |
  "invalid_budget_assertion" | "invalid_budget_window" | "invalid_signed_response" |
  "invalid_terminal_receipt" | "invalid_role_attestation" | "holder_key_mismatch" |
  "grant_window_mismatch" | "operation_mismatch" | "selector_mismatch";

/**
 * A value or a closed refusal code. Refusals carry no input data.
 * @category Signing results
 */
export type ProfileSignerResult<T> =
  | {
    /** The operation succeeded. */
    readonly ok: true;
    /** The operation's value. */
    readonly value: T;
  }
  | {
    /** The operation refused the request. */
    readonly ok: false;
    /** The closed refusal code. */
    readonly error: ProfileSignerErrorCode;
  };

/**
 * A redacted event from a purpose-scoped signer.
 * @category Signing options
 */
export interface ProfileSigningEvent {
  /** The operation emitting the event. */
  readonly kind: "offline_grant" | "delegated_grant" | "budget_assertion" | "budget_window" |
    "signed_response" | "detached_artifact" | "query_projection" | "permission_answer" |
    "session_proof" | "enforcement_acknowledgment" | "terminal_receipt" | "attested_grant" | "v2_attested_grant";
  /** One start event followed by a stop or error event. */
  readonly phase: "start" | "stop" | "error";
}

/**
 * Options for purpose-scoped signers with verifier bounds.
 * @category Signing options
 */
export interface ProfileSignOptions {
  /** Tighten the verifier's limits. */
  readonly bounds?: Bounds;
  /** Observe redacted events. Listener exceptions are ignored. */
  readonly onEvent?: (event: ProfileSigningEvent) => void;
}

/**
 * The compact and the already-trusted attestor used to check the issuer role.
 * @category Signing options
 */
export interface RoleAttestationInput {
  /** Exact role-attestation compact bytes. */
  readonly compact: Uint8Array;
  /** Caller-selected attestor public key and key validity window. */
  readonly attestor: roleAttestation.AttestorKey;
  /** Evaluation time in Unix seconds. Defaults to the current time. */
  readonly now?: number;
}

/**
 * Options for an issuer profile that supports role attestation.
 * @category Signing options
 */
export interface AttestationSignOptions extends ProfileSignOptions {
  /** Require an issuer attestation bound to the key version's public identity. */
  readonly roleAttestation?: RoleAttestationInput;
}

/**
 * Options for the dedicated major-1 and major-2 attested grant signers.
 * @category Signing options
 */
export interface AttestedGrantOptions extends AttestationSignOptions {
  /** Required issuer attestation bound to the key version's public identity. */
  readonly roleAttestation: RoleAttestationInput;
}

/**
 * Options for a timed artifact with verifier bounds.
 * @category Signing options
 */
export interface TimedSignOptions extends ProfileSignOptions {
  /** Issuance time in Unix seconds. Defaults to the current time. */
  readonly issuedAt?: number;
}

/**
 * Options for producing a holder proof with a generated proof ID.
 * @category Signing options
 */
export interface ProofSignOptions extends TimedSignOptions {
  /** Proof ID. Defaults to a random UUID from a secure context. */
  readonly proofId?: string;
}

/**
 * Options for an envelope terminal receipt.
 * @category Signing options
 */
export interface TerminalReceiptOptions {
  /** Issuance time in Unix seconds, from 0 through 253402300799. Defaults to the current time. */
  readonly issuedAt?: number;
  /** Observe redacted events. Listener exceptions are ignored. */
  readonly onEvent?: (event: ProfileSigningEvent) => void;
}

/** @internal */
export const profileOk = <T>(value: T): ProfileSignerResult<T> => ({ ok: true, value });
/** @internal */
export const profileError = (error: ProfileSignerErrorCode): ProfileSignerResult<never> => ({ ok: false, error });

type Option = "bounds" | "issuedAt" | "proofId" | "roleAttestation";
type CheckedAttestation = RoleAttestationInput & { readonly now: number };
interface CapturedOptions {
  readonly bounds?: Bounds;
  readonly issuedAt: number;
  readonly proofId?: string;
  readonly roleAttestation?: CheckedAttestation;
}

function captureAttestation(raw: unknown): CheckedAttestation {
  const role = fields<RoleAttestationInput>(raw, { compact: bytes, attestor: dataObject }, { now: integer });
  const attestor = fields<roleAttestation.AttestorKey>(role.attestor, {
    keyId: value => text(value) && value.length > 0, publicKey: value => bytes(value) && ed25519Key(value), validFrom: integer, validBefore: value => value === null || integer(value),
  });
  return { compact: role.compact, attestor, now: role.now ?? nowSeconds() };
}

function captureOptions(raw: unknown, names: readonly Option[], error: ProfileSignerErrorCode, requireRole: boolean): ProfileSignerResult<CapturedOptions> {
  if (raw === undefined) return requireRole ? profileError("invalid_role_attestation") : profileOk({ issuedAt: nowSeconds() });
  if (!dataObject(raw) || Reflect.ownKeys(raw).some(k => k !== "onEvent" && !names.some(name => name === k))) return profileError(error);
  const bounds = Object.hasOwn(raw, "bounds") ? ownBounds(ownValue(raw, "bounds")) : undefined;
  const issuedAt = Object.hasOwn(raw, "issuedAt") ? ownValue(raw, "issuedAt") : nowSeconds();
  const proofId = ownValue(raw, "proofId");
  if (!integer(issuedAt) || (Object.hasOwn(raw, "proofId") && !text(proofId))) return profileError(error);

  let attestation: CheckedAttestation | undefined;
  if (requireRole || Object.hasOwn(raw, "roleAttestation")) {
    try {
      attestation = captureAttestation(ownValue(raw, "roleAttestation"));
    } catch {
      return profileError("invalid_role_attestation");
    }
  }
  return profileOk({
    issuedAt,
    ...(bounds === undefined ? {} : { bounds }),
    ...(typeof proofId === "string" ? { proofId } : {}),
    ...(attestation === undefined ? {} : { roleAttestation: attestation }),
  });
}

/** @internal */
export type ResolvedPurposeKey = NonNullable<Awaited<ReturnType<typeof resolvePurpose>>>;

/** @internal */
export async function profileSign<I, O>(
  kind: ProfileSigningEvent["kind"], purpose: SigningPurpose, badInput: ProfileSignerErrorCode,
  backend: PurposeSigningBackend, options: unknown, names: readonly Option[],
  prepare: (options: CapturedOptions) => ProfileSignerResult<I>,
  finish: (input: I, key: ResolvedPurposeKey, options: CapturedOptions) => Promise<ProfileSignerResult<O>>,
  requireRole = false,
): Promise<ProfileSignerResult<O>> {
  let listener: ProfileSignOptions["onEvent"];
  let captured: ProfileSignerResult<CapturedOptions> = profileError(badInput);
  let input: ProfileSignerResult<I> = profileError(badInput);
  try {
    const candidate = dataObject(options) ? ownValue(options, "onEvent") : undefined;
    if (typeof candidate === "function") listener = candidate as NonNullable<ProfileSignOptions["onEvent"]>;
    if (dataObject(options) && Object.hasOwn(options, "onEvent") && listener === undefined) throw new TypeError("invalid listener");
    captured = captureOptions(options, names, badInput, requireRole);
    if (captured.ok) input = prepare(captured.value);
  } catch {
    // Caller data never escapes the operation as an exception.
  }

  const emit = emitter({ onEvent: listener }, kind);
  emit("start");
  let result: ProfileSignerResult<O>;
  if (!captured.ok) result = captured;
  else if (!input.ok) result = input;
  else {
    try {
      const key = await resolvePurpose(backend, purpose);
      if (key === undefined) result = profileError("invalid_key_handle");
      else if (!issuerAttested(captured.value, key)) result = profileError("invalid_role_attestation");
      else result = await finish(input.value, key, captured.value);
    } catch {
      result = profileError("producer_error");
    }
  }
  emit(result.ok ? "stop" : "error");
  return result;
}

function issuerAttested(options: CapturedOptions, key: ResolvedPurposeKey): boolean {
  const role = options.roleAttestation;
  if (role === undefined) return true;
  const verified = roleAttestation.verifyAttestation(role.compact, {
    attestor: role.attestor, subjectKeyId: key.keyId, subjectPublicKey: key.publicKey, now: role.now,
    ...(options.bounds === undefined ? {} : { bounds: options.bounds }),
  });
  return verified.ok && verified.value.role === "issuer";
}

/** @internal */
export async function profileCompact<T>(
  produced: Result<SigningInput>, key: ResolvedPurposeKey, bounds: Bounds | undefined,
  assemble: Assembler, value: (compact: Uint8Array) => T,
): Promise<ProfileSignerResult<T>> {
  if (!produced.ok) return profileError("producer_error");
  // The legacy grant producers defer compact-size checks to their assemblers.
  // Refuse an impossible compact before asking the custodian for a signature.
  const { protectedSegment, payloadSegment } = produced.value;
  const signatureSegment = Math.ceil(MAXIMA.signature_bytes * 4 / 3);
  const encodedLimit = bounds?.overrides.get("encoded_segment_bytes") ?? MAXIMA.encoded_segment_bytes;
  const decodedLimit = bounds?.overrides.get("decoded_segment_bytes") ?? MAXIMA.decoded_segment_bytes;
  const compactLimit = bounds?.overrides.get("compact_bytes") ?? MAXIMA.compact_bytes;
  const largestSegment = Math.max(protectedSegment.length, payloadSegment.length, signatureSegment);
  if (largestSegment > encodedLimit || Math.floor(largestSegment * 3 / 4) > decodedLimit ||
      protectedSegment.length + payloadSegment.length + signatureSegment + 2 > compactLimit) return profileError("producer_error");
  const result = await signAndAssemble(message => key.sign(message), produced.value, key.publicKey, bounds, assemble);
  return result.ok ? profileOk(value(result.value)) : result;
}

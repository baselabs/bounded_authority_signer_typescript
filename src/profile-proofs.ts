import {
  base64urlDecode, base64urlEncode, detachedArtifact, jcsEncode, jsonDecode, offlineGrant, permissionAnswer,
  queryProjection, sessionBounds, signedResponse, strUtf8, utf8Str, v2, type Bounds,
} from "@bounded-authority-protocol/verifier";
import type { Envelope } from "./api.js";
import { bytes, dataObject, nonzeroDigest, fields, integer, strings, text } from "./capture.js";
import { defaultProofId } from "./proof-id.js";
import {
  profileCompact, profileError, profileOk, profileSign, type ProfileSignOptions, type ProfileSignerResult,
  type ProofSignOptions, type ResolvedPurposeKey, type TerminalReceiptOptions, type TimedSignOptions,
} from "./profile-signing.js";
import { signAndVerify, signingInputMessage } from "./sign.js";
import type { PurposeSigningBackend } from "./versioned-key.js";

/**
 * Response metadata and exact content bytes. The responder key ID comes from custody.
 * @category Profile inputs
 */
export type SignedResponseInput = Omit<signedResponse.SignedResponse, "responderKeyId">;

/**
 * Signed HTTP response claims binding the exact body, status and context.
 * @category Signing results
 */
export interface SignedResponseCompact {
  /** ASCII signed-response compact JWS. */
  readonly signedResponse: Uint8Array;
}

/**
 * A holder invocation and independently computed detached artifact digest.
 * @category Profile inputs
 */
export type DetachedArtifactInput = Omit<detachedArtifact.Proof, "holderPublicKey" | "proofId" | "issuedAt">;

/**
 * A normalized query and the invocation whose proof commits to its projection.
 * @category Profile inputs
 */
export interface QueryProjectionInput extends Pick<DetachedArtifactInput, "grantCompact" | "invocationId" | "operation" | "nonce"> {
  /** Schema-resolved query from the caller. */
  readonly query: queryProjection.NormalizedQuery;
}

/**
 * A detached proof and its canonical query projection bytes.
 * @category Signing results
 */
export interface SignedQueryProjection extends Envelope {
  /** Exact canonical query projection bound to the proof. */
  readonly artifact: Uint8Array;
}

/**
 * Pending permission request and selected option bound to the invocation.
 * @category Profile inputs
 */
export type PermissionAnswerInput = Omit<permissionAnswer.Proof, "holderPublicKey" | "issuedAt">;

/**
 * A permission answer with the option the proof commits to.
 * @category Signing results
 */
export interface SignedPermissionAnswer extends Envelope {
  /** Exact option selected for the pending request. */
  readonly selectedOption: string;
}

/**
 * Session intent and exact ceremony invocation, with a nonempty nonce.
 * @category Profile inputs
 */
export type SessionProofInput = Omit<sessionBounds.SessionProof, "holderPublicKey" | "proofId" | "issuedAt" | "intent"> & sessionBounds.SessionIntent;

/**
 * Session enforcement claims, with the host key ID and issue time supplied separately.
 * @category Profile inputs
 */
export type EnforcementAcknowledgmentInput = Omit<sessionBounds.EnforcementAcknowledgment, "hostKeyId" | "issuedAt">;

/**
 * Host-signed session enforcement acknowledgment.
 * @category Signing results
 */
export interface SignedEnforcementAcknowledgment {
  /** ASCII enforcement acknowledgment compact JWS. */
  readonly enforcementAcknowledgment: Uint8Array;
}

/**
 * The digest bound by a federation envelope terminal receipt.
 * @category Profile inputs
 */
export interface TerminalReceiptInput {
  /** The `sha-256:` prefix followed by a canonical nonzero SHA-256 digest in base64url. */
  readonly contentDigest: string;
}

/**
 * An RFC 7797 signature entry ready for JSON serialization into a federation envelope.
 * @category Signing results
 */
export interface TerminalReceiptSignature {
  /** The protected header signed in base64url form. */
  readonly protected: {
    /** JWS signature algorithm. */
    readonly alg: "EdDSA";
    /** The payload is unencoded. */
    readonly b64: false;
    /** The critical RFC 7797 header extension. */
    readonly crit: readonly ["b64"];
    /** Key ID resolved from custody. */
    readonly kid: string;
  };
  /** The attributes signed as canonical JSON. */
  readonly signed_attributes: {
    /** Signature suite. */
    readonly algorithm: "Ed25519";
    /** Canonical digest with the `sha-256:` prefix. */
    readonly content_digest: string;
    /** UTC RFC 3339 issuance time to whole seconds. */
    readonly created_at: string;
    /** Key ID resolved from custody. */
    readonly key_id: string;
    /** Domain purpose of the signature entry. */
    readonly purpose: "federation-envelope";
  };
  /** Raw Ed25519 signature in unpadded base64url form. */
  readonly signature: string;
}

/**
 * A terminal receipt containing an envelope signature entry.
 * @category Signing results
 */
export interface SignedTerminalReceipt {
  /** JSON-serializable RFC 7797 entry. */
  readonly signature: TerminalReceiptSignature;
}

const grantAndInvocation = { grantCompact: bytes, invocationId: text };
const artifactInvocation = { ...grantAndInvocation, operation: text };
const optionalNonce = { nonce: text };
const proofOptions = ["bounds", "issuedAt", "proofId"] as const;
const timedOptions = ["bounds", "issuedAt"] as const;

function artifactCompact(input: DetachedArtifactInput, key: ResolvedPurposeKey, proofId: string, issuedAt: number, bounds?: Bounds) {
  return profileCompact(
    detachedArtifact.proofSigningInput({ ...input, proofId, issuedAt, holderPublicKey: key.publicKey }, bounds),
    key, bounds, detachedArtifact.assembleCompact, proof => ({ grant: input.grantCompact, proof }),
  );
}

/**
 * Sign a response covering exact body bytes, HTTP status and the caller's context digest.
 * @category Artifact and session profiles
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/files-queries-responses.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signSignedResponse } from "@bounded-authority-protocol/signer";
 * const refused = await signSignedResponse({} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_signed_response") throw new Error("expected refusal");
 * console.log("signSignedResponse: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signSignedResponse: malformed call refused
 * ```
 */
export function signSignedResponse(input: SignedResponseInput, backend: PurposeSigningBackend, options?: ProfileSignOptions): Promise<ProfileSignerResult<SignedResponseCompact>> {
  return profileSign("signed_response", "signed_response", "invalid_signed_response", backend, options, ["bounds"],
    () => profileOk(fields<SignedResponseInput>(input, {
      iss: text, aud: text, requestDigest: nonzeroDigest, content: bytes, contextDigest: nonzeroDigest, iat: integer, status: integer, provenance: strings,
    }, {}, true)),
    (response, key, { bounds }) => profileCompact(
      signedResponse.responseSigningInput({ ...response, responderKeyId: key.keyId }, bounds), key, bounds,
      signedResponse.assembleCompact, compact => ({ signedResponse: compact }),
    ));
}

/**
 * Sign a detached artifact proof for a major-2 grant or an offline grant.
 * @category Artifact and session profiles
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/files-queries-responses.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signDetachedArtifact } from "@bounded-authority-protocol/signer";
 * const refused = await signDetachedArtifact({} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_report") throw new Error("expected refusal");
 * console.log("signDetachedArtifact: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signDetachedArtifact: malformed call refused
 * ```
 */
export function signDetachedArtifact(input: DetachedArtifactInput, backend: PurposeSigningBackend, options?: ProofSignOptions): Promise<ProfileSignerResult<Envelope>> {
  return profileSign("detached_artifact", "artifact_proof", "invalid_report", backend, options, proofOptions,
    opts => {
      const report = fields<DetachedArtifactInput>(input, {
        ...artifactInvocation, artifactDigest: nonzeroDigest, artifactFormat: text, castArguments: dataObject,
      }, optionalNonce, true);
      if (!v2.decodeGrant(report.grantCompact, opts.bounds).ok && !offlineGrant.decodeGrant(report.grantCompact, opts.bounds).ok) {
        return profileError("invalid_report");
      }
      if (!v2.requestDigest(report.operation, report.castArguments, opts.bounds).ok) return profileError("producer_error");
      const proofId = defaultProofId(opts.proofId);
      return proofId === undefined ? profileError("producer_error") : profileOk({ report, proofId });
    },
    ({ report, proofId }, key, opts) => artifactCompact(report, key, proofId, opts.issuedAt, opts.bounds));
}

/**
 * Project a normalized query and sign the exact canonical projection bytes.
 * @category Artifact and session profiles
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/files-queries-responses.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signQueryProjection } from "@bounded-authority-protocol/signer";
 * const refused = await signQueryProjection({} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_report") throw new Error("expected refusal");
 * console.log("signQueryProjection: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signQueryProjection: malformed call refused
 * ```
 */
export function signQueryProjection(input: QueryProjectionInput, backend: PurposeSigningBackend, options?: ProofSignOptions): Promise<ProfileSignerResult<SignedQueryProjection>> {
  return profileSign("query_projection", "artifact_proof", "invalid_report", backend, options, proofOptions,
    opts => {
      const { query, ...report } = fields<QueryProjectionInput>(input, { ...artifactInvocation, query: dataObject }, optionalNonce);
      if (!v2.decodeGrant(report.grantCompact, opts.bounds).ok) return profileError("invalid_report");
      const argumentsResult = queryProjection.project(query, opts.bounds);
      if (!argumentsResult.ok) return profileError("producer_error");
      const artifact = queryProjection.artifact(argumentsResult.value, opts.bounds);
      if (!artifact.ok) return profileError("producer_error");
      const hash = detachedArtifact.artifactDigest(artifact.value, opts.bounds);
      const proofId = defaultProofId(opts.proofId);
      if (!hash.ok || proofId === undefined) return profileError("producer_error");
      return profileOk({ report: {
        ...report, castArguments: argumentsResult.value, artifactDigest: hash.value,
        artifactFormat: "io.bounded-authority/query-projection",
      }, proofId, artifact: artifact.value });
    },
    async ({ report, proofId, artifact }, key, opts) => {
      const result = await artifactCompact(report, key, proofId, opts.issuedAt, opts.bounds);
      return result.ok ? profileOk({ ...result.value, artifact }) : result;
    });
}

/**
 * Sign a selected permission option, bound to its pending request and session.
 * @category Artifact and session profiles
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/agent-sessions.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signPermissionAnswer } from "@bounded-authority-protocol/signer";
 * const refused = await signPermissionAnswer({} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_report") throw new Error("expected refusal");
 * console.log("signPermissionAnswer: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signPermissionAnswer: malformed call refused
 * ```
 */
export function signPermissionAnswer(input: PermissionAnswerInput, backend: PurposeSigningBackend, options?: TimedSignOptions): Promise<ProfileSignerResult<SignedPermissionAnswer>> {
  return profileSign("permission_answer", "permission_answer_proof", "invalid_report", backend, options, timedOptions,
    ({ bounds }) => {
      const answer = fields<PermissionAnswerInput>(input, {
        ...grantAndInvocation, proofId: text, selectedOption: text, request: dataObject,
      }, optionalNonce);
      if (!v2.decodeGrant(answer.grantCompact, bounds).ok) return profileError("invalid_report");
      const request = fields<permissionAnswer.Request>(answer.request, { operation: text, sessionId: text, castArguments: dataObject });
      return permissionAnswer.requestDigest(request, bounds).ok ? profileOk({ ...answer, request }) : profileError("producer_error");
    },
    (answer, key, { bounds, issuedAt }) => profileCompact(
      permissionAnswer.proofSigningInput({ ...answer, issuedAt, holderPublicKey: key.publicKey }, bounds), key, bounds,
      permissionAnswer.assembleCompact, proof => ({ grant: answer.grantCompact, proof, selectedOption: answer.selectedOption }),
    ));
}

/**
 * Sign a session proof against a standard major-2 grant and a nonempty ceremony challenge.
 * @category Artifact and session profiles
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/agent-sessions.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signSessionProof } from "@bounded-authority-protocol/signer";
 * const refused = await signSessionProof({} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_report") throw new Error("expected refusal");
 * console.log("signSessionProof: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signSessionProof: malformed call refused
 * ```
 */
export function signSessionProof(input: SessionProofInput, backend: PurposeSigningBackend, options?: ProofSignOptions): Promise<ProfileSignerResult<Envelope>> {
  return profileSign("session_proof", "holder_proof", "invalid_report", backend, options, proofOptions,
    opts => {
      const { grantCompact, invocationId, targetUri, nonce, ...intent } = fields<SessionProofInput>(input, {
        ...grantAndInvocation, targetUri: text, nonce: value => text(value) && value.length > 0,
        workingDirectory: text, roots: Array.isArray, toolServers: Array.isArray, boundsDigest: nonzeroDigest, statementDigest: nonzeroDigest,
      });
      if (!v2.decodeGrant(grantCompact, opts.bounds).ok) return profileError("invalid_report");
      if (!sessionBounds.sessionArguments(intent, opts.bounds).ok) return profileError("producer_error");
      const proofId = defaultProofId(opts.proofId);
      return proofId === undefined ? profileError("producer_error") : profileOk({ grantCompact, invocationId, targetUri, nonce, intent, proofId });
    },
    (proof, key, { bounds, issuedAt }) => profileCompact(
      sessionBounds.sessionProofSigningInput({ ...proof, issuedAt, holderPublicKey: key.publicKey }, bounds), key, bounds,
      v2.assembleCompact, compact => ({ grant: proof.grantCompact, proof: compact }),
    ));
}

/**
 * Sign the host's acknowledgment of enforcement for one session invocation.
 * @category Artifact and session profiles
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/agent-sessions.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signEnforcementAcknowledgment } from "@bounded-authority-protocol/signer";
 * const refused = await signEnforcementAcknowledgment({} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_report") throw new Error("expected refusal");
 * console.log("signEnforcementAcknowledgment: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signEnforcementAcknowledgment: malformed call refused
 * ```
 */
export function signEnforcementAcknowledgment(input: EnforcementAcknowledgmentInput, backend: PurposeSigningBackend, options?: TimedSignOptions): Promise<ProfileSignerResult<SignedEnforcementAcknowledgment>> {
  return profileSign("enforcement_acknowledgment", "enforcement_acknowledgment", "invalid_report", backend, options, timedOptions,
    () => profileOk(fields<EnforcementAcknowledgmentInput>(input, {
      boundsDigest: nonzeroDigest, statementDigest: nonzeroDigest, invocationId: text, sessionId: text,
      mechanisms: value => Array.isArray(value) && value.every(item => {
        fields<sessionBounds.Mechanism>(item, { member: text, mechanism: text });
        return true;
      }),
    })),
    (acknowledgment, key, { bounds, issuedAt }) => profileCompact(
      sessionBounds.enforcementAcknowledgmentSigningInput({ ...acknowledgment, issuedAt, hostKeyId: key.keyId }, bounds),
      key, bounds, sessionBounds.assembleEnforcementAcknowledgment, compact => ({ enforcementAcknowledgment: compact }),
    ));
}

function receiptDigest(value: unknown): boolean {
  return text(value) && value.startsWith("sha-256:") && value.length === 51 &&
    nonzeroDigest(base64urlDecode(strUtf8(value.slice(8)), 32));
}

/**
 * Sign a JSON-serializable terminal receipt entry using RFC 7797.
 * @category Artifact and session profiles
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/agent-sessions.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signTerminalReceipt } from "@bounded-authority-protocol/signer";
 * const refused = await signTerminalReceipt({ contentDigest: "wrong" }, {} as never);
 * if (refused.ok || refused.error !== "invalid_terminal_receipt") throw new Error("expected refusal");
 * console.log("signTerminalReceipt: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signTerminalReceipt: malformed call refused
 * ```
 */
export function signTerminalReceipt(input: TerminalReceiptInput, backend: PurposeSigningBackend, options?: TerminalReceiptOptions): Promise<ProfileSignerResult<SignedTerminalReceipt>> {
  return profileSign("terminal_receipt", "federation_envelope", "invalid_terminal_receipt", backend, options, ["issuedAt"],
    ({ issuedAt }) => issuedAt < 0 || issuedAt > 253402300799 ? profileError("invalid_terminal_receipt")
      : profileOk(fields<TerminalReceiptInput>(input, { contentDigest: receiptDigest })),
    async ({ contentDigest }, key, { issuedAt }) => {
      const kid = key.keyId;
      if (kid.includes(".") || utf8Str(strUtf8(kid)) !== kid) return profileError("invalid_key_handle");
      const header = { alg: "EdDSA", b64: false, crit: ["b64"], kid } as const;
      const attributes = {
        algorithm: "Ed25519", content_digest: contentDigest,
        created_at: new Date(issuedAt * 1000).toISOString().replace(".000Z", "Z"),
        key_id: kid, purpose: "federation-envelope",
      } as const;
      let message: Uint8Array;
      try {
        const canonical = (value: object) => jcsEncode(jsonDecode(strUtf8(JSON.stringify(value))));
        message = signingInputMessage({ protectedSegment: base64urlEncode(canonical(header)), payloadSegment: canonical(attributes) });
      } catch {
        return profileError("invalid_key_handle");
      }
      const signed = await signAndVerify(bytes => key.sign(bytes), message, key.publicKey);
      return signed === undefined ? profileError("signing_failed") : profileOk({
        signature: { protected: header, signed_attributes: attributes, signature: utf8Str(base64urlEncode(signed)) },
      });
    });
}

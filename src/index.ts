// TypeScript signing companions for the Bounded Authority Protocol. The package
// prepares canonical protocol artifacts and checks signatures using public keys.
// Callers supply custody and choose what to send to the verifier.
export {
  signReport,
  signLocalLoopbackReport,
  signAnchor,
  signGrant,
  signKeyTransition,
} from "./api.js";
export type {
  ReportInput, AnchorInput, GrantInput, TransitionInput, SignOpts, SignerEvent,
  Envelope, AnchorCompact, GrantCompact, TransitionCompact,
} from "./api.js";
export {
  signV2Report,
  signV2Anchor,
  signV2Grant,
  signV2KeyTransition,
} from "./apiV2.js";
export type {
  V2ReportInput, V2AnchorInput, V2GrantInput, V2TransitionInput, V2SignOpts, V2SignerEvent,
  V2OperationInput, V2SelectorInput,
} from "./apiV2.js";
export {
  signV3Report,
  signV3Anchor,
  signV3AttestedGrant,
  signV3Grant,
  signV3KeyTransition,
} from "./apiV3.js";
export type {
  V3ReportInput, V3AnchorInput, V3GrantInput, V3TransitionInput, V3SignOpts, V3SignerEvent,
  Es256KeyHandle, V3AttestedGrantOptions,
} from "./apiV3.js";
// The operation and selector types of V3GrantInput (the v1 ones are the verifier package's OperationInput
// and SelectorInput; the v2 ones are V2OperationInput and V2SelectorInput above).
export type { V3OperationInput, V3SelectorInput } from "./v3.js";
export type {
  KeyHandle, KeyRole, AtomicKeyIdentity, AtomicSigningIdentity,
  SignerErrorCode, SignerResult,
} from "./handle.js";
// Build handles from caller-owned WebCrypto key pairs with non-extractable private keys.
export { ed25519KeyHandle, es256KeyHandle } from "./webcrypto.js";
export type { WebCryptoKeyLike, WebCryptoKeyPairLike, WebCryptoHandleOptions } from "./webcrypto.js";

export {
  signContentAssertion, signEs256ContentAssertion, signActionApproval, signEs256ActionApproval,
} from "./content.js";
export type {
  ActionApprovalInput, ApprovalSignOpts, ContentAssertionInput, ContentSigningEvent, ContentSignOpts,
  SignedActionApproval, SignedContentAssertion, SigningBackend, SigningKeySnapshot,
} from "./content.js";


export { signingPurpose } from "./purpose.js";
export type { SigningPurpose } from "./purpose.js";
export type { PurposeKeySnapshot, PurposeSigningBackend } from "./versioned-key.js";
export { ed25519PurposeBackend } from "./webcrypto.js";
export type { WebCryptoPurposeOptions } from "./webcrypto.js";
export type {
  AttestationSignOptions, AttestedGrantOptions, ProfileSignOptions, ProfileSignerErrorCode, ProfileSignerResult,
  ProfileSigningEvent, ProofSignOptions, RoleAttestationInput, TerminalReceiptOptions, TimedSignOptions,
} from "./profile-signing.js";

export {
  signAttestedGrant, signBudgetAssertion, signBudgetWindow, signDelegatedGrant, signOfflineGrant, signV2AttestedGrant,
} from "./profile-grants.js";
export type {
  BudgetAssertionInput, BudgetWindowInput, DelegatedGrantInput, OfflineGrantInput, SignedBudgetAssertion, SignedBudgetWindow,
} from "./profile-grants.js";
export {
  signDetachedArtifact, signEnforcementAcknowledgment, signPermissionAnswer, signQueryProjection, signSessionProof,
  signSignedResponse, signTerminalReceipt,
} from "./profile-proofs.js";
export type {
  DetachedArtifactInput, EnforcementAcknowledgmentInput, PermissionAnswerInput, QueryProjectionInput, SessionProofInput,
  SignedEnforcementAcknowledgment, SignedPermissionAnswer, SignedQueryProjection, SignedResponseCompact, SignedResponseInput,
  SignedTerminalReceipt, TerminalReceiptInput, TerminalReceiptSignature,
} from "./profile-proofs.js";
export { checkReportGrant } from "./report-grant.js";
export type { ReportGrantOptions } from "./report-grant.js";

import {
  base64urlDecode, base64urlEncode, budgetAssertion, budgetWindow, contentAssertion, delegation, detachedArtifact, offlineGrant,
  permissionAnswer, queryProjection, roleAttestation, sessionBounds, sha256, signedResponse, strUtf8, utf8Str, v2,
  verifyGrant, verifyStrict, type Result, type SigningInput, type Tagged,
} from "@bounded-authority-protocol/verifier";
import {
  checkReportGrant, ed25519PurposeBackend, signActionApproval, signAttestedGrant, signBudgetAssertion, signBudgetWindow,
  signDelegatedGrant, signDetachedArtifact, signEnforcementAcknowledgment, signOfflineGrant, signPermissionAnswer,
  signQueryProjection, signSessionProof, signSignedResponse, signTerminalReceipt, signV2AttestedGrant, signV2Grant,
  signingPurpose, type AttestedGrantOptions, type EnforcementAcknowledgmentInput, type ProfileSignerErrorCode,
  type ProfileSignerResult, type PurposeKeySnapshot, type PurposeSigningBackend, type SigningPurpose, type V2GrantInput,
} from "../../src/index.js";
import { edHandle, edKey, type EdKey } from "./keys.js";
import { edPair } from "./webcrypto-keys.js";

export const issuer = "records-issuer";
export const audience = "record-service";
export const operation = "record.read";
export const invocationId = "123e4567-e89b-42d3-a456-426614174001";
export const targetUri = "https://records.example/session";
export const issuedAt = 20;
export const options = { issuedAt, proofId: "holder-proof-1" };
export const keyId = "signing-key";
export const limits = { count: 5, value: 30, currency: "USD", windowEnd: 50, freshness: 10 };
export const b64 = (value: Uint8Array) => utf8Str(base64urlEncode(value));
export const args = (): Tagged => ({ t: "object", v: new Map([["count", { t: "int", v: 3 }]]) });
const nonce = { kind: "not_required" } as const;

export function take<T>(result: Result<T> | ProfileSignerResult<T>): T {
  if (!result.ok) throw new Error("error" in result ? result.error : "verification refused");
  return result.value;
}

export interface CustodyVersion {
  readonly key: EdKey;
  readonly keyId: string;
  readonly purposes: readonly SigningPurpose[];
}

export function custody(initial: CustodyVersion) {
  const versions = new Map([["v1", initial]]);
  const calls: ("resolve" | "sign")[] = [];
  const messages: Uint8Array[] = [];
  let current = "v1";
  const backend: PurposeSigningBackend = {
    resolve() {
      calls.push("resolve");
      const record = versions.get(current);
      if (record === undefined) throw new Error("retired");
      return { keyVersion: current, keyId: record.keyId, publicKey: record.key.publicKey, purposes: record.purposes };
    },
    sign(snapshot, purpose, message) {
      calls.push("sign");
      const record = versions.get(snapshot.keyVersion);
      if (record === undefined || record.keyId !== snapshot.keyId || !record.purposes.includes(purpose) ||
          signingPurpose(message) !== purpose) throw new Error("version or purpose refused");
      messages.push(new Uint8Array(message));
      return record.key.sign(message);
    },
  };
  return {
    backend, calls, messages,
    rotate(version: string, record: CustodyVersion) {
      versions.set(version, record);
      current = version;
    },
    retire(version: string) { versions.delete(version); },
  };
}

function message(protectedSegment: Uint8Array, payloadSegment: Uint8Array) {
  return strUtf8(utf8Str(protectedSegment) + "." + utf8Str(payloadSegment));
}

export function mint(prepared: Result<SigningInput>, key: EdKey, assemble: typeof v2.assembleCompact) {
  const input = take(prepared);
  return take(assemble(input, key.sign(message(input.protectedSegment, input.payloadSegment))));
}

export function attested(key: EdKey, subject: EdKey, role: "issuer" | "holder" = "issuer"): AttestedGrantOptions {
  const attestor = { keyId: "attestor", publicKey: key.publicKey, validFrom: 0, validBefore: 80 };
  const compact = mint(roleAttestation.attestationSigningInput({
    keyId: attestor.keyId, jti: "role-proof", subjectKeyId: keyId, subjectPublicKey: subject.publicKey,
    role, notBefore: 10, expiresAt: 60,
  }), key, roleAttestation.assembleAttestationCompact);
  return { roleAttestation: { compact, attestor, now: issuedAt } };
}

export function grants(holder: EdKey): V2GrantInput {
  return {
    issuer, grantId: "records-grant", audiences: [audience], issuedAt: 10, notBefore: 11, expiresAt: 60,
    holderThumbprint: holder.thumbprint,
    operations: [
      { name: operation, selectors: [{ kind: "equals", path: ["count"], value: { t: "int", v: 3 } }] },
      { name: "query.list", selectors: ["all"] }, { name: "ba.acp.session.create", selectors: ["all"] },
      { name: "ba.acp.permission.approve", selectors: ["all"] },
    ],
  };
}

function historical(key: EdKey) {
  return { keyId, publicKey: key.publicKey, validFrom: 0, validBefore: null };
}

function expected(key: EdKey) {
  return { issuer, audience, evaluationTime: issuedAt, clockSkew: 0, trustedIssuer: { keyId, publicKey: key.publicKey } };
}

interface ProfileCase {
  readonly kind: string;
  readonly purpose: SigningPurpose;
  readonly error: ProfileSignerErrorCode;
  readonly key: EdKey;
  readonly input: object;
  readonly opts: object;
  readonly extraAccepted: boolean;
  readonly invoke: (backend: PurposeSigningBackend, input?: unknown, opts?: unknown) => Promise<ProfileSignerResult<unknown>>;
  readonly verify: (result: unknown) => boolean;
}

function profile<I extends object, O extends object, T>(config: {
  kind: string; purpose: SigningPurpose; error: ProfileSignerErrorCode; key: EdKey; input: I; opts: O; extraAccepted?: boolean;
  signer: (input: I, backend: PurposeSigningBackend, options: O) => Promise<ProfileSignerResult<T>>;
  verify: (value: T) => boolean;
}): ProfileCase {
  return {
    ...config, extraAccepted: config.extraAccepted ?? false,
    invoke: (backend, input = config.input, opts = config.opts) => config.signer(input as I, backend, opts as O),
    verify: value => config.verify(value as T),
  };
}

export async function profileCases() {
  const root = edKey(), holder = edKey(), host = edKey(), attestor = edKey(), next = edKey();
  const grantInput = grants(holder);
  const rootKey = historical(root);
  const rootCustody = custody({ key: root, keyId, purposes: ["offline_grant"] });
  const trusted = expected(root);
  const grant = take(await signV2Grant(grantInput, edHandle(root, { keyId, role: "issuer" }))).grant;
  const offlineInput = { ...grantInput, limits };
  const offline = take(await signOfflineGrant(offlineInput, rootCustody.backend)).grant;
  const attestation = attested(attestor, root);
  const record = { amount: 1, unit: "count", endpoint: "records", eventTime: issuedAt,
    grantId: grantInput.grantId, invocationId, operation, sequence: 1 };
  const recordBytes = take(detachedArtifact.consumptionRecord.encode(record));
  const artifact = { grantCompact: offline, invocationId, operation, castArguments: args(),
    artifactDigest: take(detachedArtifact.artifactDigest(recordBytes)), artifactFormat: "io.bounded-authority/consumption-record" };
  const detachedContext = { ...trusted, proofMaxAge: 15, nonce };
  const query: queryProjection.NormalizedQuery = {
    resource: "records", field: "list", arguments: [["count", ["integer", 3]]],
    filter: ["true"], selections: [["name"]], sort: [], page: {},
  };
  const queryInput = { grantCompact: grant, invocationId, operation: "query.list", query };
  const request = { sessionId: "session-1", operation, castArguments: args() };
  const permissionInput = { grantCompact: grant, proofId: options.proofId, invocationId, request, selectedOption: "once", nonce: "challenge" };
  const sandboxBounds: sessionBounds.SandboxBounds = {
    fileSystemRoots: [{ path: "/work", mode: "read" }], commandPatterns: [], networkDestinations: [],
  };
  const statement = mint(sessionBounds.boundsStatementSigningInput({
    issuerKeyId: keyId, issuer, audience, buildIdentity: "build-1", decisionId: "request-1",
    nonce: "challenge", issuedAt: 10, notBefore: 11, expiresAt: 60, sandboxBounds,
  }), root, sessionBounds.assembleBoundsStatement);
  const statementContext = { trustedIssuer: rootKey, issuer, audience, buildIdentity: "build-1", decisionId: "request-1",
    nonce: "challenge", evaluationTime: issuedAt, clockSkew: 0, seenNonces: [] };
  const checkedStatement = take(sessionBounds.checkBoundsStatement(statement, statementContext));
  const working = { workingDirectory: "/work/folder", roots: [{ path: "/work/folder", mode: "read" as const }], toolServers: [] };
  const intent = { ...working, boundsDigest: checkedStatement.boundsDigest, statementDigest: checkedStatement.statementDigest };
  const sessionInput = { ...intent, grantCompact: grant, targetUri, invocationId, nonce: "challenge" };
  const ack: EnforcementAcknowledgmentInput = {
    boundsDigest: intent.boundsDigest, statementDigest: intent.statementDigest, invocationId, sessionId: request.sessionId,
    mechanisms: [
      { member: "/publication", mechanism: "deny-all" }, { member: "/network_destinations", mechanism: "deny-all" },
      { member: "/file_system_roots", mechanism: "filesystem-mediation" }, { member: "/file_system_roots/0", mechanism: "filesystem-mediation" },
      { member: "/command_patterns", mechanism: "deny-all" },
    ],
  };
  const delegatedInput = { ...grants(next), grantId: "child-grant", parentCompact: offline, depth: 0, offline: null };
  const withdrawalFormat = "io.bounded-authority/withdrawal-list";
  const withdrawalContent = take(delegation.withdrawalContent(sha256(offline), []));
  const withdrawalAssertion = mint(contentAssertion.assertionSigningInput({
    attestorKeyId: keyId, jti: "withdrawals", iss: issuer, aud: audience, sub: b64(sha256(offline)),
    profile: withdrawalFormat, profileDigest: sha256(strUtf8(withdrawalFormat)),
    contentDigest: take(contentAssertion.contentDigest(withdrawalContent)), gen: 1, prev: new Uint8Array(32),
    iat: 15, nbf: 15, exp: 60,
  }), root, contentAssertion.assembleCompact);
  const grantDigest = sha256(grant);
  const budget = { jti: "spend", iss: issuer, aud: audience, grantDigest, currency: "USD", cap: 100, spent: 25,
    seq: 1, windowStart: 15, windowEnd: 55, iat: 16 };
  const allotment = { jti: "window", iss: issuer, aud: audience, budget: "operations", unit: "requests", grantDigest,
    allot: 10, seq: 1, windowStart: 15, windowEnd: 55, iat: 16, nbf: 17, exp: 50 };
  const response = { iss: issuer, aud: audience, iat: issuedAt, status: 200, content: strUtf8("catalogue"),
    requestDigest: sha256(strUtf8("request")), contextDigest: sha256(strUtf8("context")), provenance: ["source=records"] };
  const receipt = { contentDigest: "sha-256:" + b64(sha256(strUtf8("terminal content"))) };

  const cases = [
    profile({ kind: "offline_grant", purpose: "offline_grant", error: "invalid_grant", key: root,
      input: offlineInput, opts: attestation, signer: signOfflineGrant,
      verify: value => offlineGrant.verifyGrant(value.grant, trusted.trustedIssuer, trustedWithoutKey(trusted)).ok }),
    profile({ kind: "delegated_grant", purpose: "delegated_grant", error: "invalid_grant", key: holder,
      input: delegatedInput, opts: {}, signer: signDelegatedGrant,
      verify: value => delegation.checkChain({ grants: [offline, value.grant], withdrawalContent, withdrawalAssertion },
        { rootKeys: [rootKey], issuer, audience, maxDepth: 2, maxWithdrawalAge: 10, evaluationTime: issuedAt, clockSkew: 0 }).ok }),
    profile({ kind: "budget_assertion", purpose: "budget_assertion", error: "invalid_budget_assertion", key: root,
      input: budget, opts: attestation, signer: signBudgetAssertion,
      verify: value => {
        const facts = take(budgetAssertion.verify(value.budgetAssertion, grant, { rootKeys: [rootKey], issuer, audience, minSeq: 1, now: issuedAt }));
        const headroom = budgetAssertion.headroom(value.budgetAssertion, facts, 25);
        return headroom.ok && headroom.value === 50 && !budgetAssertion.headroom(value.budgetAssertion, facts, 76).ok;
      } }),
    profile({ kind: "budget_window", purpose: "budget_window", error: "invalid_budget_window", key: root,
      input: allotment, opts: attestation, extraAccepted: true, signer: signBudgetWindow,
      verify: value => {
        const facts = take(budgetWindow.verifyAttestation(value.budgetWindow, { attestor: rootKey, issuer, audience,
          budget: allotment.budget, unit: allotment.unit, grantDigest, minSeq: 1, maxAge: 10, now: issuedAt }));
        const headroom = budgetWindow.allotmentHeadroom(facts, 8);
        return headroom.ok && headroom.value === 2 && !budgetWindow.allotmentHeadroom(facts, 11).ok;
      } }),
    profile({ kind: "signed_response", purpose: "signed_response", error: "invalid_signed_response", key: root,
      input: response, opts: {}, extraAccepted: true, signer: signSignedResponse,
      verify: value => signedResponse.verifyResponse(value.signedResponse, { responder: rootKey, issuer, audience,
        status: response.status, content: response.content, requestDigest: response.requestDigest, contextDigest: response.contextDigest }).ok }),
    profile({ kind: "detached_artifact", purpose: "artifact_proof", error: "invalid_report", key: holder,
      input: artifact, opts: options, extraAccepted: true, signer: signDetachedArtifact,
      verify: value => detachedArtifact.consumptionRecord.check(value.grant, value.proof, recordBytes, { ...detachedContext, record, castArguments: args() }).ok &&
        !detachedArtifact.checkEnvelope(value.grant, value.proof, { ...detachedContext, invocationId, operation, castArguments: args(),
          artifactDigest: artifact.artifactDigest, artifactFormat: artifact.artifactFormat }).ok }),
    profile({ kind: "query_projection", purpose: "artifact_proof", error: "invalid_report", key: holder,
      input: queryInput, opts: options, signer: signQueryProjection,
      verify: value => {
        const castArguments = take(queryProjection.decode(value.artifact));
        return detachedArtifact.checkEnvelope(value.grant, value.proof, { ...detachedContext, invocationId, operation: queryInput.operation,
          castArguments, artifactFormat: "io.bounded-authority/query-projection",
          artifactDigest: take(detachedArtifact.artifactDigest(value.artifact)) }).ok;
      } }),
    profile({ kind: "permission_answer", purpose: "permission_answer_proof", error: "invalid_report", key: holder,
      input: permissionInput, opts: { issuedAt }, signer: signPermissionAnswer,
      verify: value => permissionAnswer.checkEnvelope(value, { ...detachedContext, invocationId, request,
        allowedOptions: ["once", "deny"], nonce: { kind: "required", value: permissionInput.nonce } }).ok }),
    profile({ kind: "session_proof", purpose: "holder_proof", error: "invalid_report", key: holder,
      input: sessionInput, opts: options, signer: signSessionProof,
      verify: value => sessionBounds.checkSessionProof(value, { trustedIssuer: trusted.trustedIssuer, issuer, audience, targetUri,
        invocationId, proofMaxAge: 15, intent, boundsStatement: statement, statementContext }).ok }),
    profile({ kind: "enforcement_acknowledgment", purpose: "enforcement_acknowledgment", error: "invalid_report", key: host,
      input: ack, opts: { issuedAt }, signer: signEnforcementAcknowledgment,
      verify: value => sessionBounds.checkEnforcementAcknowledgment(value.enforcementAcknowledgment, {
        trustedHost: historical(host), invocationId, sessionId: request.sessionId, boundsStatement: statement,
        statementContext, sessionContext: working }).ok }),
    profile({ kind: "terminal_receipt", purpose: "federation_envelope", error: "invalid_terminal_receipt", key: host,
      input: receipt, opts: { issuedAt }, signer: signTerminalReceipt,
      verify: value => {
        const entry = value.signature;
        const message = strUtf8(b64(strUtf8(JSON.stringify(entry.protected))) + "." + JSON.stringify(entry.signed_attributes));
        const signature = base64urlDecode(strUtf8(entry.signature));
        return signingPurpose(message) === "federation_envelope" && verifyStrict(message, signature, host.publicKey);
      } }),
    profile({ kind: "attested_grant", purpose: "grant", error: "invalid_grant", key: root,
      input: { ...grantInput, operations: [{ name: operation, selectors: ["all" as const] }] }, opts: attestation, signer: signAttestedGrant,
      verify: value => verifyGrant(value.grant, trusted.trustedIssuer, trustedWithoutKey(trusted)).ok }),
    profile({ kind: "v2_attested_grant", purpose: "grant", error: "invalid_grant", key: root,
      input: grantInput, opts: attestation, signer: signV2AttestedGrant,
      verify: value => v2.verifyGrant(value.grant, trusted.trustedIssuer, trustedWithoutKey(trusted)).ok }),
  ];
  return { cases, root, holder, host, next, attestor, receipt, grant, offline, grantInput, delegatedInput, trusted };
}

function trustedWithoutKey({ issuer, audience, evaluationTime, clockSkew }: ReturnType<typeof expected>) {
  return { issuer, audience, evaluationTime, clockSkew };
}

export async function runProfiles() {
  const { cases, grant, holder, receipt } = await profileCases();
  const checks: Record<string, boolean> = {};
  for (const entry of cases) {
    const { backend, messages } = custody({ key: entry.key, keyId, purposes: [entry.purpose] });
    const result = await entry.invoke(backend);
    checks[entry.kind] = result.ok && entry.verify(result.value) && signingPurpose(messages[0]!) === entry.purpose;
  }
  checks.report_grant = checkReportGrant({ grantCompact: grant, method: "POST", targetUri, invocationId, operation, castArguments: args() },
    { major: 2, holderPublicKey: holder.publicKey, issuedAt }).ok;

  const pair = await edPair(false);
  const made = take(await ed25519PurposeBackend(pair, { keyId, keyVersion: "web-1", purposes: ["federation_envelope"] }));
  const signed = await signTerminalReceipt(receipt, made, { issuedAt });
  const refused = await signBudgetWindow({ jti: "window", iss: issuer, aud: audience, budget: "ops", unit: "requests",
    grantDigest: sha256(grant), allot: 1, seq: 1, windowStart: 15, windowEnd: 40, iat: 16, nbf: 17, exp: 35 }, made);
  checks.webcrypto_purpose = signed.ok && !refused.ok && refused.error === "invalid_key_handle";
  const record = { requestId: "record-publish", revisionDigest: sha256(strUtf8("revision")), subject: "catalogue",
    action: "publish", resources: ["records"], approverRole: "reviewer" };
  const approval = custody({ key: holder, keyId, purposes: ["action_approval"] });
  const approved = await signActionApproval({ record, jti: "approval-1", iss: issuer, aud: audience, iat: 15, nbf: 16, exp: 30 }, {
    async resolve() { return { ...await approval.backend.resolve(), suite: "eddsa", approverRole: "reviewer" }; },
    async sign(snapshot, message) { return approval.backend.sign({ ...snapshot, purposes: ["action_approval"] }, "action_approval", message); },
  });
  checks.approval_purpose = approved.ok && signingPurpose(approval.messages[0]!) === "action_approval";
  return checks;
}

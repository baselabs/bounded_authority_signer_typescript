import {
  budgetAssertion, budgetWindow, delegation, offlineGrant, v2, type Tagged,
} from "@bounded-authority-protocol/verifier";
import { produceGrant, type GrantCompact, type GrantInput } from "./api.js";
import { produceV2Grant, toProducerOperations, type V2GrantInput, type V2SelectorInput } from "./apiV2.js";
import { bytes, dataObject, nonzeroDigest, fields, integer, strings, text } from "./capture.js";
import {
  profileCompact, profileError, profileOk, profileSign, type AttestationSignOptions, type AttestedGrantOptions,
  type ProfileSignOptions, type ProfileSignerResult,
} from "./profile-signing.js";
import { selectorsHoldIntegralFloat } from "./selector-value.js";
import { assemblers } from "./sign.js";
import type { PurposeSigningBackend } from "./versioned-key.js";

/**
 * Offline grant fields, with the issuer key ID supplied by custody.
 * @category Profile inputs
 */
export interface OfflineGrantInput extends V2GrantInput {
  /** Signed offline use ceilings. */
  readonly limits: offlineGrant.Limits;
}

/**
 * Delegated grant fields, with the parent holder key supplied by custody.
 * @category Profile inputs
 */
export interface DelegatedGrantInput extends V2GrantInput {
  /** Exact parent grant compact. */
  readonly parentCompact: Uint8Array;
  /** Remaining delegated depth. */
  readonly depth: number;
  /** Signed offline ceilings, or null for a child without offline use. */
  readonly offline: offlineGrant.Limits | null;
}

/**
 * Cumulative spend assertion fields, with the key ID supplied by custody.
 * @category Profile inputs
 */
export type BudgetAssertionInput = Omit<budgetAssertion.Assertion, "keyId">;

/**
 * Budget window fields, with the attestor key ID supplied by custody.
 * @category Profile inputs
 */
export type BudgetWindowInput = Omit<budgetWindow.BudgetWindow, "attestorKeyId">;

/**
 * A signed cumulative spend assertion.
 * @category Signing results
 */
export interface SignedBudgetAssertion {
  /** Exact ASCII compact JWS. */
  readonly budgetAssertion: Uint8Array;
}

/**
 * A signed budget window attestation.
 * @category Signing results
 */
export interface SignedBudgetWindow {
  /** Exact ASCII compact JWS. */
  readonly budgetWindow: Uint8Array;
}

function tagged(value: unknown): value is Tagged {
  if (!dataObject(value)) return false;
  const node = value as Partial<Tagged>;
  switch (node.t) {
    case "null": return true;
    case "bool": return typeof node.v === "boolean";
    case "int": return integer(node.v);
    case "float": return Number.isFinite(node.v);
    case "string": return bytes(node.v);
    case "array": return Array.isArray(node.v) && node.v.every(tagged);
    case "object": return node.v instanceof Map && [...node.v.values()].every(tagged);
    default: return false;
  }
}

function selector(value: unknown, major: 1 | 2): boolean {
  if (value === "all") return true;
  if (!dataObject(value)) return false;
  const input = value as V2SelectorInput & object;
  const keys = Reflect.ownKeys(input);
  const valued = (member: "value" | "values") =>
    keys.length === 3 && keys.every(key => key === "kind" || key === "path" || key === member);
  switch (input.kind) {
    case "all": return keys.length === 1;
    case "equals": return valued("value") && strings(input.path) && tagged(input.value);
    case "one_of": return valued("values") && strings(input.path) && Array.isArray(input.values) && input.values.every(tagged);
    case "gte":
    case "lte": return major === 2 && valued("value") && strings(input.path) && tagged(input.value) &&
      (input.value.t === "int" || input.value.t === "float");
    default: return false;
  }
}

/** The field checks of a captured grant. Major 3 takes the major-2 selector kinds. @internal */
export const grantFields = (major: 1 | 2) => ({
  issuer: text, grantId: text, audiences: strings, issuedAt: integer, notBefore: integer, expiresAt: integer, holderThumbprint: text,
  operations: (value: unknown) => Array.isArray(value) && value.every((op: V2GrantInput["operations"][number]) =>
    dataObject(op) && Reflect.ownKeys(op).every(key => key === "name" || key === "selectors") &&
    text(op.name) && Array.isArray(op.selectors) && op.selectors.every(value => selector(value, major))),
});

function limits(value: unknown): boolean {
  fields<offlineGrant.Limits>(value, { count: integer, currency: text, value: integer, windowEnd: integer, freshness: integer });
  return true;
}

function capturedGrant<T extends GrantInput | V2GrantInput>(grant: T): ProfileSignerResult<T> {
  return selectorsHoldIntegralFloat(grant.operations) ? profileError("producer_error") : profileOk(grant);
}

/**
 * Sign an offline grant with an Ed25519 issuer key permitted to sign offline grants.
 * @category Grant and budget profiles
 * @see [Sign offline grants and budgets](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/offline-delegation.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signOfflineGrant } from "@bounded-authority-protocol/signer";
 * const refused = await signOfflineGrant({} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_grant") throw new Error("expected refusal");
 * console.log("signOfflineGrant: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signOfflineGrant: malformed call refused
 * ```
 */
export function signOfflineGrant(input: OfflineGrantInput, backend: PurposeSigningBackend, options?: AttestationSignOptions): Promise<ProfileSignerResult<GrantCompact>> {
  return profileSign("offline_grant", "offline_grant", "invalid_grant", backend, options, ["bounds", "roleAttestation"],
    () => capturedGrant(fields<OfflineGrantInput>(input, { ...grantFields(2), limits })),
    ({ limits, operations, audiences, ...grant }, key, { bounds }) => profileCompact(
      offlineGrant.grantSigningInput({ ...grant, audiences: [...audiences], operations: toProducerOperations(operations), limits, keyId: key.keyId }, bounds),
      key, bounds, offlineGrant.assembleCompact, compact => ({ grant: compact }),
    ));
}

/**
 * Sign a child grant with the parent holder's Ed25519 key.
 * @category Grant and budget profiles
 * @see [Sign offline grants and budgets](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/offline-delegation.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signDelegatedGrant } from "@bounded-authority-protocol/signer";
 * const refused = await signDelegatedGrant({} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_grant") throw new Error("expected refusal");
 * console.log("signDelegatedGrant: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signDelegatedGrant: malformed call refused
 * ```
 */
export function signDelegatedGrant(input: DelegatedGrantInput, backend: PurposeSigningBackend, options?: ProfileSignOptions): Promise<ProfileSignerResult<GrantCompact>> {
  return profileSign("delegated_grant", "delegated_grant", "invalid_grant", backend, options, ["bounds"],
    () => capturedGrant(fields<DelegatedGrantInput>(input, {
      ...grantFields(2), parentCompact: bytes, depth: integer, offline: value => value === null || limits(value),
    })),
    ({ operations, audiences, ...grant }, key, { bounds }) => profileCompact(
      delegation.grantSigningInput({ ...grant, audiences: [...audiences], operations: toProducerOperations(operations), signerPublicKey: key.publicKey }, bounds),
      key, bounds, delegation.assembleCompact, compact => ({ grant: compact }),
    ));
}

/**
 * Sign a cumulative spend assertion with an Ed25519 issuer key.
 * @category Grant and budget profiles
 * @see [Sign offline grants and budgets](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/offline-delegation.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signBudgetAssertion } from "@bounded-authority-protocol/signer";
 * const refused = await signBudgetAssertion({} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_budget_assertion") throw new Error("expected refusal");
 * console.log("signBudgetAssertion: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signBudgetAssertion: malformed call refused
 * ```
 */
export function signBudgetAssertion(input: BudgetAssertionInput, backend: PurposeSigningBackend, options?: AttestationSignOptions): Promise<ProfileSignerResult<SignedBudgetAssertion>> {
  return profileSign("budget_assertion", "budget_assertion", "invalid_budget_assertion", backend, options, ["bounds", "roleAttestation"],
    () => profileOk(fields<BudgetAssertionInput>(input, {
      jti: text, iss: text, aud: text, grantDigest: nonzeroDigest, currency: text,
      cap: integer, spent: integer, seq: integer, windowStart: integer, windowEnd: integer, iat: integer,
    })),
    (assertion, key, { bounds }) => profileCompact(
      budgetAssertion.signingInput({ ...assertion, keyId: key.keyId }, bounds), key, bounds,
      budgetAssertion.assembleCompact, compact => ({ budgetAssertion: compact }),
    ));
}

/**
 * Sign a budget allotment for a specific window with an Ed25519 attestor key.
 * @category Grant and budget profiles
 * @see [Sign offline grants and budgets](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/how-to/offline-delegation.md)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signBudgetWindow } from "@bounded-authority-protocol/signer";
 * const refused = await signBudgetWindow({} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_budget_window") throw new Error("expected refusal");
 * console.log("signBudgetWindow: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signBudgetWindow: malformed call refused
 * ```
 */
export function signBudgetWindow(input: BudgetWindowInput, backend: PurposeSigningBackend, options?: AttestationSignOptions): Promise<ProfileSignerResult<SignedBudgetWindow>> {
  return profileSign("budget_window", "budget_window", "invalid_budget_window", backend, options, ["bounds", "roleAttestation"],
    () => profileOk(fields<BudgetWindowInput>(input, {
      jti: text, iss: text, aud: text, budget: text, unit: text, grantDigest: nonzeroDigest,
      allot: integer, seq: integer, windowStart: integer, windowEnd: integer, iat: integer, nbf: integer, exp: integer,
    }, {}, true)),
    (window, key, { bounds }) => profileCompact(
      budgetWindow.attestationSigningInput({ ...window, attestorKeyId: key.keyId }, bounds), key, bounds,
      budgetWindow.assembleCompact, compact => ({ budgetWindow: compact }),
    ));
}

/**
 * Sign a major-1 grant after checking a required issuer-role attestation.
 * @category Grant and budget profiles
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/key-custody.md#require-an-issuer-role-attestation)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signAttestedGrant } from "@bounded-authority-protocol/signer";
 * const refused = await signAttestedGrant({} as never, {} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_role_attestation") throw new Error("expected refusal");
 * console.log("signAttestedGrant: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signAttestedGrant: malformed call refused
 * ```
 */
export function signAttestedGrant(input: GrantInput, backend: PurposeSigningBackend, options: AttestedGrantOptions): Promise<ProfileSignerResult<GrantCompact>> {
  return profileSign("attested_grant", "grant", "invalid_grant", backend, options, ["bounds", "roleAttestation"],
    () => capturedGrant(fields<GrantInput>(input, grantFields(1))),
    (grant, key, { bounds }) => profileCompact(
      produceGrant(grant, key.keyId, bounds), key, bounds, assemblers.standard, compact => ({ grant: compact }),
    ), true);
}

/**
 * Sign a major-2 grant after checking a required issuer-role attestation.
 * @category Grant and budget profiles
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/key-custody.md#require-an-issuer-role-attestation)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signV2AttestedGrant } from "@bounded-authority-protocol/signer";
 * const refused = await signV2AttestedGrant({} as never, {} as never, {} as never);
 * if (refused.ok || refused.error !== "invalid_role_attestation") throw new Error("expected refusal");
 * console.log("signV2AttestedGrant: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * signV2AttestedGrant: malformed call refused
 * ```
 */
export function signV2AttestedGrant(input: V2GrantInput, backend: PurposeSigningBackend, options: AttestedGrantOptions): Promise<ProfileSignerResult<GrantCompact>> {
  return profileSign("v2_attested_grant", "grant", "invalid_grant", backend, options, ["bounds", "roleAttestation"],
    () => capturedGrant(fields<V2GrantInput>(input, grantFields(2))),
    (grant, key, { bounds }) => profileCompact(
      produceV2Grant(grant, key.keyId, bounds), key, bounds, v2.assembleCompact, compact => ({ grant: compact }),
    ), true);
}

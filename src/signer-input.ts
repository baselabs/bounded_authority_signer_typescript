// Private copies of the input and options of the KeyHandle signers, taken before custody is resolved,
// so that one call validates, signs and returns the same values. Members are read by name and once
// each: any object with the documented members works, as it always has. Data that cannot be copied
// (cyclic or malformed nodes) is producer_error, the closed error the producers give for it.
import type { Bounds, Tagged } from "@bounded-authority-protocol/verifier";
import type { AnchorInput, GrantInput, ReportInput, SignOpts, TransitionInput } from "./api.js";
import { err, ok, type SignerResult } from "./handle.js";

const isStr = (v: unknown): v is string => typeof v === "string" && v.length > 0;
const isU8 = (v: unknown, n?: number): v is Uint8Array => v instanceof Uint8Array && (n === undefined || v.length === n);

function copyArray(source: unknown, copyItem: (item: unknown) => unknown): unknown[] {
  if (!Array.isArray(source)) throw new TypeError("array required");
  return Array.from(source as readonly unknown[], (item) => copyItem(item));
}

// A node reached twice is copied once, so shared structure stays shared; a node inside itself throws.
function copyTagged(source: unknown, seen: Map<object, unknown>): unknown {
  if (source === null || typeof source !== "object") throw new TypeError("tagged value required");
  if (seen.has(source)) {
    const known = seen.get(source);
    if (known === undefined) throw new TypeError("cyclic data");
    return known;
  }
  seen.set(source, undefined);
  const { t, v } = source as { readonly t?: unknown; readonly v?: unknown };
  let copy: object;
  if (v === undefined || t === "null") copy = { t };
  else if (v instanceof Uint8Array) copy = { t, v: new Uint8Array(v) };
  else if (Array.isArray(v)) copy = { t, v: copyArray(v, (item) => copyTagged(item, seen)) };
  else if (v instanceof Map) {
    copy = { t, v: new Map(Array.from(v as ReadonlyMap<unknown, unknown>, ([key, item]) => [key, copyTagged(item, seen)] as const)) };
  } else if (typeof v === "object") throw new TypeError("tagged value required");
  else copy = { t, v };
  seen.set(source, copy);
  return copy;
}

function copySelector(source: unknown, seen: Map<object, unknown>): unknown {
  if (source === "all") return source;
  if (source === null || typeof source !== "object") throw new TypeError("selector required");
  const { kind, path, value, values } = source as Readonly<Record<"kind" | "path" | "value" | "values", unknown>>;
  switch (kind) {
    case "equals":
    case "lte":
    case "gte": return { kind, path: copyArray(path, (segment) => segment), value: copyTagged(value, seen) };
    case "one_of": return { kind, path: copyArray(path, (segment) => segment), values: copyArray(values, (item) => copyTagged(item, seen)) };
    default: return { kind }; // "all", or a kind the producer refuses
  }
}

function copyOperations(source: readonly unknown[]): unknown[] {
  const seen = new Map<object, unknown>();
  return copyArray(source, (operation) => {
    const { name, selectors } = operation as { readonly name: unknown; readonly selectors: unknown };
    return { name, selectors: copyArray(selectors, (selector) => copySelector(selector, seen)) };
  });
}

/** @internal */
export function captureReport(source: ReportInput, requireNonce = false): SignerResult<ReportInput> {
  const { grantCompact, operation, method, targetUri, invocationId, castArguments, nonce } = (source ?? {}) as Partial<ReportInput>;
  if (!isU8(grantCompact) || !isStr(operation) || !isStr(method) || !isStr(targetUri) || !isStr(invocationId) ||
      castArguments === undefined || (nonce !== undefined && typeof nonce !== "string") || (requireNonce && !isStr(nonce))) {
    return err("invalid_report");
  }
  try {
    return ok({
      grantCompact: new Uint8Array(grantCompact), operation, method, targetUri, invocationId,
      castArguments: copyTagged(castArguments, new Map()) as Tagged, ...(nonce === undefined ? {} : { nonce }),
    });
  } catch {
    return err("producer_error");
  }
}

/** The members every major's grant has; only the selector kinds of its operations differ. */
type AnyGrantInput = Omit<GrantInput, "operations"> & { readonly operations: readonly unknown[] };

/** @internal */
export function captureGrant<G extends AnyGrantInput>(source: G): SignerResult<G> {
  const { issuer, grantId, audiences, issuedAt, notBefore, expiresAt, holderThumbprint, operations } = (source ?? {}) as Partial<AnyGrantInput>;
  if (!isStr(issuer) || !isStr(grantId) || !Array.isArray(audiences) || ![issuedAt, notBefore, expiresAt].every(Number.isInteger) ||
      !isStr(holderThumbprint) || !Array.isArray(operations)) {
    return err("invalid_grant");
  }
  try {
    const grant = {
      issuer, grantId, audiences: copyArray(audiences, (audience) => audience), issuedAt, notBefore, expiresAt, holderThumbprint,
      operations: copyOperations(operations),
    };
    return ok(grant as unknown as G);
  } catch {
    return err("producer_error");
  }
}

/** @internal */
export function captureAnchor(source: AnchorInput): SignerResult<AnchorInput> {
  const { anchorId, chainId, sequence, chainHash } = (source ?? {}) as Partial<AnchorInput>;
  if (!isStr(anchorId) || !isStr(chainId) || sequence === undefined || !Number.isInteger(sequence) || !isU8(chainHash, 32)) {
    return err("invalid_anchor");
  }
  return ok({ anchorId, chainId, sequence, chainHash: new Uint8Array(chainHash) });
}

/** @internal */
export function captureTransition(source: TransitionInput, keyWidth: 32 | 65): SignerResult<TransitionInput> {
  const { transitionId, chainId, effectiveAt, nextKeyId, nextPublicKey } = (source ?? {}) as Partial<TransitionInput>;
  if (!isStr(transitionId) || !isStr(chainId) || effectiveAt === undefined || !Number.isInteger(effectiveAt) ||
      !isStr(nextKeyId) || !isU8(nextPublicKey, keyWidth)) {
    return err("invalid_transition");
  }
  return ok({ transitionId, chainId, effectiveAt, nextKeyId, nextPublicKey: new Uint8Array(nextPublicKey) });
}

/** The values a signer reads after custody answers. A malformed `bounds` stays as given: the producers refuse it. @internal */
export function captureSignOptions(source: Pick<SignOpts, "bounds" | "issuedAt" | "proofId" | "anchoredAt">) {
  const { bounds, issuedAt, proofId, anchoredAt } = source;
  const overrides: unknown = bounds?.overrides;
  const ownBounds: Bounds | undefined = bounds !== undefined && overrides instanceof Map
    ? { maximum: bounds.maximum, overrides: new Map(overrides as Bounds["overrides"]) }
    : bounds;
  return { bounds: ownBounds, issuedAt, proofId, anchoredAt };
}

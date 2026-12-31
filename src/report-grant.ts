import {
  base64urlDecode, decodeGrant, delegation, jsonDecode, matchAll, offlineGrant, parseSelector,
  publicKeyThumbprintRaw, requestDigest, utf8Str, v2, v3, type Bounds, type Tagged,
} from "@bounded-authority-protocol/verifier";
import type { ReportInput } from "./api.js";
import { bytes, fields, integer, ownBounds, text, dataObject } from "./capture.js";
import { ed25519Key, ownValue } from "./handle.js";
import { profileError, profileOk, type ProfileSignerResult } from "./profile-signing.js";

/**
 * Expected public holder and time used for report grant preflight.
 * @category Signing options
 */
export interface ReportGrantOptions {
  /** Protocol contract major. Use 1 for the local-loopback profile. */
  readonly major: 1 | 2 | 3;
  /** Raw Ed25519 or uncompressed P-256 holder public key for the selected major. */
  readonly holderPublicKey: Uint8Array;
  /** Intended proof issuance time in Unix seconds. */
  readonly issuedAt: number;
  /** Tighten the verifier's bounds. */
  readonly bounds?: Bounds;
}

function grantPayload(compact: Uint8Array, bounds?: Bounds): Tagged {
  const first = compact.indexOf(46);
  const second = compact.indexOf(46, first + 1);
  return jsonDecode(base64urlDecode(compact.subarray(first + 1, second)), bounds);
}

function operationSelectors(payload: Tagged, operation: string): readonly Tagged[] | undefined {
  const operations = payload.t === "object" ? payload.v.get("operations") : undefined;
  if (operations?.t !== "array") return undefined;
  for (const op of operations.v) {
    if (op.t !== "object") continue;
    const name = op.v.get("name");
    const selectors = op.v.get("selectors");
    if (name?.t === "string" && utf8Str(name.v) === operation && selectors?.t === "array") return selectors.v;
  }
  return undefined;
}

/**
 * Check that a decoded grant covers the intended holder, issue time, operation and typed arguments.
 * This pure preflight does not check signatures or trust and confers no execution authority.
 *
 * @category Report preflight
 * @see [Integrator guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/tutorials/getting-started.md#check-grant-coverage-before-signing)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { checkReportGrant } from "@bounded-authority-protocol/signer";
 * const checked = checkReportGrant({} as never, { major: 2, holderPublicKey: new Uint8Array(32), issuedAt: 10 });
 * if (checked.ok || checked.error !== "invalid_report") throw new Error("expected refusal");
 * console.log("checkReportGrant: malformed call refused");
 * ```
 * <!-- readme-output -->
 * ```text
 * checkReportGrant: malformed call refused
 * ```
 */
export function checkReportGrant(report: ReportInput, options: ReportGrantOptions): ProfileSignerResult<void> {
  try {
    const input = fields<ReportInput>(report, {
      grantCompact: bytes, operation: text, method: text, targetUri: text, invocationId: text, castArguments: dataObject,
    }, { nonce: text }, true);
    if (!dataObject(options) || Reflect.ownKeys(options).some(k =>
      k !== "major" && k !== "holderPublicKey" && k !== "issuedAt" && k !== "bounds")) return profileError("invalid_report");
    const major = ownValue(options, "major");
    const rawKey = ownValue(options, "holderPublicKey");
    const issuedAt = ownValue(options, "issuedAt");
    if ((major !== 1 && major !== 2 && major !== 3) || !bytes(rawKey) || !integer(issuedAt)) return profileError("invalid_report");
    const publicKey = new Uint8Array(rawKey);
    const bounds = Object.hasOwn(options, "bounds") ? ownBounds(ownValue(options, "bounds")) : undefined;
    const digestRequest = major === 1 ? requestDigest : major === 2 ? v2.requestDigest : v3.requestDigest;
    if (!digestRequest(input.operation, input.castArguments, bounds).ok) return profileError("invalid_report");
    const compact = input.grantCompact;
    const decode = major === 1 ? decodeGrant : major === 2 ? v2.decodeGrant : v3.decodeGrant;
    const ordinary = decode(compact, bounds);
    const offline = !ordinary.ok && major === 2 ? offlineGrant.decodeGrant(compact, bounds) : undefined;
    const delegated = !ordinary.ok && !offline?.ok && major === 2 ? delegation.decodeGrant(compact, bounds) : undefined;
    const extended = offline?.ok ? offline.value.grant : delegated?.ok ? delegated.value.grant : undefined;
    const grant = ordinary.ok ? ordinary.value : extended;
    if (grant === undefined) return profileError("invalid_report");

    if (!(major === 3 ? v3.acceptablePublicKey(publicKey) : ed25519Key(publicKey))) return profileError("holder_key_mismatch");
    const thumbprint = major === 3 ? v3.publicKeyThumbprintRaw(publicKey) : publicKeyThumbprintRaw(publicKey);
    if (!thumbprint.every((byte, index) => byte === grant.holderThumbprint[index])) return profileError("holder_key_mismatch");
    if (issuedAt < grant.notBefore || issuedAt >= grant.expiresAt) return profileError("grant_window_mismatch");

    const selectors = extended === undefined ? operationSelectors(grantPayload(compact, bounds), input.operation) : undefined;
    const matched = extended?.operations.find(op => op.name === input.operation);
    if (selectors === undefined && matched === undefined) return profileError("operation_mismatch");
    if (matched !== undefined) {
      return v2.matchAll(matched.selectors, input.castArguments, bounds).ok ? profileOk(undefined) : profileError("selector_mismatch");
    }
    if (selectors === undefined) return profileError("operation_mismatch");
    const args = input.castArguments;
    const matches = major === 1
      ? matchAll(selectors.map(value => parseSelector(value, bounds)), args, bounds)
      : major === 2
        ? v2.matchAll(selectors.map(value => v2.parseSelector(value, bounds)), args, bounds)
        : v3.matchAll(selectors.map(value => v3.parseSelector(value, bounds)), args, bounds);
    return matches.ok ? profileOk(undefined) : profileError("selector_mismatch");
  } catch {
    return profileError("invalid_report");
  }
}

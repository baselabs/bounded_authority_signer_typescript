import {
  base64urlDecode, jsonDecode, MAXIMA, strUtf8, utf8Str, type Tagged,
} from "@bounded-authority-protocol/verifier";

const ed25519Types = {
  "dpop+jwt": "holder_proof",
  "ba+loopback-proof": "loopback_proof",
  "ba+cap": "grant",
  "ba+chain-anchor": "chain_anchor",
  "ba+key-transition": "key_transition",
  "ba+cap-offline": "offline_grant",
  "ba+cap-delegated": "delegated_grant",
  "ba+budget-window": "budget_window",
  "ba+budget-assertion": "budget_assertion",
  "ba+signed-response": "signed_response",
  "ba+artifact-proof": "artifact_proof",
  "ba+permission-answer-proof": "permission_answer_proof",
  "ba+enforcement-acknowledgment": "enforcement_acknowledgment",
} as const satisfies Record<string, SigningPurpose>;

const es256Types = /* @__PURE__ */ new Set(["dpop+jwt", "ba+cap", "ba+chain-anchor", "ba+key-transition"]);
const probe = /* @__PURE__ */ strUtf8("bounded-authority-report-adapter doctor synthetic probe");

/**
 * The closed set of purposes a custodian can assign to an immutable key version.
 * @category Key custody
 */
export type SigningPurpose =
  | "holder_proof" | "loopback_proof" | "grant" | "chain_anchor" | "key_transition"
  | "content_assertion" | "action_approval" | "offline_grant" | "delegated_grant"
  | "budget_window" | "budget_assertion" | "signed_response" | "artifact_proof"
  | "permission_answer_proof" | "enforcement_acknowledgment" | "federation_envelope" | "diagnostic_probe";

const purposes = /* @__PURE__ */ new Set<SigningPurpose>([
  .../* @__PURE__ */ Object.values(ed25519Types), "content_assertion", "action_approval", "federation_envelope", "diagnostic_probe",
]);

/** @internal */
export function capturePurposes(value: unknown): readonly SigningPurpose[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const length = Object.getOwnPropertyDescriptor(value, "length")?.value as unknown;
  if (typeof length !== "number" || !Number.isSafeInteger(length) || length < 0 || length > purposes.size) return undefined;
  const result = new Set<SigningPurpose>();
  for (let i = 0; i < length; i++) {
    const purpose = Object.getOwnPropertyDescriptor(value, String(i))?.value as SigningPurpose;
    if (!purposes.has(purpose) || result.has(purpose)) return undefined;
    result.add(purpose);
  }
  return Object.freeze([...result]);
}

function object(bytes: Uint8Array, encoded: boolean): ReadonlyMap<string, Tagged> | undefined {
  if (encoded && bytes.length > MAXIMA.encoded_segment_bytes) return undefined;
  const decoded = jsonDecode(encoded ? base64urlDecode(bytes, MAXIMA.decoded_segment_bytes) : bytes);
  return decoded.t === "object" ? decoded.v : undefined;
}

function string(value: Tagged | undefined): string | undefined {
  return value?.t === "string" ? utf8Str(value.v) : undefined;
}

/**
 * Classify the exact message offered to custody. Returns undefined for an unrecognized or
 * malformed message. Classification identifies the wire purpose, without verifying a signature
 * or authenticating claims.
 *
 * @category Key custody
 * @see [Guide](https://github.com/baselabs/bounded_authority_signer_typescript/blob/main/docs/topics/key-custody.md#purpose-scoped-custody)
 * @example
 * <!-- readme-sample: run-dom -->
 * ```ts
 * import { signingPurpose } from "@bounded-authority-protocol/signer";
 * const probe = new TextEncoder().encode("bounded-authority-report-adapter doctor synthetic probe");
 * if (signingPurpose(probe) !== "diagnostic_probe") throw new Error("probe purpose");
 * console.log("signingPurpose: probe identified");
 * ```
 * <!-- readme-output -->
 * ```text
 * signingPurpose: probe identified
 * ```
 */
export function signingPurpose(message: Uint8Array): SigningPurpose | undefined {
  try {
    if (!(message instanceof Uint8Array) || message.length > MAXIMA.compact_bytes) return undefined;
    const bytes = new Uint8Array(message);
    if (bytes.length === probe.length && probe.every((byte, i) => bytes[i] === byte)) return "diagnostic_probe";
    const dot = bytes.indexOf(46);
    if (dot <= 0) return undefined;
    const header = object(bytes.subarray(0, dot), true);
    if (header === undefined) return undefined;
    const alg = string(header.get("alg"));
    const payload = bytes.subarray(dot + 1);
    const b64 = header.get("b64");
    if (b64 !== undefined) {
      if (alg === "EdDSA" && b64.t === "bool" && !b64.v &&
          string(object(payload, false)?.get("purpose")) === "federation-envelope") return "federation_envelope";
      return undefined;
    }
    const typ = string(header.get("typ"));
    if ((alg !== "EdDSA" && alg !== "ES256") || typ === undefined) return undefined;
    const claims = object(payload, true);
    if (claims === undefined) return undefined;
    if ((alg === "EdDSA" && typ === "ba+content-assertion") ||
        (alg === "ES256" && typ === "ba+content-assertion-es256")) {
      const profile = string(claims.get("profile"));
      return profile === undefined ? undefined : profile === "bap-action-approval/1" ? "action_approval" : "content_assertion";
    }
    if (alg === "ES256" && !es256Types.has(typ)) return undefined;
    return Object.hasOwn(ed25519Types, typ) ? ed25519Types[typ as keyof typeof ed25519Types] : undefined;
  } catch {
    return undefined;
  }
}

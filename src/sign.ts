// The shared signing tail mirrors the Elixir adapter's companion primitive:
// sign via the handle → VERIFY the signature against the resolved public key →
// assemble through the verifier package. Ed25519 artifacts flow through here;
// ES256 artifacts use signV3AndAssemble.
//
// The wrong-key guard: a signature that does
// not verify against the resolved public key is signing_failed, never a silent
// false-success deferred to the verifier downstream.
import {
  MAXIMA,
  assembleCompact,
  assembleLocalLoopbackHttpCompact,
  v2,
  verifyStrict,
  type Bounds,
  type Result,
  type SigningInput,
} from "@bounded-authority-protocol/verifier";
import { err, ok, type SignerResult } from "./handle.js";

// The handle gets its OWN copy of the message (it may rewrite or transfer it, as a worker does), and the
// library keeps a private copy of the returned signature, so neither the post-sign check nor assembly
// reads a buffer the handle still holds.
/** @internal */
export async function signViaHandle(
  sign: (message: Uint8Array) => Uint8Array | Promise<Uint8Array>,
  message: Uint8Array,
  width = 64,
): Promise<Uint8Array | undefined> {
  try {
    const signature: unknown = await sign(message.slice());
    if (!(signature instanceof Uint8Array)) return undefined;
    const copy = new Uint8Array(signature);
    return copy.length === width ? copy : undefined;
  } catch {
    return undefined;
  }
}

// The self-verify is the verifier package's strict Ed25519 check (rule S1: canonical A and R, no
// small-order A or R, S < L, then the cofactorless equation). A lenient backend could accept
// R = identity, S = 0 under a weak key; those signatures must not pass here.
/** @internal */
export function signatureVerifies(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
  try {
    return verifyStrict(message, signature, publicKey);
  } catch {
    return false;
  }
}

/** @internal */
export type Assembler = (input: SigningInput, signature: Uint8Array, bounds?: Bounds) => Result<Uint8Array>;

const standard: Assembler = (input, signature, bounds) => assembleCompact(input, signature, bounds);
const loopback: Assembler = (input, signature, bounds) => assembleLocalLoopbackHttpCompact(input, signature, bounds);
// Contract-major 2: the verifier's v2.assembleCompact (v:2 payloads, BAP2-* separators, same Ed25519 suite).
const major2: Assembler = (input, signature, bounds) => v2.assembleCompact(input, signature, bounds);

/** @internal */
export const assemblers = { standard, loopback, v2: major2 } as const;

/** Check the segment and compact bounds with the full encoded signature width. @internal */
export function projectedCompactFits(input: Pick<SigningInput, "protectedSegment" | "payloadSegment">, bounds?: Bounds): boolean {
  const { protectedSegment, payloadSegment } = input;
  const signatureSegment = Math.ceil(MAXIMA.signature_bytes * 4 / 3);
  const encodedLimit = bounds?.overrides.get("encoded_segment_bytes") ?? MAXIMA.encoded_segment_bytes;
  const decodedLimit = bounds?.overrides.get("decoded_segment_bytes") ?? MAXIMA.decoded_segment_bytes;
  const compactLimit = bounds?.overrides.get("compact_bytes") ?? MAXIMA.compact_bytes;
  const largestSegment = Math.max(protectedSegment.length, payloadSegment.length, signatureSegment);
  return largestSegment <= encodedLimit && Math.floor(largestSegment * 3 / 4) <= decodedLimit &&
    protectedSegment.length + payloadSegment.length + signatureSegment + 2 <= compactLimit;
}

/** @internal */
export async function signAndAssemble(
  sign: (message: Uint8Array) => Uint8Array | Promise<Uint8Array>,
  signingInput: SigningInput,
  publicKey: Uint8Array,
  bounds: Bounds | undefined,
  assembler: Assembler,
): Promise<SignerResult<Uint8Array>> {
  const message = signingInputMessage(signingInput); // private: the handle only ever sees a copy
  const signature = await signAndVerify(sign, message, publicKey);
  if (signature === undefined) return err("signing_failed");
  const compact = assembler(signingInput, signature, bounds);
  return compact.ok ? ok(compact.value) : err("producer_error");
}

/** @internal */
export async function signAndVerify(
  sign: (message: Uint8Array) => Uint8Array | Promise<Uint8Array>,
  message: Uint8Array,
  publicKey: Uint8Array,
): Promise<Uint8Array | undefined> {
  const signature = await signViaHandle(sign, message);
  return signature !== undefined && signatureVerifies(message, signature, publicKey) ? signature : undefined;
}

// The "protected.payload" pre-signature message, with either an encoded or RFC 7797 payload.
/** @internal */
export function signingInputMessage(input: Pick<SigningInput, "protectedSegment" | "payloadSegment">): Uint8Array {
  const parts = [input.protectedSegment, input.payloadSegment];
  const len = parts.reduce((n, p) => n + p.length + 1, 0);
  const out = new Uint8Array(len - 1);
  let i = 0;
  for (const [idx, p] of parts.entries()) {
    out.set(p, i);
    i += p.length;
    if (idx === 0) out[i++] = 46; // "."
  }
  return out;
}

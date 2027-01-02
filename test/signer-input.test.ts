// The KeyHandle signers copy their input and options before custody is resolved:
//   i1. a call signs and returns the values it was given, whatever happens to those objects afterwards.
//   i2. input whose members come from its prototype (a class instance, for example) signs the same bytes.
//   i3. cyclic or malformed nested data is producer_error, and custody is never asked.
import { test } from "node:test";
import assert from "node:assert/strict";
import { boundsNew, strUtf8, type Tagged } from "@bounded-authority-protocol/verifier";
import {
  signAnchor, signGrant, signKeyTransition, signLocalLoopbackReport, signReport,
  signV2Anchor, signV2Grant, signV2KeyTransition, signV2Report,
  signV3Anchor, signV3Grant, signV3KeyTransition, signV3Report,
  type Es256KeyHandle, type KeyHandle,
} from "../src/index.js";
import { ecHandle, ecKey, edHandle, edKey } from "./lanes/keys.js";

type Handle = KeyHandle & Es256KeyHandle;
type Sign = (input: never, handle: Handle, options: never) => Promise<{ readonly ok: boolean; readonly error?: string }>;
interface Case { readonly name: string; readonly handle: Handle; readonly sign: Sign; input(): object }

const keyId = "issuer-key";
const ed = edHandle(edKey(), { keyId, role: "issuer" }) as Handle;
const ec = ecHandle(ecKey(), { keyId, role: "issuer" }) as Handle;
const value = (): Tagged => ({ t: "object", v: new Map<string, Tagged>([
  ["amount", { t: "int", v: 5 }], ["names", { t: "array", v: [{ t: "string", v: strUtf8("north") }, { t: "null" }] }],
]) });
const selectors = (major: number) => [
  { kind: "equals", path: ["request", "items"], value: value() },
  { kind: "one_of", path: ["request", "size"], values: [{ t: "int", v: 1 }, { t: "int", v: 2 }] },
  ...(major === 1 ? [] : [{ kind: "lte", path: ["amount"], value: { t: "int", v: 5 } }]),
  { kind: "all" },
];
const grant = (handle: Handle, major: number) => ({
  issuer: "https://issuer.example", grantId: "urn:example:grant:input", audiences: ["https://resource.example"],
  issuedAt: 1000, notBefore: 1000, expiresAt: 2000, holderThumbprint: handle.thumbprint() as string,
  operations: [{ name: "read", selectors: selectors(major) }],
});
const report = (compact: Uint8Array, targetUri = "https://resource.example/read") => ({
  grantCompact: compact.slice(), operation: "read", method: "POST", targetUri,
  invocationId: "550e8400-e29b-41d4-a716-446655440000", castArguments: value(), nonce: "nonce-1",
});
const anchor = () => ({ anchorId: "urn:example:anchor:1", chainId: "urn:example:chain:1", sequence: 3, chainHash: new Uint8Array(32).fill(7) });
const transition = (nextPublicKey: Uint8Array) => ({
  transitionId: "urn:example:transition:1", chainId: "urn:example:chain:1", effectiveAt: 1500, nextKeyId: "next-key", nextPublicKey: nextPublicKey.slice(),
});
const options = () => ({ bounds: boundsNew({ compact_bytes: 4096 }), issuedAt: 1500, proofId: "urn:example:proof:1", anchoredAt: 1200 });

const compact = strUtf8("e30.e30.e30");
const nextEd = edKey().publicKey;
const nextEc = ecKey().publicKey;
const CASES: readonly Case[] = [
  { name: "signReport", handle: ed, sign: signReport, input: () => report(compact) },
  { name: "signLocalLoopbackReport", handle: ed, sign: signLocalLoopbackReport, input: () => report(compact, "http://127.0.0.1:8080/read") },
  { name: "signAnchor", handle: ed, sign: signAnchor, input: anchor },
  { name: "signGrant", handle: ed, sign: signGrant, input: () => grant(ed, 1) },
  { name: "signKeyTransition", handle: ed, sign: signKeyTransition, input: () => transition(nextEd) },
  { name: "signV2Report", handle: ed, sign: signV2Report, input: () => report(compact) },
  { name: "signV2Anchor", handle: ed, sign: signV2Anchor, input: anchor },
  { name: "signV2Grant", handle: ed, sign: signV2Grant, input: () => grant(ed, 2) },
  { name: "signV2KeyTransition", handle: ed, sign: signV2KeyTransition, input: () => transition(nextEd) },
  { name: "signV3Report", handle: ec, sign: signV3Report, input: () => report(compact) },
  { name: "signV3Anchor", handle: ec, sign: signV3Anchor, input: anchor },
  { name: "signV3Grant", handle: ec, sign: signV3Grant, input: () => grant(ec, 3) },
  { name: "signV3KeyTransition", handle: ec, sign: signV3KeyTransition, input: () => transition(nextEc) },
];

/** Overwrite every value reachable from caller data in place. */
function overwrite(node: unknown): void {
  if (node === null || typeof node !== "object") return;
  if (node instanceof Uint8Array) { node.fill(1); return; }
  if (node instanceof Map) {
    for (const item of node.values()) overwrite(item);
    node.clear();
    return;
  }
  const record = node as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    const item = record[key];
    if (typeof item === "string") record[key] = "changed";
    else if (typeof item === "number") record[key] = item + 1;
    else overwrite(item);
  }
  if (Array.isArray(node)) node.push("added");
}

function overwriteOptions(target: ReturnType<typeof options>): void {
  (target.bounds.overrides as Map<string, number>).set("compact_bytes", 1);
  Object.assign(target, { issuedAt: 1600, proofId: "urn:example:proof:2", anchoredAt: 1300 });
}

/** The same custody, answering later and running `act` before each answer. */
function slow(handle: Handle, act: () => void): Handle {
  const late = <T>(answer: () => T) => async (): Promise<Awaited<T>> => { await Promise.resolve(); act(); return await answer(); };
  return {
    sign: async (message: Uint8Array) => { await Promise.resolve(); act(); return handle.sign(message); },
    publicKey: late(() => handle.publicKey()),
    thumbprint: () => handle.thumbprint(),
    keyIdentity: late(() => handle.keyIdentity!()),
    signingIdentity: late(() => handle.signingIdentity!()),
  } as Handle;
}

for (const c of CASES) {
  test(`i1 ${c.name}: signs and returns the values it was given`, async () => {
    const expected = await c.sign(c.input() as never, c.handle, options() as never);
    assert.equal(expected.ok, true, JSON.stringify(expected));
    const input = c.input();
    const opts = options();
    let asked = 0;
    const handle = slow(c.handle, () => { asked += 1; overwrite(input); overwriteOptions(opts); });
    assert.deepEqual(await c.sign(input as never, handle, opts as never), expected);
    assert.equal(asked, 2, "custody is asked for the key and the signature");
    assert.notDeepEqual(input, c.input());
  });

  test(`i2 ${c.name}: accepts inherited members`, async () => {
    const expected = await c.sign(c.input() as never, c.handle, options() as never);
    assert.deepEqual(await c.sign(Object.create(c.input()) as never, c.handle, Object.create(options()) as never), expected);
  });
}

test("i3 data that cannot be copied is producer_error before custody is asked", async () => {
  const members = new Map<string, Tagged>();
  const cyclic: Tagged = { t: "object", v: members };
  members.set("self", cyclic);
  for (const c of CASES) {
    const input = c.input();
    const bad = "castArguments" in input
      ? [{ ...input, castArguments: cyclic }, { ...input, castArguments: null }]
      : "operations" in input
        ? [[null], [{ name: "read", selectors: [{ kind: "equals", path: ["a"], value: cyclic }] }], [{ name: "read", selectors: "all" }],
          [{ name: "read", selectors: [{ kind: "equals", path: "a", value: { t: "null" } }] }]].map(operations => ({ ...input, operations }))
        : [];
    for (const entry of bad) {
      let asked = 0;
      const result = await c.sign(entry as never, slow(c.handle, () => { asked += 1; }), options() as never);
      assert.deepEqual(result, { ok: false, error: "producer_error" }, c.name);
      assert.equal(asked, 0, c.name);
    }
  }
});

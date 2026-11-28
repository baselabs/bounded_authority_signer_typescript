import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";

type Case = { id: string };
type Approval = Case & { record: string; compact: string; context: unknown };
type Separation = Case & { foreign: string };

const vectors = JSON.parse(readFileSync(new URL("./fixtures/content-signing.json", import.meta.url), "utf8")) as {
  protocolRelease: string;
  protocolArchiveSha256: string;
  approvalIndexSha256: string;
  es256IndexSha256: string;
  es256Signing: unknown;
  es256Assembly: unknown;
  es256Separation: Separation[];
  approvals: Approval[];
  records: Case[];
};

const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const unpack = (archive: Buffer, path: string, compressed = false) =>
  execFileSync("tar", [compressed ? "-xzOf" : "-xOf", "-", path], {
    input: archive, timeout: 15_000, maxBuffer: 16 * 1024 * 1024,
  });
const readJson = (bytes: Buffer): unknown => JSON.parse(bytes.toString("utf8"));

function subset<T extends Case>(rows: T[], excerpts: Case[]): T[] {
  return rows.filter(row => excerpts.some(item => item.id === row.id));
}

test("content signing fixtures match the published Hex protocol corpus", async () => {
  const url = `https://repo.hex.pm/tarballs/bounded_authority_protocol-${vectors.protocolRelease}.tar`;
  const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(30_000) });
  assert.ok(response.ok, `Hex archive returned ${response.status}`);
  const archive = Buffer.from(await response.arrayBuffer());
  assert.equal(digest(archive), vectors.protocolArchiveSha256);
  const contents = unpack(archive, "contents.tar.gz");

  function family(name: string, indexSha256: string): Map<string, unknown> {
    const directory = `priv/conformance/${name}/v1`;
    const index = unpack(contents, `${directory}/index.json`, true);
    assert.equal(digest(index), indexSha256, name);
    const { files } = readJson(index) as { files: { path: string; sha256: string }[] };
    return new Map(files.map(({ path, sha256 }): [string, unknown] => {
      const bytes = unpack(contents, `${directory}/${path}`, true);
      assert.equal(digest(bytes), sha256, `${name}/${path}`);
      return [path, readJson(bytes)];
    }));
  }

  const es256 = family("attestation-profiles/content-assertion-es256", vectors.es256IndexSha256);
  assert.deepEqual((es256.get("profile.json") as { signing: unknown }).signing, vectors.es256Signing);
  assert.deepEqual(es256.get("assembly-cases.json"), vectors.es256Assembly);
  assert.deepEqual((es256.get("separation-cases.json") as Separation[]).map(({ id, foreign }) => ({ id, foreign })), vectors.es256Separation);

  const approval = family("content-profiles/action-approval", vectors.approvalIndexSha256);
  assert.deepEqual(subset(approval.get("record-cases.json") as Case[], vectors.records), vectors.records);
  assert.deepEqual(subset(approval.get("approval-cases.json") as Approval[], vectors.approvals)
    .map(({ id, record, compact, context }) => ({ id, record, compact, context })), vectors.approvals);
});

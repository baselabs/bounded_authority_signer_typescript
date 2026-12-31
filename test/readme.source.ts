import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { anchors, discover, files, links, parse } from "../tools/documentation.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const read = (file: string): string => readFileSync(join(root, file), "utf8");
const pkg = JSON.parse(read("package.json")) as { name: string; version: string; dependencies: Record<string, string> };
const surfaces = files(root).filter((f) => f.endsWith(".md") || f.endsWith(".ipynb") || f.startsWith("web/") && f.endsWith(".html"));
const samples = discover(root);

test("documentation discovery includes tracked nested paths and excludes untracked and ignored files", () => {
  const directory = mkdtempSync(join(tmpdir(), "bap-documentation-"));
  try {
    execFileSync("git", ["init", "-q", directory]);
    mkdirSync(join(directory, "docs/how-to"), { recursive: true });
    mkdirSync(join(directory, ".local-state"));
    writeFileSync(join(directory, ".gitignore"), ".local-state/\n");
    writeFileSync(join(directory, "docs/how-to/nested guide.md"),
      "<!-- readme-sample: run -->\n```ts\nconsole.log('ok');\n```\n<!-- readme-output -->\n```text\nok\n```\n");
    const unmarked = "```ts\nconsole.log('untracked');\n```\n";
    writeFileSync(join(directory, "docs/untracked.md"), unmarked);
    writeFileSync(join(directory, ".local-state/ignored.md"), unmarked);
    execFileSync("git", ["add", ".gitignore", "docs/how-to/nested guide.md"], { cwd: directory });

    assert.deepEqual(files(directory), [".gitignore", "docs/how-to/nested guide.md"]);
    const found = discover(directory);
    assert.equal(found.length, 1);
    assert.equal(found[0]?.source, "docs/how-to/nested guide.md");
    assert.equal(found[0]?.output, "ok");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("README renders whole and keeps its sections in reader order", () => {
  const readme = read("README.md");
  assert.ok(Buffer.byteLength(readme, "utf8") < 32_768, "README must remain well below npm's 65,536 character truncation");
  const ids = [...anchors(readme)];
  const sections = ["why-use-the-signer-with-the-agents-you-already-run", "install", "sign-one-grant", "documentation", "license"];
  assert.deepEqual(ids.slice(1), sections);
});

test("the signer identifies its steward and publishes its IP statement", () => {
  const config = JSON.parse(read("typedoc.json")) as { projectDocuments: string[] };
  assert.ok(config.projectDocuments.includes("IPR.md"));
  assert.match(read("README.md"), /\]\(IPR\.md\) for contributions and use of the name\./);
  assert.match(read("CONTRIBUTING.md"), /Developer Certificate of Origin sign-off \(`git commit -s`\)/);
  assert.match(read("LICENSE"), /^   Copyright 2026 BaseLabs Holdings LLC$/m);
  assert.equal(read("NOTICE"), [
    "@bounded-authority-protocol/signer",
    "Copyright 2026 BaseLabs Holdings LLC",
    "",
    "This product includes software developed by BaseLabs Holdings LLC",
    "(https://github.com/baselabs).",
    "",
  ].join("\n"));
});

test("CommonMark discovery includes indented, nested and tilde fences; missing outputs fail", () => {
  const nested = "> <!-- readme-sample: run -->\n> ~~~~typescript\n> console.log('ok');\n> ~~~~\n> <!-- readme-output -->\n> ~~~~text\n> ok\n> ~~~~\n";
  assert.equal(parse(nested)[0]?.output, "ok");
  const indented = "   <!-- readme-sample: run -->\n   ```ts\n   console.log('ok');\n   ```\n   <!-- readme-output -->\n   ```text\n   ok\n   ```\n";
  assert.equal(parse(indented)[0]?.output, "ok");
  assert.throws(() => parse("```ts\nconsole.log('missed');\n```"), /marker/);
  assert.throws(() => parse("<!-- readme-sample: run -->\n```ts\nconsole.log('missed');\n```"), /recorded output/);
  assert.ok(samples.some((s) => s.source.startsWith("docs/how-to/")));
  assert.ok(samples.some((s) => s.source.startsWith("src/")));
  assert.ok(samples.some((s) => s.source.startsWith("web/")));
  assert.ok(samples.some((s) => s.kind === "notebook"));
});

test("every relative document link and fragment resolves, including notebook Markdown", () => {
  for (const file of surfaces) {
    const text = file.endsWith(".ipynb") ? (JSON.parse(read(file)) as { cells: { cell_type: string; source: string[] }[] }).cells
      .filter((c) => c.cell_type === "markdown").map((c) => c.source.join("")).join("\n") : read(file);
    for (const href of links(text)) {
      if (/^(?:[a-z]+:|\/\/)/i.test(href)) continue;
      const [path = "", fragment] = decodeURIComponent(href).split("#");
      const target = path ? resolve(root, dirname(file), path.split("?")[0]!) : join(root, file);
      // The source page names two generated build outputs. Require the producing contract
      // here; the real-engine test requests the generated assets and site entry point.
      if (file === "web/index.html" && ["./api/", "./app.js"].includes(path.split("?")[0]!)) {
        const scripts = JSON.parse(read("package.json")) as { scripts: Record<string, string> };
        if (path === "./api/") assert.equal(JSON.parse(read("typedoc.json")).out, "site-dist/api");
        else assert.ok(scripts.scripts["build:site"]?.includes("--outfile=site-dist/app.js"));
        continue;
      }
      assert.ok(existsSync(target), `${file}: ${href} missing`);
      if (fragment && /\.(?:md|html)$/.test(target)) assert.ok(anchors(readFileSync(target, "utf8")).has(fragment), `${file}: ${href} missing anchor`);
    }
  }
});

test("pins on current install surfaces match package.json; the error table exactly covers the source union", () => {
  for (const file of surfaces.filter((f) => f !== "CHANGELOG.md" && !f.endsWith("upgrading.md"))) {
    for (const m of read(file).matchAll(/@bounded-authority-protocol\/(signer|verifier)@(\d+\.\d+\.\d+)/g)) assert.equal(m[2], m[1] === "signer" ? pkg.version : pkg.dependencies["@bounded-authority-protocol/verifier"]!.replace(/^[~^]/, ""), `${file}: stale ${m[1]} install`);
  }
  const code = read("src/handle.ts").split("export type SignerErrorCode =")[1]!.split(";")[0]!;
  const codes = [...code.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]).sort();
  const profile = read("src/profile-signing.ts").split("export type ProfileSignerErrorCode =")[1]!.split(";")[0]!;
  assert.match(profile, /\bSignerErrorCode\b/);
  const profileCodes = [...profile.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]).sort();
  const errorRows = (source: string) => [...source.matchAll(/^\| `([a-z_]+)` \|/gm)].map((m) => m[1]).sort();
  const [existing, added] = read("docs/how-to/errors.md").split("## Profile refusals");
  assert.deepEqual(errorRows(existing!), codes);
  assert.deepEqual(errorRows(added!), profileCodes);
});

test("notebook registry, pinned imports, persisted outputs and generated guide coverage are complete", () => {
  const registry = JSON.parse(read("docs/tutorials/notebooks/registry.json")) as { schema: number; package: string; version: string; packages: Record<string, string>; notebooks: { file: string; title: string }[] };
  assert.equal(registry.schema, 1); assert.equal(registry.package, pkg.name);
  assert.equal(registry.version, pkg.version); assert.equal(registry.packages[pkg.name], pkg.version);
  const notebookFiles = surfaces.filter((f) => f.endsWith(".ipynb")).map((f) => f.replaceAll("\\", "/")).sort();
  assert.deepEqual(registry.notebooks.map((n) => `docs/tutorials/notebooks/${n.file}`).sort(), notebookFiles);
  for (const file of notebookFiles) {
    const nb = JSON.parse(read(file)) as { metadata: { kernelspec: { name: string } }; cells: { cell_type: string; source: string[]; outputs?: unknown[] }[] };
    assert.equal(nb.metadata.kernelspec.name, "deno");
    const launch = nb.cells.find((c) => c.cell_type === "markdown")!.source.join("");
    assert.ok(launch.includes("deno jupyter --install"));
    assert.ok(launch.includes("Jupyter"));
    assert.ok(!/uv sync|Python [0-9]|pnpm notebooks/.test(launch), `${file}: contributor setup in launch instructions`);
    const cells = nb.cells.filter((c) => c.cell_type === "code");
    assert.ok(cells.length > 0);
    for (const cell of cells) assert.ok(cell.outputs?.length, `${file}: missing persisted output`);
    assert.ok(cells.some((c) => c.source.join("").includes(`npm:${pkg.name}@${pkg.version}`)));
  }
  const config = JSON.parse(read("typedoc.json")) as { projectDocuments: string[]; validation: Record<string, boolean>; requiredToBeDocumented: string[] };
  for (const file of surfaces.filter((f) => /^docs\/(tutorials|how-to|topics)\//.test(f) && f.endsWith(".md"))) assert.ok(config.projectDocuments.includes(file), `${file}: absent from generated docs`);
  for (const kind of ["Property", "Method", "Function", "Interface", "TypeAlias"]) assert.ok(config.requiredToBeDocumented.includes(kind));
  assert.equal(config.validation.notDocumented, true);
});

test("notebook qualification uses the pinned shared composite action and frozen locks", () => {
  const workflow = read(".github/workflows/ci.yml");
  const action = read(".github/actions/notebook-tools/action.yml");
  assert.equal((workflow.match(/uses: \.\/\.github\/actions\/notebook-tools/g) ?? []).length, 2);
  assert.ok(workflow.includes("notebooks-local") && !workflow.includes("notebooks-published"));
  const qualification = workflow.split("\n  notebooks-local:\n")[1]!.split("\n  qualified:\n")[0]!;
  assert.match(qualification, /needs: gate/);
  assert.match(qualification, /pnpm install --frozen-lockfile/);
  assert.match(qualification, /uv sync --frozen/);
  const published = read(".github/workflows/publish.yml").split("\n  published-notebooks:\n")[1]!;
  assert.ok(published.indexOf("run: uv lock --check") >= 0);
  assert.ok(published.indexOf("run: uv lock --check") < published.indexOf("run: uv sync --frozen"));
  assert.ok(action.includes("enable-cache: false") && action.includes("save-cache: false"));
  const reader = action.indexOf('run: scripts/toolchain.sh >> "$GITHUB_OUTPUT"');
  const node = action.indexOf("uses: actions/setup-node@");
  const refusal = action.indexOf('run: scripts/toolchain.sh --installed "nodejs=$TOOLCHAIN_NODE_VERSION"');
  assert.ok(reader >= 0 && node > reader && refusal > node);
  for (const [tool, variable] of [["nodejs", "NODE"], ["deno", "DENO"], ["python", "PYTHON"], ["uv", "UV"]] as const) {
    assert.ok(action.includes(`steps.pins.outputs.${tool}`), tool);
    assert.ok(action.includes(`run: scripts/toolchain.sh --installed "${tool}=$TOOLCHAIN_${variable}_VERSION"`),
      `${tool}: refuse a different installed notebook tool`);
  }
  assert.doesNotMatch(action, /(?:[\w-]+-)?version-file:/);
  const scripts = JSON.parse(read("package.json")) as { scripts: Record<string, string> };
  for (const mode of ["local", "published"]) assert.ok(scripts.scripts[`notebooks:${mode}`]?.includes(`scripts/check_notebooks.py --${mode}`));
});

test("public functions and nested API members have docs and real examples, with a task group", () => {
  const index = join(root, "src/index.ts");
  const program = ts.createProgram({ rootNames: [index], options: { module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, noEmit: true } });
  const checker = program.getTypeChecker();
  const exports = checker.getExportsOfModule(checker.getSymbolAtLocation(program.getSourceFile(index)!)!);
  const functions: string[] = [];
  for (const symbol of exports) {
    const target = symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol;
    assert.ok(ts.displayPartsToString(target.getDocumentationComment(checker)).trim(), symbol.name);
    const checkMembers = (node: ts.Node): void => {
      if (ts.isPropertySignature(node) || ts.isMethodSignature(node)) {
        const member = checker.getSymbolAtLocation(node.name);
        assert.ok(member && ts.displayPartsToString(member.getDocumentationComment(checker)).trim(),
          `${symbol.name}.${node.name.getText()}: member documentation`);
      }
      ts.forEachChild(node, checkMembers);
    };
    for (const declaration of target.getDeclarations() ?? []) if (ts.isInterfaceDeclaration(declaration) || ts.isTypeAliasDeclaration(declaration)) checkMembers(declaration);
    if (target.flags & ts.SymbolFlags.Function) {
      functions.push(symbol.name);
      const tags = target.getJsDocTags(checker);
      assert.ok(tags.some((tag) => tag.name === "example" && ts.displayPartsToString(tag.text).includes("```ts")), `${symbol.name}: example`);
      assert.ok(tags.some((tag) => tag.name === "category"), `${symbol.name}: task category`);
      assert.ok(tags.some((tag) => tag.name === "see"), `${symbol.name}: guide`);
    }
  }
  const guide = read("docs/topics/api-overview.md");
  for (const name of functions) assert.ok(guide.includes(`\`${name}\``), `${name}: API overview`);
  assert.equal(samples.filter((s) => s.source.startsWith("src/") && s.kind === "run-dom").length, functions.length);
});

test("public text excludes em dashes, private design records and local authoring paths", () => {
  const publicFiles = files(root).filter((f) => /\.(?:md|ipynb|html|css|ts|m?js|ya?ml)$/.test(f) && !f.startsWith("test/"));
  const forbidden = /\bADRs?\b|\bADR[ _-]*\d+\b|\/adr\/|\/Users\//;
  for (const probe of ["ADR", "ADRs", "ADR 42", "ADR_42", "ADR-42", "ADR42", "docs/adr/example.md", "/Users/example/notes.md"]) {
    assert.match(probe, forbidden);
  }
  assert.doesNotMatch("Public integration guide.", forbidden);
  assert.deepEqual(publicFiles.filter((f) => forbidden.test(read(f))), []);

  const dash = String.fromCodePoint(0x2014);
  const emDash = /\u{2014}|\\u(?:2014)/iu;
  // Exact lines and occurrence counts keep the four empty values as data, not prose.
  const emptyValues = new Map<string, string[]>([
    ["web/index.html", [
      `        <div><dt>trusts issuer key</dt><dd><code id="trust-key">${dash}</code></dd></div>`,
      `      <div id="facts-body">${dash}</div>`,
    ]],
    ["web/main.ts", Array<string>(2).fill(`  $("facts-body").textContent = "${dash}";`)],
  ]);
  const findings = (path: string, source: string): string[] => {
    const allowed = [...(emptyValues.get(path) ?? [])];
    return source.split(/\r?\n/).flatMap((line, index) => {
      const allowance = allowed.indexOf(line);
      if (allowance !== -1) { allowed.splice(allowance, 1); return []; }
      return emDash.test(line) ? [`${path}:${index + 1}`] : [];
    });
  };

  // Both spellings must fail in every tracked surface, including this guard's source.
  for (const spelling of [dash, "\\u" + "2014"]) {
    for (const path of ["README.md", "src/api.ts", "typedoc.json", "tools/check-currency.mjs", "test/readme.test.ts", ".gitattributes", "web/main.ts"]) {
      assert.deepEqual(findings(path, `A public sentence ${spelling} continues.`), [`${path}:1`]);
    }
  }
  for (const [path, lines] of emptyValues) {
    assert.deepEqual(findings(path, lines.join("\n")), []);
    assert.equal(findings(path, [...lines, lines[0]!].join("\n")).length, 1, "extra placeholders must fail");
    assert.equal(findings(path, lines[0]! + ` Extra prose ${dash} must fail.`).length, 1);
  }
  const tracked = execFileSync("git", ["ls-files", "-z"], { cwd: root, encoding: "utf8" }).split("\0").filter(Boolean);
  assert.ok(tracked.includes("AGENTS.md"), "tracked text inventory must not be empty");
  assert.deepEqual(tracked.flatMap((path) => findings(path, read(path))), []);
});

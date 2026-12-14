// Every pole target still applies (1.1.2; RedTeam list B1). Runs each test/*.poles.mjs in its targets-only mode, which
// applies every mutation to its source file in memory and runs no test: each target must exist once and change its file.
// A stale target fails here, in `npm test`, and not only when someone runs the pole file itself.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const dir = fileURLToPath(new URL("./", import.meta.url));
const POLE_FILES = ["agora.poles.mjs", "own-reads.poles.mjs", "relay-own-reads.poles.mjs", "spaces-policy.poles.mjs", "transport.poles.mjs"];

test("pole targets: the pole files are the 5 listed here (a new one must be added, with --targets-only)", () => {
  assert.deepEqual(readdirSync(dir).filter((f) => f.endsWith(".poles.mjs")).sort(), POLE_FILES);
});

for (const file of POLE_FILES) {
  test(`pole targets: ${file} --targets-only finds every target`, () => {
    const r = spawnSync(process.execPath, [join(dir, file), "--targets-only"], { encoding: "utf8", timeout: 30000 });
    assert.equal(r.status, 0, `${file} --targets-only: exit ${r.status}${r.signal ? ` (${r.signal})` : ""}\n${r.stdout}${r.stderr}`);
    assert.match(r.stdout, new RegExp(`^${file.replaceAll(".", "\\.")}: [1-9]\\d* targets, 0 bad$`, "m"));
  });
}

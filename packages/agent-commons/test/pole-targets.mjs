// The targets-only mode of the test/*.poles.mjs files (1.1.2; RedTeam list B1: a pole target went stale and nothing ran it).
// `node test/<name>.poles.mjs --targets-only` applies every mutation (and every equivalent or inverse) to its source file in
// memory and runs no test. A target that is missing, not unique, or changes nothing makes it exit 1, so a stale target fails
// `npm test` (test/pole-targets.test.mjs) and not only a full pole run.
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";

export const TARGETS_ONLY = process.argv.includes("--targets-only");

/**
 * rows: [name, mutate, file]. `mutate` is a function of the file's text, or a list of [file, mutate] pairs applied in order
 * (as test/agora.poles.mjs applies them). Removes the pole file's scratch dir (unused in this mode), prints one BAD line per
 * bad target and a summary line, and exits 0 when every target applies and changes its file, else 1.
 */
export function checkPoleTargets(poleFile, source, scratch, rows) {
  rmSync(scratch, { recursive: true, force: true });
  const bad = [];
  for (const [name, mutate, file] of rows) {
    const texts = new Map();
    for (const [path, apply] of Array.isArray(mutate) ? mutate : [[file, mutate]]) {
      try {
        const before = texts.get(path) ?? readFileSync(join(source, path), "utf8"), after = apply(before);
        if (after === before) throw new Error("the mutation changes nothing");
        texts.set(path, after);
      } catch (error) {
        bad.push(`BAD ${name} (${path}): ${String(error?.message ?? error).slice(0, 300)}`);
      }
    }
  }
  for (const line of bad) console.log(line);
  console.log(`${poleFile}: ${rows.length} targets, ${bad.length} bad`);
  process.exit(bad.length === 0 ? 0 : 1);
}

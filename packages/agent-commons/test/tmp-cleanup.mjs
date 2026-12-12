// Test temp dirs (1.1.1; RedTeam dd5f758 "TMPDIR leak": one npm test run left 129 dirs in a fresh TMPDIR).
// tempDir(prefix) is mkdtempSync(prefix), and the dir is removed when this test process exits. node --test runs each
// test file in its own process, so a dir made by a shared helper is removed when the file that used it ends.
// A failed removal is ignored: cleanup must never change a test's result.
import { mkdtempSync, rmSync } from "node:fs";

const made = new Set();

export function removeTempDirs() {
  for (const dir of made) {
    try { rmSync(dir, { recursive: true, force: true, maxRetries: 3 }); } catch { /* best effort */ }
    made.delete(dir);
  }
}

export function tempDir(prefix) {
  const dir = mkdtempSync(prefix);
  if (made.size === 0) process.once("exit", removeTempDirs);
  made.add(dir);
  return dir;
}

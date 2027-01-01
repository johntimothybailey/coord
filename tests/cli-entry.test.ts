import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

test("the installed CLI symlink runs the same entry and returns a meaningful refusal", () => {
  const dir = mkdtempSync(join(tmpdir(), "coord-cli-"));
  try {
    const direct = fileURLToPath(new URL("../src/cli.js", import.meta.url));
    const installed = join(dir, "coord");
    symlinkSync(direct, installed);
    const run = (entry: string, ...args: string[]) => spawnSync(process.execPath, [entry, ...args], { encoding: "utf8" });
    for (const args of [["--help"], ["unexpected-command"]]) {
      const expected = run(direct, ...args), viaLink = run(installed, ...args);
      assert.equal(viaLink.status, expected.status);
      assert.equal(viaLink.stdout, expected.stdout);
      assert.equal(viaLink.stderr, expected.stderr);
      if (args[0] === "--help") {
        assert.equal(viaLink.status, 0);
        assert.match(viaLink.stdout, /connect plan\|inspect-plan/);
      } else {
        assert.equal(viaLink.status, 1);
        assert.match(viaLink.stderr, /INVALID_INPUT/);
      }
    }
    const imported = spawnSync(process.execPath, ["--input-type=module", "-e", "await import(process.argv[1])", new URL("../src/cli.js", import.meta.url).href], { encoding: "utf8" });
    assert.equal(imported.status, 0);
    assert.equal(imported.stdout + imported.stderr, "");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

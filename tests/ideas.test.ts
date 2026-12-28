import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { file } from "../convex/ideas.js";
import type { Id } from "../convex/_generated/dataModel.js";
import { BackendClient } from "../src/client.js";
import { runCoordHook } from "../src/hooks.js";
import { createCoordMcpServer } from "../src/mcp.js";
import { commandsFixture } from "./commands.fixture.js";

const toolName = "coord_file_idea";
const input = { idea: "Add a keyboard shortcut for the project picker", why: "The picker currently needs several clicks" };
const code = (expected: string) => (error: unknown) => (error as { data?: { code: string } })?.data?.code === expected;

function assertFilingGuidance(text: string) {
  assert.match(text, /only when the connection has filing capability/);
  assert.match(text, /person asks.*file in one call and confirm in one line after the receipt.*Reuse their stated why.*plainest true trigger.*Do not invent a reason attributed to them or interview them/);
  assert.match(text, /notice separate work, file it without asking, report it in one line and continue/);
  assert.match(text, /acting would change the work currently in hand, surface the idea before filing.*“do it now” or “file for later,” recommend one based on scope, fit, or work in flight, and let the person choose/);
  assert.match(text, /test between cases 2 and 3 is whether acting would change the work currently in hand/);
  assert.match(text, /subagent with nobody to ask always takes case 2 and hands the idea up to its coordinator/);
  assert.match(text, /If filing is unavailable, hand the idea up as unfiled/);
}

test("native advisory filing discovers the minimal tool and stores duplicates under trusted project attribution", async t => {
  const f = await commandsFixture();
  t.after(() => f.restore());
  const server = createCoordMcpServer({ client: await f.connect(f.repo) });
  const client = new Client({ name: "filing-fixture", version: "1" });
  t.after(async () => { await client.close(); await server.close(); });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(a);
  await client.connect(b);
  const { tools } = await client.listTools();
  const tool = tools.find(entry => entry.name === toolName);
  assert(tool?.description);
  assertFilingGuidance(tool.description);
  assertFilingGuidance(client.getInstructions()!);
  assert.deepEqual(Object.keys(tool.inputSchema.properties!).sort(), ["idea", "why"]);
  assert.deepEqual(tool.inputSchema.required?.toSorted(), ["idea", "why"]);
  assert.equal(tool.annotations?.readOnlyHint, false);
  assert.equal(tool.annotations?.idempotentHint, false);

  const invoke = (args: Record<string, unknown>) => client.callTool({ name: toolName, arguments: args });
  for (const field of ["projectId", "backendId", "filedBy", "oauthBearer", "requestId"]) {
    assert.equal((await invoke({ ...input, [field]: "spoof" })).isError, true, field);
  }
  assert.equal(f.calls.filter(call => call.path === "ideas:file").length, 0);
  for (const invalid of [{ ...input, why: "  " }, { ...input, idea: "🧭".repeat(513) }]) {
    assert.equal((await invoke(invalid)).isError, true);
    await assert.rejects(f.backend.call(file, { ...f.identity(), ...invalid }), code("INVALID_INPUT"));
  }

  const receipts = [];
  for (let n = 0; n < 2; n++) {
    const result = await invoke(input);
    assert(!result.isError, JSON.stringify(result));
    const [content] = result.content as { text: string }[];
    const receipt = JSON.parse(content!.text) as { ideaId: string; projectId: string };
    assert.deepEqual(receipt, { ideaId: receipt.ideaId, projectId: f.config.projectId });
    const row = await f.backend.context().db.get(receipt.ideaId as Id<"ideas">);
    const { _id, _creationTime, ...idea } = row!;
    assert.equal(_id, receipt.ideaId);
    assert(Number.isFinite(_creationTime));
    assert.deepEqual(idea, { ...input, backendId: f.config.backendId, projectId: f.config.projectId, filedBy: "agent" });
    receipts.push(receipt);
  }
  assert.notEqual(receipts[0]!.ideaId, receipts[1]!.ideaId);

  const requests = f.calls.filter(call => call.path === "ideas:file").slice(-2);
  assert.notEqual(requests[0]!.args.requestId, requests[1]!.args.requestId);
  const requestId = requests[1]!.args.requestId;
  assert.equal(typeof requestId, "string");
  assert.deepEqual(await f.backend.call(file, { ...f.identity(), ...input, requestId }), receipts[1]);

  const { _id: _projectRowId, _creationTime: _projectCreated, ...project } = f.backend.find("projects", f.config.projectId);
  f.backend.seed("projects", { ...project, id: "other_project" });
  const credential = f.backend.find("credentials", "agent");
  const otherRows = () => [...f.backend.rows].filter(([id]) => id !== credential._id);
  const before = structuredClone(otherRows());
  for (const config of [{ ...f.config, projectId: "other_project" }, { ...f.config, backendId: "other_backend" }]) {
    const wrongTarget = new BackendClient(config, f.identity().token);
    await assert.rejects(wrongTarget.mutation("ideas:file", input, "outside_project"), code("UNAUTHORIZED"));
  }
  for (const patch of [{ role: "artifact_verifier" }, { role: "run" }, { role: "human" }, { role: "agent", revokedAt: Date.now() }] as const) {
    await f.backend.context().db.patch(credential._id, patch);
    const denied = await invoke(input);
    assert.equal(denied.isError, true);
    assert.match(JSON.stringify(denied), /FORBIDDEN|UNAUTHORIZED/);
  }
  assert.deepEqual(otherRows(), before);
});

test("native startup and installed skill guidance carry the three filing decisions", async () => {
  for (const harness of ["codex", "claude", "antigravity"] as const) {
    const response = await runCoordHook({ harness, event: "SessionStart" });
    const text = harness === "antigravity"
      ? (response.injectSteps as { ephemeralMessage: string }[])[0]!.ephemeralMessage
      : (response.hookSpecificOutput as { additionalContext: string }).additionalContext;
    assertFilingGuidance(text);
    const skill = await readFile(new URL(`../../plugins/${harness}/skills/coord/SKILL.md`, import.meta.url), "utf8");
    assert.match(skill, /description:.*File project ideas when filing is available/);
    assertFilingGuidance(skill);
  }
});

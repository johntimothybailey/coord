import test from "node:test";
import assert from "node:assert/strict";
import { getFunctionAddress, getFunctionName } from "convex/server";
import { BackendFixture } from "./backend.fixture.js";
import type { MutationCtx, Doc } from "../convex/server.js";
import * as oauth from "../convex/oauthAuthority.js";
import * as connect from "../convex/connect.js";
import { bootstrap, canonical, digest, handshake } from "../convex/auth.js";
import { mcpIngress } from "../convex/mcpIngress.js";
import { OAUTH_SCOPES, CONNECTION_CAP_MS } from "../convex/oauthPolicy.js";
import { CAPABILITIES, CLIENT_VERSION } from "../src/protocol.js";
import * as projects from "../convex/projects.js";
import * as memories from "../convex/memories.js";
import * as approvalRequests from "../convex/approvalRequests.js";
import * as ideas from "../convex/ideas.js";

process.env.CONVEX_SITE_URL = "https://connect-fixture.convex.site";
const site = process.env.CONVEX_SITE_URL;
type Handler = { _handler(ctx: unknown, args: Record<string, unknown>): Promise<unknown> };
// The real registered domain handlers the MCP project tools forward into, keyed by the
// exact function names mcpIngress uses. Every one of them re-verifies the bearer itself.
const domainQueries: Record<string, unknown> = { "projects:status": projects.status, "memories:projectRules": memories.projectRules, "memories:reviewList": memories.reviewList, "memories:reviewDetail": memories.reviewDetail, "approvalRequests:get": approvalRequests.get };
const domainMutations: Record<string, unknown> = { "memories:proposeRule": memories.proposeRule, "approvalRequests:requestRule": approvalRequests.requestRule, "approvalRequests:cancel": approvalRequests.cancel };
const signin = await import("../convex/authSignin.js");
class ConnectFixture extends BackendFixture {
  browserUser: string | null = null;
  grant = { _id: "grant", _creationTime: Date.now() - 1000, kind: "oauth", userId: "", clientId: "host", resource: `${site}/mcp`, scopes: [...OAUTH_SCOPES] as string[], name: "Unverified client" };
  validBearer = true;
  override context(): MutationCtx {
    const ctx = super.context();
    ctx.db.normalizeId = ((_table: string, id: string) => this.rows.has(id) ? id : null) as typeof ctx.db.normalizeId;
    ctx.auth = { getUserIdentity: async () => this.browserUser ? { subject: "session" } : null } as MutationCtx["auth"];
    ctx.runQuery = (async (ref: unknown, args: Record<string, unknown>) => {
      const address = getFunctionAddress(ref).reference ?? "";
      if (address.endsWith("public/getSession")) return this.browserUser ? { userId: this.browserUser } : null;
      if (address.endsWith("grants/list")) return this.grant.userId === args.userId ? [this.grant] : [];
      if (address.endsWith("tokens/verify")) return this.validBearer && args.hash === await digest("actual-access") ? { ...this.grant, grantId: this.grant._id, kind: "access", stale: true } : null;
      if (address.endsWith("public/getUserIdByUsername")) return null;
      const name = getFunctionName(ref as never);
      if (name === "connect:inspectAccess") return (connect.inspectAccess as unknown as Handler)._handler(ctx, args);
      if (name === "oauthAuthority:inspectBearer") return (oauth.inspectBearer as unknown as Handler)._handler(ctx, args);
      if (name === "connect:hostStatus") return (connect.hostStatus as unknown as Handler)._handler(ctx, args);
      if (domainQueries[name]) return (domainQueries[name] as Handler)._handler(ctx, args);
      throw new Error(`Unexpected query ${address || name}`);
    }) as MutationCtx["runQuery"];
    ctx.runMutation = (async (ref: unknown, args: Record<string, unknown>) => {
      const address = getFunctionAddress(ref).reference ?? "";
      if (address.endsWith("registration/startRegistrationForNewUser")) {
        // Component challenge response only: its background-worker scheduling
        // requires Convex function-handle syscalls, outside this fixture.
        this.challenges.push({ kind: "registration" });
        return { challenge: new Uint8Array(32).buffer, userHandle: new Uint8Array(64).buffer };
      }
      if (address.endsWith("grants/revoke")) { this.revokedGrants.push(String(args.grantId)); return null; }
      const name = getFunctionName(ref as never);
      if (name === "connect:finish") return (connect.finish as unknown as Handler)._handler(ctx, args);
      if (name === "connect:hostCancel") return (connect.hostCancel as unknown as Handler)._handler(ctx, args);
      if (name === "connect:confirmStatus") return (connect.confirmStatus as unknown as Handler)._handler(ctx, args);
      if (name === "attribution:recordHandshake") return null;
      if (domainMutations[name]) return (domainMutations[name] as Handler)._handler(ctx, args);
      throw new Error(`Unexpected mutation ${address || name}`);
    }) as MutationCtx["runMutation"];
    return ctx;
  }
  challenges: Record<string, unknown>[] = [];
  revokedGrants: string[] = [];
  patch(id: string, fields: Record<string, unknown>) { const old = this.rows.get(id); assert(old); this.rows.set(id, { ...old, ...fields }); }
}
async function setup() {
  const f = new ConnectFixture();
  await f.call(bootstrap, { backendId: "backend", projectId: "project", repository: "https://example.test/repo", remote: "origin", defaultBranch: "main", allowedPaths: ["src"], excludedPaths: [], ruleTargets: [], humanId: "human", humanDigest: await digest("1".repeat(64)), agentId: "agent", agentDigest: await digest("2".repeat(64)), expiresAt: Date.now() + 3 * CONNECTION_CAP_MS });
  const userId = await f.call(oauth.createUser, { method: { name: "fixture", profile: {} } }) as Doc<"users">["_id"];
  f.browserUser = userId; f.grant.userId = userId;
  const link = await f.call(oauth.installLink, { id: "link", generation: 1, userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: [...OAUTH_SCOPES], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + CONNECTION_CAP_MS }) as { linkId: Doc<"identityLinks">["_id"]; generation: number };
  await f.call(oauth.activateLink, link);
  return { f, userId, link };
}
function request() { return { token: "", oauthBearer: "actual-access", backendId: "backend", projectId: "project", protocolVersion: 1, clientVersion: CLIENT_VERSION, capabilities: [...CAPABILITIES], requestId: "domain_request" }; }
const rejected = (error: unknown) => !!error && typeof error === "object" && "data" in error;
const code = (expected: string) => (error: unknown) => rejected(error) && (error as { data: { code?: string } }).data.code === expected;
// Direct row seeding supplies listing volume only: no handler wrote these rows, they are
// registered metadata, and every protected operation still rechecks live authority. An
// explicit increasing _creationTime makes the simulated descending index order exact.
function seedConnections(f: ConnectFixture, userId: string, specs: { revoked?: boolean; expired?: boolean }[]) {
  return specs.map((spec, index) => f.seed("mcpConnections", { grantId: `seed_grant_${index}`, userId, backendId: "backend", projectId: "project", resource: `${site}/mcp`, clientId: "host", linkId: "seed_link", linkGeneration: 1, membershipId: "seed_membership", membershipGeneration: 1, sourceCredentialId: "agent", memberId: "agent", scopes: ["coord:read"], grantCreatedAt: Date.now() - 1000, absoluteExpiresAt: spec.expired ? Date.now() - 1 : Date.now() + CONNECTION_CAP_MS, ...(spec.revoked ? { revokedAt: Date.now() } : {}) }, Date.now() + index));
}
// Real owner installs, so each generation advance and its revocation sweep is authoritative.
async function installGenerations(f: ConnectFixture, userId: Doc<"users">["_id"], count: number, from = 2) {
  for (let generation = from; generation < from + count; generation++)
    await f.call(oauth.installLink, { id: `history_${generation}`, generation, userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 120_000 });
}
type Page = { complete: boolean; nextCursor: string | null } & Record<string, unknown>;
async function walk(key: "links" | "connections", fetch: (args: { cursor?: string; pageSize?: number }) => Promise<Page>, pageSize?: number) {
  const ids: string[] = [], pages: Record<string, unknown>[][] = [];
  const size = pageSize === undefined ? {} : { pageSize };
  let cursor: string | undefined, guard = 0;
  for (;;) {
    const page = await fetch({ ...size, ...(cursor === undefined ? {} : { cursor }) });
    const rows = page[key] as Record<string, unknown>[];
    pages.push(rows);
    for (const row of rows) ids.push(String(row[key === "links" ? "linkId" : "connectionId"]));
    if (page.complete) { assert.equal(page.nextCursor, null); break; }
    assert.equal(typeof page.nextCursor, "string"); cursor = page.nextCursor!;
    if (++guard > 400) assert.fail("cursor walk never completed");
  }
  return { ids, pages };
}
const connectionPage = (f: ConnectFixture) => (args: { cursor?: string; pageSize?: number }) => f.call(connect.connectionPage, args) as unknown as Promise<Page>;
const linkPage = (f: ConnectFixture) => (args: { cursor?: string; pageSize?: number }) => f.call(connect.linkPage, args) as unknown as Promise<Page>;
async function reviewed(f: ConnectFixture, link: { linkId: Doc<"identityLinks">["_id"]; generation: number }) {
  const pending = await handoff(f);
  const view = await f.call(connect.review, { handoffId: pending.handoffId, ...link }) as { digest: string };
  const done = await f.call(connect.complete, { handoffId: pending.handoffId, ...link, digest: view.digest }) as { state: string; projectId: string; absoluteExpiresAt: number };
  return { handoffId: pending.handoffId, digest: view.digest, ...done };
}
async function handoff(f: ConnectFixture) { return await f.call(connect.finish, { bearer: "actual-access" }) as { handoffId: string; state: string; url: string }; }
async function rpc(f: ConnectFixture, method: string, params: Record<string, unknown>) {
  return mcpIngress.handleMcp(f.context() as unknown as Parameters<typeof mcpIngress.handleMcp>[0], new Request(`${site}/mcp`, { method: "POST", headers: { Authorization: "Bearer actual-access", "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }));
}

test("unconsented access exposes only onboarding tools; exact browser consent and host retry verify project status", async () => {
  const { f, link } = await setup();
  const listing = await (await rpc(f, "tools/list", {})).json() as { result: { tools: Array<{ name: string }> } };
  assert.deepEqual(listing.result.tools.map(tool => tool.name), ["coord_finish_connect", "coord_connect_status", "coord_cancel_connect"]);
  await assert.rejects(f.call(projects.status, request()), rejected);
  const pending = await handoff(f); assert.equal(pending.state, "pending"); assert(!pending.url.includes("actual-access"));
  assert.deepEqual(await handoff(f), pending);
  const own = await f.call(connect.identity, {}) as { links: unknown[] }; assert.equal(own.links.length, 1);
  const review = await f.call(connect.review, { handoffId: pending.handoffId, ...link }) as { digest: string; review: { grantId: string; scopes: string[] } };
  assert.equal(review.review.grantId, "grant");
  await assert.rejects(f.call(connect.complete, { handoffId: pending.handoffId, ...link, digest: "forged" }), rejected);
  const completed = await f.call(connect.complete, { handoffId: pending.handoffId, ...link, digest: review.digest }) as { state: string };
  assert.equal(completed.state, "authorized_awaiting_host");
  const finish = await (await rpc(f, "tools/call", { name: "coord_finish_connect", arguments: {} })).json() as { result: { content: Array<{ text: string }> } };
  assert.match(JSON.stringify(finish), /connected/);
  // Restart is the named way to discover project tools, and re-authenticating is named as the
  // thing that discards this binding: /mcp reconnect on Claude Code ran a full OAuth
  // authorization, minted a new grant and threw away the connection just completed.
  assert.match(JSON.stringify(finish), /Restart this host's session to discover project tools/);
  assert.match(JSON.stringify(finish), /Do not re-authenticate or re-run the host's login to refresh them/);
  assert.match(JSON.stringify(finish), /Connect state is per grant, so a new login mints a new grant that does not carry this connection/);
  assert.match(JSON.stringify(finish), /must be authorized in the browser again/);
  assert.match(JSON.stringify(finish), /Automatic same-conversation refresh is host-dependent and unqualified/);
  // No wording survives that names refreshing, re-listing or reconnecting as the remedy.
  assert.doesNotMatch(JSON.stringify(finish), /re-list/);
  assert.doesNotMatch(JSON.stringify(finish), /reconnect or restart/);
  // The caution is conditional on a fresh login, never a claim about every host's reconnect:
  // only Claude Code was exercised, so Codex is not characterised here.
  assert.match(JSON.stringify(finish), /treat a host reconnect control the same way if it performs a fresh login/);
  const relisted = await (await rpc(f, "tools/list", {})).json() as { result: { tools: Array<{ name: string }> } };
  assert(relisted.result.tools.some(tool => tool.name === "coord_status"));
  const status = await f.call(connect.status, { handoffId: pending.handoffId }) as { state: string }; assert.equal(status.state, "connected");
  assert.equal((await f.call(projects.status, request()) as { project: { id: string } }).project.id, "project");
  assert(!JSON.stringify([...f.rows.values()]).includes("actual-access"));
});

test("handoffs reject wrong browser user, invalid bearer, stale digest, source revoke, cancellation and expiry", async () => {
  for (const mode of ["wrong_user", "revoked_source", "cancelled", "expired", "scope_changed"] as const) {
    const { f, link } = await setup(); const pending = await handoff(f);
    const review = await f.call(connect.review, { handoffId: pending.handoffId, ...link }) as { digest: string };
    if (mode === "wrong_user") f.browserUser = await f.call(oauth.createUser, { method: { name: "fixture", profile: {} } }) as string;
    if (mode === "revoked_source") f.patch(f.find("credentials", "agent")._id, { revokedAt: Date.now() });
    if (mode === "cancelled") await f.call(connect.cancel, { handoffId: pending.handoffId });
    if (mode === "expired") f.patch(f.find("connectHandoffs", pending.handoffId)._id, { expiresAt: Date.now() - 1 });
    if (mode === "scope_changed") f.grant.scopes = ["coord:read"];
    const before = structuredClone(f.rows);
    await assert.rejects(f.call(connect.complete, { handoffId: pending.handoffId, ...link, digest: review.digest }), rejected);
    assert.deepEqual(f.rows, before);
  }
  const { f } = await setup(); f.validBearer = false;
  await assert.rejects(handoff(f), rejected);
});

test("cancel cannot disconnect established consent or revive a terminal handoff; scopes never expand past reviewed attempt", async () => {
  const { f, link } = await setup(); f.grant.scopes = ["coord:read"];
  const pending = await handoff(f);
  f.grant.scopes = [...OAUTH_SCOPES];
  const reviewed = await f.call(connect.review, { ...link, handoffId: pending.handoffId }) as { digest: string; review: { scopes: string[] } };
  assert.deepEqual(reviewed.review.scopes, ["coord:read"]);
  await f.call(connect.complete, { ...link, handoffId: pending.handoffId, digest: reviewed.digest });
  await f.call(connect.cancel, { handoffId: pending.handoffId });
  const connection = [...f.rows.values()].find(row => row._table === "mcpConnections")!;
  assert.deepEqual(connection.scopes, ["coord:read"]); assert.equal(connection.revokedAt, undefined);
  const other = await setup(), abandoned = await handoff(other.f);
  await other.f.call(connect.hostCancel, { bearer: "actual-access" });
  // Cancelling ends that attempt alone: the next finish opens a new one on the same grant,
  // and the cancelled row stays cancelled and still completes nothing.
  const successor = await handoff(other.f);
  assert.equal(successor.state, "pending"); assert.notEqual(successor.handoffId, abandoned.handoffId);
  assert.equal(other.f.find("connectHandoffs", abandoned.handoffId).state, "cancelled");
  await assert.rejects(other.f.call(connect.complete, { ...other.link, handoffId: abandoned.handoffId, digest: reviewed.digest }), rejected);
});

test("protected owner state digest prevents stale replacement and uses existing install invariants", async () => {
  const { f, userId } = await setup();
  const selected = { userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent" };
  const inspection = await f.call(connect.inspectOwnerLink, selected) as { digest: string; highestGeneration: number; review: { existing: unknown[] } };
  assert.equal(inspection.highestGeneration, 1); assert.equal(inspection.review.existing.length, 1);
  const input = { ...selected, id: "replacement", generation: 2, scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 120_000, expectedStateDigest: inspection.digest };
  await f.call(oauth.revokeLink, { linkId: f.find("identityLinks", "link")._id, generation: 1 });
  await assert.rejects(f.call(connect.installOwnerLink, input), rejected);
  assert(![...f.rows.values()].some(row => row.id === "replacement"));
  const current = await f.call(connect.inspectOwnerLink, selected) as { digest: string };
  await f.call(connect.installOwnerLink, { ...input, expectedStateDigest: current.digest });
  assert.equal(f.find("identityLinks", "replacement").generation, 2);
});

test("supported installed passkey method emits registration ceremony only and validates username before writes", async () => {
  const f = new ConnectFixture();
  const invalid = await f.call(signin.startSignInWithUsernamePasskey, { username: "" }) as { success: boolean };
  assert.equal(invalid.success, false); assert.equal(f.challenges.length, 0);
  const start = await f.call(signin.startSignInWithUsernamePasskey, { username: "human_example" }) as { success: boolean; step: string; options: { authenticatorSelection: { userVerification: string; residentKey: string }; rp: { id: string } } };
  assert.equal(start.step, "register"); assert.equal(start.options.authenticatorSelection.userVerification, "required"); assert.equal(start.options.authenticatorSelection.residentKey, "required");
  assert.equal(start.options.rp.id, new URL(site).hostname); assert.equal(f.challenges.length, 1);
  assert.equal(f.rows.size, 0); // No Auth app identity, project membership or approval key exists before actual finish.
});

test("connected status rechecks current root and read scope rather than trusting the historical success receipt", async () => {
  for (const cutoff of ["root", "scope"] as const) {
    const { f, link } = await setup(), pending = await handoff(f);
    const view = await f.call(connect.review, { ...link, handoffId: pending.handoffId }) as { digest: string };
    await f.call(connect.complete, { ...link, handoffId: pending.handoffId, digest: view.digest });
    await rpc(f, "tools/call", { name: "coord_finish_connect", arguments: {} });
    assert.equal((await f.call(connect.status, { handoffId: pending.handoffId }) as { state: string }).state, "connected");
    if (cutoff === "scope") f.grant.scopes = ["coord:propose"];
    else {
      const connection = [...f.rows.values()].find(row => row._table === "mcpConnections")!;
      f.patch(f.find("credentials", String(connection.rootCredentialId))._id, { revokedAt: Date.now() });
    }
    await assert.rejects(f.call(connect.status, { handoffId: pending.handoffId }), rejected);
    await assert.rejects(f.call(connect.hostStatus, { bearer: "actual-access" }), rejected);
  }
});

test("terminal handoff races and completion replay preserve one exact consent and reauthorize its source", async () => {
  for (const winner of ["cancel", "complete"] as const) {
    const { f, link } = await setup(), pending = await handoff(f);
    const review = await f.call(connect.review, { ...link, handoffId: pending.handoffId }) as { digest: string };
    const completeArgs = { ...link, handoffId: pending.handoffId, digest: review.digest };
    const results = winner === "cancel"
      ? await Promise.allSettled([f.call(connect.cancel, { handoffId: pending.handoffId }), f.call(connect.complete, completeArgs)])
      : await Promise.allSettled([f.call(connect.complete, completeArgs), f.call(connect.cancel, { handoffId: pending.handoffId })]);
    assert.equal(results[0]!.status, "fulfilled");
    if (winner === "cancel") assert.equal(results[1]!.status, "rejected");
    else {
      const before = structuredClone(f.rows); await f.call(connect.complete, completeArgs); assert.deepEqual(f.rows, before);
      f.patch(f.find("credentials", "agent")._id, { revokedAt: Date.now() });
      await assert.rejects(f.call(connect.complete, completeArgs), rejected);
    }
  }
});

test("no public consent path can create project consent", async () => {
  assert.equal("consentGrant" in oauth, false, "no public un-ceilinged consent mutation is exported");
  // A valid bearer with no browser session reaches onboarding only.
  const bearerOnly = await setup();
  bearerOnly.f.browserUser = null;
  assert.equal((await handoff(bearerOnly.f)).state, "pending");
  await assert.rejects(bearerOnly.f.call(connect.identity, {}), code("UNAUTHORIZED"));
  assert(![...bearerOnly.f.rows.values()].some(row => row._table === "mcpConnections"));
  // A live browser session with no reviewed handoff of its own cannot reach one either.
  for (const state of ["absent", "pending", "cancelled", "expired"] as const) {
    const { f, link } = await setup();
    const pending = state === "absent" ? { handoffId: "a".repeat(64) } : await handoff(f);
    if (state === "cancelled") await f.call(connect.cancel, { handoffId: pending.handoffId });
    if (state === "expired") f.patch(f.find("connectHandoffs", pending.handoffId)._id, { expiresAt: Date.now() - 1 });
    const before = structuredClone(f.rows);
    const expected = state === "absent" ? "NOT_FOUND" : state === "pending" ? "IDEMPOTENCY_CONFLICT" : "FORBIDDEN";
    await assert.rejects(f.call(connect.complete, { handoffId: pending.handoffId, ...link, digest: "f".repeat(64) }), code(expected));
    assert.deepEqual(f.rows, before);
    assert(![...f.rows.values()].some(row => row._table === "mcpConnections"));
  }
  // Only connect.complete, with the exact server-recomputed digest, creates the record.
  const { f, link } = await setup(), pending = await handoff(f);
  const view = await f.call(connect.review, { handoffId: pending.handoffId, ...link }) as { digest: string };
  await assert.rejects(f.call(connect.complete, { handoffId: pending.handoffId, ...link, digest: `${view.digest[0] === "0" ? "1" : "0"}${view.digest.slice(1)}` }), code("IDEMPOTENCY_CONFLICT"));
  assert(![...f.rows.values()].some(row => row._table === "mcpConnections"));
  await f.call(connect.complete, { handoffId: pending.handoffId, ...link, digest: view.digest });
  assert.equal([...f.rows.values()].filter(row => row._table === "mcpConnections").length, 1);
});

test("a grandfathered handoff-less connection still binds and reads back", async () => {
  // Deliberate grandfathering of records written before the reviewed handoff flow existed.
  // Adopting one is NOT a claim that it passed the exact review and digest contract; no new
  // consent can be created this way, which the preceding test pins.
  const { f, link } = await setup();
  await reviewed(f, link);
  const handoffRow = [...f.rows.values()].find(row => row._table === "connectHandoffs")!;
  f.rows.delete(String(handoffRow._id));
  assert.equal((await f.call(connect.hostStatus, { bearer: "actual-access" }) as { state: string }).state, "authorized_awaiting_host");
  const bound = await f.call(connect.finish, { bearer: "actual-access" }) as { state: string; projectId: string };
  assert.equal(bound.state, "bound"); assert.equal(bound.projectId, "project");
  assert.equal((await f.call(connect.hostStatus, { bearer: "actual-access" }) as { state: string }).state, "connected");
  assert(![...f.rows.values()].some(row => row._table === "connectHandoffs"));
});

test("browser connected receipt obeys ordinary metadata, protocol and capability guards after host success", async () => {
  for (const change of [{ writersPaused: true }, { protocolVersion: 999 }, { requiredCapabilities: ["unknown_required_capability"] }] as const) {
    const { f, link } = await setup(), pending = await handoff(f);
    const reviewed = await f.call(connect.review, { ...link, handoffId: pending.handoffId }) as { digest: string };
    await f.call(connect.complete, { ...link, handoffId: pending.handoffId, digest: reviewed.digest });
    await rpc(f, "tools/call", { name: "coord_finish_connect", arguments: {} });
    assert.equal((await f.call(connect.status, { handoffId: pending.handoffId }) as { state: string }).state, "connected");
    const metadata = [...f.rows.values()].find(row => row._table === "metadata")!;
    f.patch(String(metadata._id), change);
    const before = structuredClone(f.rows);
    await assert.rejects(f.call(projects.status, request()), rejected);
    await assert.rejects(f.call(connect.status, { handoffId: pending.handoffId }), rejected);
    assert.deepEqual(f.rows, before);
  }
});

test("paginated link and connection listings cover unbounded history and reach every record exactly once", async () => {
  const { f, userId } = await setup();
  const historical = seedConnections(f, userId, Array.from({ length: 120 }, (_unused, index) => index % 2 ? { revoked: true } : { expired: true }));
  const current = seedConnections(f, userId, Array.from({ length: 7 }, () => ({})));
  await installGenerations(f, userId, 101);
  // identity NEVER refuses on volume. It takes 101 rows per table over the same stable
  // newest-first index ranges, returns at most 100, and the 101st row only flips a boolean.
  // No COVERAGE_INCOMPLETE cap survives anywhere in it, and it exposes no cursor at all.
  const own = await f.call(connect.identity, {}) as { userId: string; links: unknown[]; linksMore: boolean; connections: unknown[]; connectionsMore: boolean };
  assert.deepEqual(Object.keys(own).sort(), ["connections", "connectionsMore", "links", "linksMore", "userId"]);
  assert.equal(own.connectionsMore, true); assert.equal(own.linksMore, true);
  // The stale-tab contract: a no-argument read restores the pre-repair visible volume, so a
  // tab on old JavaScript sees up to 100 records per list rather than a 5-record first page.
  assert.equal(own.connections.length, 100);
  assert(own.links.length <= 100, "identity returns at most 100 link rows");
  assert.doesNotMatch(JSON.stringify(own), /COVERAGE_INCOMPLETE/);
  const connections = await walk("connections", connectionPage(f));
  assert.equal(connections.ids.length, 127); assert.equal(new Set(connections.ids).size, 127);
  assert.deepEqual([...connections.ids].sort(), [...historical, ...current].sort());
  const links = await walk("links", linkPage(f));
  assert.equal(links.ids.length, 102); assert.equal(new Set(links.ids).size, 102);
  assert(connections.pages.every(page => page.length <= 5) && links.pages.every(page => page.length <= 5));
  assert.equal(connections.pages.at(-1)!.length, 2); assert.equal(links.pages.at(-1)!.length, 2);
});

test("a current connection beyond the first page stays reachable and individually revocable", async () => {
  const { f, userId } = await setup();
  const seeded = seedConnections(f, userId, Array.from({ length: 7 }, () => ({})));
  const first = await f.call(connect.connectionPage, {}) as { connections: { connectionId: string }[]; complete: boolean; nextCursor: string | null };
  assert.equal(first.connections.length, 5); assert.equal(first.complete, false);
  const second = await f.call(connect.connectionPage, { cursor: first.nextCursor! }) as { connections: { connectionId: string; revoked: boolean; expired: boolean }[]; complete: boolean; nextCursor: string | null };
  assert.equal(second.connections.length, 2); assert.equal(second.complete, true); assert.equal(second.nextCursor, null);
  const target = second.connections[0]!;
  assert(!first.connections.some(row => row.connectionId === target.connectionId), "this current record is reachable only on page two");
  assert.equal(target.revoked, false); assert.equal(target.expired, false);
  await f.call(oauth.revokeConnection, { connectionId: target.connectionId as Doc<"mcpConnections">["_id"] });
  assert.deepEqual(f.revokedGrants, [String(f.rows.get(target.connectionId)!.grantId)]);
  const walked = await walk("connections", connectionPage(f));
  assert.deepEqual([...walked.ids].sort(), [...seeded].sort(), "the other records stay listed unchanged");
  const rows = walked.pages.flat() as { connectionId: string; revoked: boolean }[];
  assert.deepEqual(rows.filter(row => row.revoked).map(row => row.connectionId), [target.connectionId]);
});

test("a cursor stays usable when a record expires between pages and never restarts the listing", async () => {
  const { f, userId } = await setup();
  const seeded = seedConnections(f, userId, Array.from({ length: 8 }, () => ({})));
  const first = await f.call(connect.connectionPage, {}) as { connections: { connectionId: string }[]; nextCursor: string | null };
  const cursor = first.nextCursor!; assert.equal(typeof cursor, "string");
  // This is the amendment that motivated removing every time value from the paginated index
  // range: a record whose cap elapses after page one must not invalidate the cursor or
  // restart the listing. Expiry is patched onto the row rather than faking the clock.
  const later = seeded.filter(id => !first.connections.some(row => row.connectionId === id));
  f.patch(later[0]!, { absoluteExpiresAt: Date.now() - 1 });
  const second = await f.call(connect.connectionPage, { cursor }) as { connections: { connectionId: string; expired: boolean }[]; complete: boolean };
  assert.equal(second.connections.length, 3); assert.equal(second.complete, true);
  assert(!second.connections.some(row => first.connections.some(seen => seen.connectionId === row.connectionId)), "page two is not a restarted page one");
  assert.deepEqual(second.connections.filter(row => row.expired).map(row => row.connectionId), [later[0]]);
  assert.deepEqual([...first.connections.map(row => row.connectionId), ...second.connections.map(row => row.connectionId)].sort(), [...seeded].sort());
});

test("expiry and revocation are classified for display only and never confer or extend authority", async () => {
  const { f, userId, link } = await setup();
  const [plain, expiredOnly, revokedOnly, both] = seedConnections(f, userId, [{}, { expired: true }, { revoked: true }, { revoked: true, expired: true }]) as [string, string, string, string];
  const classify = (rows: { connectionId: string; revoked: boolean; expired: boolean }[]) => (id: string) => { const row = rows.find(candidate => candidate.connectionId === id); assert(row); return { revoked: row.revoked, expired: row.expired }; };
  const listed = classify((await f.call(connect.connectionPage, { pageSize: 25 }) as { connections: { connectionId: string; revoked: boolean; expired: boolean }[] }).connections);
  assert.deepEqual(listed(plain), { revoked: false, expired: false });
  assert.deepEqual(listed(expiredOnly), { revoked: false, expired: true });
  assert.deepEqual(listed(revokedOnly), { revoked: true, expired: false });
  assert.deepEqual(listed(both), { revoked: true, expired: true });
  const view = await reviewed(f, link);
  await rpc(f, "tools/call", { name: "coord_finish_connect", arguments: {} });
  assert.equal((await f.call(projects.status, request()) as { project: { id: string } }).project.id, "project");
  const real = [...f.rows.values()].find(row => row._table === "mcpConnections" && row.grantId === "grant")!;
  f.patch(String(real._id), { absoluteExpiresAt: Date.now() - 1 });
  const after = classify((await f.call(connect.connectionPage, { pageSize: 25 }) as { connections: { connectionId: string; revoked: boolean; expired: boolean }[] }).connections);
  assert.deepEqual(after(String(real._id)), { revoked: false, expired: true });
  // A listed expired record is still refused by every real protected operation.
  await assert.rejects(f.call(projects.status, request()), code("UNAUTHORIZED"));
  await assert.rejects(f.call(connect.status, { handoffId: view.handoffId }), code("UNAUTHORIZED"));
  await assert.rejects(f.call(connect.finish, { bearer: "actual-access" }), code("UNAUTHORIZED"));
});

test("omitting a cursor restarts page one, and empty or partial pages report completion", async () => {
  const { f, userId } = await setup();
  const fresh = await f.call(oauth.createUser, { method: { name: "fixture", profile: {} } }) as Doc<"users">["_id"];
  f.browserUser = fresh;
  const none = await f.call(connect.identity, {}) as Record<string, unknown>;
  // identity carries no cursor and no completion flag: only the two "more" booleans, which
  // stay false below 100 records. Cursors come from linkPage/connectionPage alone.
  assert.deepEqual(none, { userId: fresh, links: [], linksMore: false, connections: [], connectionsMore: false });
  assert.deepEqual(await f.call(connect.linkPage, {}), { links: [], complete: true, nextCursor: null });
  assert.deepEqual(await f.call(connect.connectionPage, {}), { connections: [], complete: true, nextCursor: null });
  f.browserUser = userId;
  seedConnections(f, userId, Array.from({ length: 7 }, () => ({})));
  const first = await f.call(connect.connectionPage, {}) as { connections: unknown[]; nextCursor: string | null };
  const second = await f.call(connect.connectionPage, { cursor: first.nextCursor! }) as { connections: unknown[]; complete: boolean; nextCursor: string | null };
  assert.equal(second.connections.length, 2); assert.equal(second.complete, true); assert.equal(second.nextCursor, null);
  // No cursor is remembered server-side: omitting it always restarts at page one.
  assert.deepEqual(await f.call(connect.connectionPage, {}), first);
});

test("every listing query refuses an absent browser session and a disabled identity", async () => {
  for (const state of ["absent", "disabled"] as const) {
    const { f, userId } = await setup();
    if (state === "absent") f.browserUser = null; else f.patch(userId, { enabled: false, disabledAt: Date.now() });
    for (const query of [connect.identity, connect.linkPage, connect.connectionPage])
      await assert.rejects(f.call(query as typeof connect.connectionPage, {}), code("UNAUTHORIZED"));
  }
});

test("page size is server-bounded and refused rather than clamped", async () => {
  const { f } = await setup();
  for (const pageSize of [0, 26, -1, 1.5])
    for (const query of [connect.linkPage, connect.connectionPage])
      await assert.rejects(f.call(query as typeof connect.connectionPage, { pageSize }), code("INVALID_INPUT"));
  assert.equal((await f.call(connect.linkPage, { pageSize: 1 }) as { links: unknown[]; complete: boolean }).links.length, 1);
  assert.equal((await f.call(connect.connectionPage, { pageSize: 25 }) as { complete: boolean }).complete, true);
  // identity takes no pageSize at all, so there is no size to clamp or refuse. This fixture
  // invokes _handler directly and therefore bypasses Convex's argument validator, so the
  // declared validator itself is asserted: an empty object validator rejects any argument,
  // including pageSize, before any handler code runs.
  const declaredArgs = (query: unknown) => (query as { exportArgs(): string }).exportArgs();
  assert.equal(declaredArgs(connect.identity), JSON.stringify({ type: "object", value: {} }));
  for (const query of [connect.linkPage, connect.connectionPage])
    assert.match(declaredArgs(query), /"pageSize":\{"fieldType":\{"type":"number"\},"optional":true\}/);
});

test("identity reads each listing table exactly once and never paginates", async () => {
  const { f, userId } = await setup();
  seedConnections(f, userId, Array.from({ length: 3 }, () => ({})));
  await installGenerations(f, userId, 3);
  // A reactive query journal is one opaque value per query function, so a second .paginate()
  // in the same function is unsafe. identity reads two tables, so it must not paginate at
  // all. The fixture counts index reads, which makes a second paginate directly detectable:
  // if identity regained one, probe.paginate would no longer be 0 here.
  f.probe = { paginate: 0, take: [] };
  const own = await f.call(connect.identity, {}) as Record<string, unknown>;
  assert.equal(f.probe.paginate, 0, "identity performs no pagination");
  assert.deepEqual(f.probe.take, ["identityLinks", "mcpConnections"], "exactly one bounded read per table");
  // The counter is a fixture simulation: it proves this handler calls no paginate, not that
  // the Convex runtime would reject a second one. That constraint is a runtime property.
  for (const key of ["linksCursor", "connectionsCursor", "linksComplete", "connectionsComplete", "nextCursor", "cursor"])
    assert.equal(Object.hasOwn(own, key), false, `identity exposes no ${key}`);
  for (const [query, table] of [[connect.linkPage, "identityLinks"], [connect.connectionPage, "mcpConnections"]] as const) {
    f.probe = { paginate: 0, take: [] };
    await f.call(query as typeof connect.connectionPage, {});
    assert.equal(f.probe.paginate, 1, `${table} page uses exactly one paginate`);
    assert.deepEqual(f.probe.take, [], "a page query takes nothing outside its paginated range");
  }
});

test("a degraded link listing never disables connections, and the no-argument first page keeps today's meaning", async () => {
  const { f, userId, link } = await setup();
  seedConnections(f, userId, Array.from({ length: 3 }, () => ({})));
  const before = await f.call(connect.identity, {}) as { userId: string; links: Record<string, unknown>[]; linksMore: boolean; connections: Record<string, unknown>[]; connectionsMore: boolean };
  assert.equal(before.userId, userId); assert.equal(before.links.length, 1);
  // Fewer than 100 records of either kind: both "more" flags stay false.
  assert.equal(before.linksMore, false); assert.equal(before.connectionsMore, false);
  assert.equal(Object.hasOwn(before.links[0]!, "selectable"), false, "identity keeps today's server-filtered link shape");
  assert.deepEqual(Object.keys(before.connections[0]!).sort(), ["absoluteExpiresAt", "connectionId", "expired", "projectId", "revoked"]);
  // Every link now fails its current-authority check, so identity's filtered list is empty.
  // The connections list is read independently in the same query and keeps listing normally.
  f.patch(link.linkId, { revokedAt: Date.now() });
  const degraded = await f.call(connect.identity, {}) as { userId: string; links: unknown[]; linksMore: boolean; connections: unknown[]; connectionsMore: boolean };
  assert.deepEqual(degraded.links, []); assert.equal(degraded.userId, userId); assert.equal(degraded.connections.length, 3);
  assert.equal(degraded.linksMore, false); assert.equal(degraded.connectionsMore, false);
  const listedLinks = await f.call(connect.linkPage, {}) as { links: { selectable: boolean }[] };
  assert.deepEqual(listedLinks.links.map(row => row.selectable), [false]);
  const listedConnections = await f.call(connect.connectionPage, {}) as { connections: unknown[]; complete: boolean };
  assert.equal(listedConnections.connections.length, 3); assert.equal(listedConnections.complete, true);
});

test("owner review lists the complete affected unrevoked set beyond the history preview and revokes all of it", async () => {
  const { f, userId } = await setup();
  await installGenerations(f, userId, 24);
  const stranded = f.find("identityLinks", "history_3")._id;
  // An older generation the replacement sweep never revoked. It falls outside the newest-20
  // history preview, so only the complete affected set can keep it reviewable.
  f.patch(stranded, { revokedAt: undefined });
  const selected = { userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent" };
  const inspection = await f.call(connect.inspectOwnerLink, selected) as { digest: string; highestGeneration: number; review: { highestGeneration: number; affected: { id: string; generation: number }[]; existing: { generation: number }[]; existingTruncated: boolean } };
  assert.equal(inspection.highestGeneration, 25); assert.equal(inspection.review.highestGeneration, 25);
  assert.deepEqual(inspection.review.affected.map(row => row.generation), [3, 25]);
  assert.deepEqual(inspection.review.affected.map(row => row.id), ["history_25", "history_3"].sort((a, b) => Number(a.slice(8)) - Number(b.slice(8))));
  assert.deepEqual(inspection.review.existing.map(row => row.generation), Array.from({ length: 20 }, (_unused, index) => index + 6));
  assert.equal(inspection.review.existingTruncated, true);
  await f.call(connect.installOwnerLink, { ...selected, id: "history_26", generation: 26, scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 120_000, expectedStateDigest: inspection.digest });
  assert.equal(typeof f.rows.get(stranded)!.revokedAt, "number", "the stranded older generation is revoked by the replacement");
  assert.equal(typeof f.find("identityLinks", "history_25").revokedAt, "number");
  assert.equal(f.find("identityLinks", "history_26").generation, 26);
});

test("a stale owner inspection or a changed affected set rejects installation", async () => {
  for (const change of ["generation", "affected"] as const) {
    const { f, userId } = await setup();
    await installGenerations(f, userId, 24);
    const stranded = f.find("identityLinks", "history_3")._id as Doc<"identityLinks">["_id"];
    f.patch(stranded, { revokedAt: undefined });
    const selected = { userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent" };
    const stale = await f.call(connect.inspectOwnerLink, selected) as { digest: string };
    if (change === "generation") await installGenerations(f, userId, 1, 26);
    else await f.call(oauth.revokeLink, { linkId: stranded, generation: 3 });
    const current = await f.call(connect.inspectOwnerLink, selected) as { digest: string };
    assert.notEqual(current.digest, stale.digest, "a change to the affected set moves the reviewed state digest");
    const input = { ...selected, id: "replacement", generation: change === "generation" ? 27 : 26, scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 120_000 };
    await assert.rejects(f.call(connect.installOwnerLink, { ...input, expectedStateDigest: stale.digest }), code("IDEMPOTENCY_CONFLICT"));
    assert(![...f.rows.values()].some(row => row.id === "replacement"));
    await f.call(connect.installOwnerLink, { ...input, expectedStateDigest: current.digest });
    assert.equal(f.find("identityLinks", "replacement").generation, input.generation);
  }
});

test("a change confined to already-revoked history outside the preview deliberately does not move the digest", async () => {
  const { f, userId } = await setup();
  await installGenerations(f, userId, 24);
  const selected = { userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent" };
  const before = await f.call(connect.inspectOwnerLink, selected) as { digest: string; review: { existing: { generation: number }[]; affected: { id: string }[] } };
  assert.deepEqual(before.review.affected.map(row => row.id), ["history_25"]);
  assert(!before.review.existing.some(row => row.generation === 2), "generation 2 sits outside the newest-20 preview");
  // Deliberate, recorded bound: an already-revoked generation outside the preview is neither
  // affected nor displayed, so changing it cannot move the digest. Such a change only removes
  // authority; it can never revive a dead link, alter the next generation or permit reassignment.
  const outside = f.find("identityLinks", "history_2")._id;
  assert.equal(typeof f.rows.get(outside)!.revokedAt, "number");
  f.patch(outside, { expiresAt: Date.now() + 5, revokedAt: Date.now() + 1, active: false });
  const after = await f.call(connect.inspectOwnerLink, selected) as { digest: string };
  assert.equal(after.digest, before.digest);
});

test("generation monotonicity, link identity collisions and tombstone retention are preserved", async () => {
  const { f, userId } = await setup();
  const base = { userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 120_000 };
  let size = f.rows.size;
  const grew = () => { assert(f.rows.size >= size, "tombstones are never deleted, only added to"); size = f.rows.size; };
  await f.call(oauth.installLink, { ...base, id: "second", generation: 2 }); grew();
  for (const generation of [1, 2]) await assert.rejects(f.call(oauth.installLink, { ...base, id: `rejected_${generation}`, generation }), code("IDEMPOTENCY_CONFLICT"));
  await assert.rejects(f.call(oauth.installLink, { ...base, id: "second", generation: 3 }), code("IDEMPOTENCY_CONFLICT"));
  await assert.rejects(f.call(oauth.installLink, { ...base, id: "link", generation: 3 }), code("IDEMPOTENCY_CONFLICT"));
  grew();
  await f.call(oauth.installLink, { ...base, id: "third", generation: 3 }); grew();
  assert.equal(typeof f.find("identityLinks", "link").revokedAt, "number");
  assert.equal(typeof f.find("identityLinks", "second").revokedAt, "number");
  assert.equal(f.find("identityLinks", "third").revokedAt, undefined);
  assert.equal([...f.rows.values()].filter(row => row._table === "identityLinks").length, 3);
});

test("review and completion retry semantics keep their exact refusal codes", async () => {
  const { f, link } = await setup(), pending = await handoff(f);
  const selector = { handoffId: pending.handoffId, ...link };
  const view = await f.call(connect.review, selector) as { digest: string };
  await assert.rejects(f.call(connect.review, { ...selector, generation: 2 }), code("FORBIDDEN"));
  await assert.rejects(f.call(connect.complete, { ...selector, generation: 2, digest: view.digest }), code("FORBIDDEN"));
  await assert.rejects(f.call(connect.complete, { ...selector, digest: "f".repeat(64) }), code("IDEMPOTENCY_CONFLICT"));
  assert(![...f.rows.values()].some(row => row._table === "mcpConnections"));
  const completed = await f.call(connect.complete, { ...selector, digest: view.digest }) as { state: string };
  const settled = structuredClone(f.rows);
  assert.deepEqual(await f.call(connect.complete, { ...selector, digest: view.digest }), completed);
  assert.deepEqual(f.rows, settled, "completion replay writes nothing new");
  assert.equal([...f.rows.values()].filter(row => row._table === "mcpConnections").length, 1);
  for (const terminal of ["cancelled", "expired"] as const) {
    const other = await setup(), attempt = await handoff(other.f);
    const theirs = { handoffId: attempt.handoffId, ...other.link };
    const shown = await other.f.call(connect.review, theirs) as { digest: string };
    if (terminal === "cancelled") await other.f.call(connect.cancel, theirs);
    else other.f.patch(other.f.find("connectHandoffs", attempt.handoffId)._id, { expiresAt: Date.now() - 1 });
    await assert.rejects(other.f.call(connect.complete, { ...theirs, digest: shown.digest }), code("FORBIDDEN"));
    assert(![...other.f.rows.values()].some(row => row._table === "mcpConnections"));
  }
});

test("listings, refresh and rebinding never move the original cap, and replacement still denies descendants", async () => {
  const { f, userId, link } = await setup();
  const consent = await reviewed(f, link);
  await rpc(f, "tools/call", { name: "coord_finish_connect", arguments: {} });
  const connection = [...f.rows.values()].find(row => row._table === "mcpConnections")!;
  const cap = Number(connection.absoluteExpiresAt);
  assert.equal(cap, consent.absoluteExpiresAt);
  const root = f.find("credentials", String(connection.rootCredentialId));
  const childToken = "d".repeat(64);
  await f.context().db.insert("credentials", { id: "descendant", backendId: root.backendId, memberId: root.memberId, digest: await digest(childToken), role: "run", projectIds: ["project"], expiresAt: root.expiresAt - 1000, ...oauth.childLineage(root) });
  const childRequest = { token: childToken, backendId: "backend", projectId: "project", protocolVersion: 1, clientVersion: CLIENT_VERSION, capabilities: [...CAPABILITIES], requestId: "descendant_request" };
  await f.call(handshake, childRequest);
  for (const listing of [connect.identity, connect.linkPage, connect.connectionPage]) await f.call(listing as typeof connect.connectionPage, {});
  await f.call(connect.finish, { bearer: "actual-access" });
  assert.equal(Number(f.rows.get(String(connection._id))!.absoluteExpiresAt), cap, "no listing, refresh or rebind moves the original cap");
  assert.equal((await f.call(connect.status, { handoffId: consent.handoffId }) as { absoluteExpiresAt: number }).absoluteExpiresAt, cap);
  await f.call(oauth.installLink, { id: "next", generation: 2, userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 120_000 });
  await assert.rejects(f.call(handshake, childRequest), code("UNAUTHORIZED"));
  await assert.rejects(f.call(projects.status, request()), code("UNAUTHORIZED"));
  await assert.rejects(f.call(connect.status, { handoffId: consent.handoffId }), code("UNAUTHORIZED"));
  assert.equal(Number(f.rows.get(String(connection._id))!.absoluteExpiresAt), cap);
});

// Workflow-limited Connect consent. Read is the Connect baseline; rule proposal and
// human approval routing are added only when that workflow was chosen. The five
// execution/delegation scopes have no Connect workflow and are never consented here,
// while the backend policy still maps all eight names.
const OFFERED = ["coord:read", "coord:propose", "coord:approval-request"];
const NOT_OFFERED = ["coord:run", "coord:supervise", "coord:artifact", "coord:verify", "coord:message"];

test("Connect advertises only its workflow permissions with a human-facing purpose for each", () => {
  const advertised = (mcpIngress as unknown as { options: { scopes: Record<string, string>; instructions: string } }).options;
  assert.deepEqual(Object.keys(advertised.scopes).sort(), [...OFFERED].sort());
  for (const scope of NOT_OFFERED) assert.equal(advertised.scopes[scope], undefined);
  assert.match(advertised.scopes["coord:read"]!, /verify actual project access/);
  assert.match(advertised.scopes["coord:propose"]!, /approves nothing by itself/);
  assert.match(advertised.scopes["coord:approval-request"]!, /can never make the decision/);
  assert.match(advertised.instructions, /does not offer execution, supervision, artifact, verification or messaging/);
  // A host that silently summarizes userId/linkStatus/url/next is what hid the multi-account
  // mismatch, so relaying every one of them is stated as a requirement, not a suggestion.
  assert.match(advertised.instructions, /relay every one of them to the user in plain language rather than summarizing/);
  assert.match(advertised.instructions, /exact Application user ID this host login is bound to/);
  // A bounded readiness read must never be relayed as an absence, so the fourth verdict is
  // named in the relay requirement too.
  assert.match(advertised.instructions, /merely did not appear in the newest hundred recorded links and needs Show more project links/);
  assert.match(advertised.instructions, /a separate interactive chat request is what reaches project consent/);
});

test("a wider grant and link still consent only Connect's offered permissions, and the review discloses what it excludes", async () => {
  const { f, link } = await setup();
  const pending = await handoff(f);
  // The permissions recorded for a new handoff are already the narrower selection.
  assert.deepEqual(f.find("connectHandoffs", pending.handoffId).originalScopes, OFFERED);
  const reviewed = await f.call(connect.review, { handoffId: pending.handoffId, ...link }) as { digest: string; review: { scopes: string[] }; offer: { summary: string; granted: { scope: string; purpose: string }[]; excluded: string[] } };
  assert.deepEqual(reviewed.review.scopes, OFFERED);
  assert.deepEqual(reviewed.offer.granted.map(item => item.scope), OFFERED);
  for (const item of reviewed.offer.granted) assert(item.purpose.length > 40, item.scope);
  assert.deepEqual(reviewed.offer.excluded, NOT_OFFERED);
  assert.match(reviewed.offer.summary, /does not offer execution/);
  await f.call(connect.complete, { handoffId: pending.handoffId, ...link, digest: reviewed.digest });
  const connection = [...f.rows.values()].find(row => row._table === "mcpConnections")!;
  // Exactly what was reviewed is what was consented: nothing extra, nothing silent.
  assert.deepEqual(connection.scopes, OFFERED);
  // A retry recomputes the identical review and the identical immutable consent.
  const again = await f.call(connect.review, { handoffId: pending.handoffId, ...link }) as { digest: string; review: { scopes: string[] } };
  assert.equal(again.digest, reviewed.digest);
  assert.deepEqual(again.review.scopes, OFFERED);
  await f.call(connect.complete, { handoffId: pending.handoffId, ...link, digest: reviewed.digest });
  assert.deepEqual([...f.rows.values()].find(row => row._table === "mcpConnections")!.scopes, OFFERED);
});

test("each supported Connect workflow combination consents exactly its own selection", async () => {
  for (const selection of [["coord:read"], ["coord:read", "coord:propose"], ["coord:read", "coord:approval-request"], OFFERED]) {
    const { f, userId } = await setup();
    const chosen = await f.call(oauth.installLink, { id: "chosen", generation: 2, userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: selection, activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + CONNECTION_CAP_MS }) as { linkId: Doc<"identityLinks">["_id"]; generation: number };
    await f.call(oauth.activateLink, chosen);
    const pending = await handoff(f);
    const reviewed = await f.call(connect.review, { handoffId: pending.handoffId, ...chosen }) as { digest: string; review: { scopes: string[] }; offer: { excluded: string[] } };
    assert.deepEqual(reviewed.review.scopes, selection, selection.join(","));
    assert.deepEqual(reviewed.offer.excluded, NOT_OFFERED, selection.join(","));
    await f.call(connect.complete, { handoffId: pending.handoffId, ...chosen, digest: reviewed.digest });
    assert.deepEqual([...f.rows.values()].find(row => row._table === "mcpConnections")!.scopes, selection, selection.join(","));
  }
});

test("the owner's Connect link selection refuses an unsupported combination instead of quietly reducing it", async () => {
  const { f, userId } = await setup();
  const selected = { userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent" };
  const limits = { activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 120_000 };
  const unsupported: string[][] = [[], ["coord:run"], ["coord:read", "coord:run"], ["coord:propose"], ["coord:read", "coord:read"], [...OAUTH_SCOPES]];
  for (const [index, scopes] of unsupported.entries()) {
    const current = await f.call(connect.inspectOwnerLink, selected) as { digest: string };
    const before = structuredClone(f.rows);
    await assert.rejects(f.call(connect.installOwnerLink, { ...selected, id: `refused_${index}`, generation: 2, scopes, ...limits, expectedStateDigest: current.digest }), code("INVALID_INPUT"), scopes.join(",") || "(empty)");
    assert.deepEqual(f.rows, before, scopes.join(",") || "(empty)");
  }
  // Every supported combination installs through the same owner entry point.
  for (const [index, scopes] of [["coord:read"], ["coord:read", "coord:propose"], ["coord:read", "coord:approval-request"], OFFERED].entries()) {
    const current = await f.call(connect.inspectOwnerLink, selected) as { digest: string; highestGeneration: number };
    await f.call(connect.installOwnerLink, { ...selected, id: `accepted_${index}`, generation: current.highestGeneration + 1, scopes, ...limits, expectedStateDigest: current.digest });
    assert.deepEqual(f.find("identityLinks", `accepted_${index}`).scopes, scopes, scopes.join(","));
  }
  // The generic internal writer keeps the full eight-scope backend policy for any
  // non-Connect use; only the owner's Connect entry point is narrowed.
  const current = await f.call(connect.inspectOwnerLink, selected) as { highestGeneration: number };
  await f.call(oauth.installLink, { ...selected, id: "policy_wide", generation: current.highestGeneration + 1, scopes: [...OAUTH_SCOPES], ...limits });
  assert.deepEqual(f.find("identityLinks", "policy_wide").scopes, [...OAUTH_SCOPES]);
});

test("an existing wider connection is not relabelled, and its refusal and cleanup stay unchanged", async () => {
  const { f, userId } = await setup();
  // A connection recorded before the narrower offer keeps exactly its stored scopes.
  const existing = f.seed("mcpConnections", { grantId: "historical_grant", userId, backendId: "backend", projectId: "project", resource: `${site}/mcp`, clientId: "host", linkId: "historical_link", linkGeneration: 1, membershipId: "historical_membership", membershipGeneration: 1, sourceCredentialId: "agent", memberId: "agent", scopes: [...OAUTH_SCOPES], grantCreatedAt: Date.now() - 1000, absoluteExpiresAt: Date.now() + CONNECTION_CAP_MS });
  const listed = await f.call(connect.connectionPage, {}) as { connections: { connectionId: string; revoked: boolean; expired: boolean }[] };
  assert(listed.connections.some(row => row.connectionId === existing && !row.revoked && !row.expired));
  assert.deepEqual(f.rows.get(existing)!.scopes, [...OAUTH_SCOPES]);
  // Cleanup still works on it and still only revokes, never rewrites or deletes.
  await f.call(oauth.revokeConnection, { connectionId: existing as Doc<"mcpConnections">["_id"] });
  assert.deepEqual(f.rows.get(existing)!.scopes, [...OAUTH_SCOPES]);
  assert.notEqual(f.rows.get(existing)!.revokedAt, undefined);
  const after = await f.call(connect.connectionPage, {}) as { connections: { connectionId: string; revoked: boolean }[] };
  assert(after.connections.some(row => row.connectionId === existing && row.revoked));
});

// Host-facing onboarding results. The host conversation is the only place many users ever
// read these values, so each result must name the exact application user, that user's link
// readiness and one unambiguous next step. None of it grants or implies authority.
type HostResult = { state: string; userId: string; linkStatus: string; next: string; url?: string };

test("a pending host handoff without a selectable link never advertises a section 4 action", async () => {
  const { f, link } = await setup();
  f.rows.delete(link.linkId);
  const previous = process.env.COORD_OWNER_LINKING_UI;
  try {
    process.env.COORD_OWNER_LINKING_UI = "1";
    const pilot = await f.call(connect.finish, { bearer: "actual-access" }) as HostResult;
    assert.equal(pilot.state, "pending");
    assert.match(pilot.next, /private request code.*Project access/);
    assert.doesNotMatch(pilot.next, /section 4|choose Authorize|run a fresh host login/);
    delete process.env.COORD_OWNER_LINKING_UI;
    const legacy = await f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
    assert.match(legacy.next, /owner link plan/);
    assert.doesNotMatch(legacy.next, /section 4|choose Authorize/);
  } finally {
    if (previous === undefined) delete process.env.COORD_OWNER_LINKING_UI;
    else process.env.COORD_OWNER_LINKING_UI = previous;
  }
});

test("every host Connect result names the exact application user, link readiness and one next step", async () => {
  const { f, userId, link } = await setup();
  const hostStatus = () => f.call(connect.hostStatus, { bearer: "actual-access" }) as Promise<HostResult>;
  const idle = await hostStatus();
  assert.equal(idle.state, "not_started"); assert.equal(idle.userId, userId); assert.equal(idle.linkStatus, "active_link_ready");
  assert(idle.next.includes(userId)); assert.match(idle.next, /No Connect attempt exists for this grant yet/);
  assert.match(idle.next, /"Finish connecting Coord\."/); assert.equal(idle.url, undefined);
  const pending = await f.call(connect.finish, { bearer: "actual-access" }) as HostResult & { handoffId: string; url: string };
  assert.equal(pending.state, "pending"); assert.equal(pending.userId, userId); assert.equal(pending.linkStatus, "active_link_ready");
  assert(pending.next.includes(pending.url)); assert(pending.next.includes(userId));
  assert.match(pending.next, /in section 4 review the displayed exact connection and choose Authorize this exact project connection/);
  assert.match(pending.next, /"Finish connecting Coord again, then show its current project status\."/);
  // Every added field is derived, never random: a retried finish still returns the identical result.
  assert.deepEqual(await f.call(connect.finish, { bearer: "actual-access" }), pending);
  const hostPending = await hostStatus();
  assert.equal(hostPending.url, pending.url); assert.equal(hostPending.next, pending.next);
  // Readiness follows the user's own link rows, which is how a mismatched account is caught.
  f.patch(link.linkId, { active: false });
  const inactive = await hostStatus();
  assert.equal(inactive.linkStatus, "pending_link_needs_activation");
  assert.match(inactive.next, /not active yet: choose Activate this project link in section 2/);
  // A revoked link is still recorded against this exact Application user ID, so it is
  // reported as revoked. Sending this host to a second account for a link it already holds
  // is the exact harm this verdict exists to stop.
  f.patch(link.linkId, { active: true, revokedAt: Date.now() });
  const revoked = await hostStatus();
  assert.equal(revoked.linkStatus, "link_revoked");
  assert.match(revoked.next, /recorded as revoked: either a newer generation's install replaced it, or it was revoked deliberately/);
  assert.match(revoked.next, /must install and activate a new generation of that project link for this exact Application user ID/);
  assert.match(revoked.next, /signing in as another account will not produce a selectable one/);
  assert.doesNotMatch(revoked.next, /installed for a different username/);
  assert.doesNotMatch(revoked.next, /cannot be moved to another Application user ID/);
  assert.doesNotMatch(revoked.next, /That user has no selectable project link/);
});

test("an unusable project link reports its exact reason, the recorded deadline and the owner remedy", async () => {
  // The live defect: the authority deadline of an installed generation passed while the
  // host was signed in as exactly the user that generation was installed for.
  const lapsed = await setup();
  const expiresAt = Date.now() - 1_000;
  lapsed.f.patch(lapsed.link.linkId, { expiresAt });
  const expired = await lapsed.f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  assert.equal(expired.linkStatus, "link_expired");
  assert(expired.next.includes(`deadline of ${new Date(expiresAt).toISOString()}`), "the recorded server deadline is named as an exact UTC timestamp");
  assert.match(expired.next, /past its recorded link access deadline/);
  assert.match(expired.next, /must install and activate a new generation of that project link for this exact Application user ID/);
  assert.match(expired.next, /signing in as another account will not produce a selectable one/);
  assert.doesNotMatch(expired.next, /different username/);
  assert.doesNotMatch(expired.next, /cannot be moved to another Application user ID/);
  assert.doesNotMatch(expired.next, /That user has no selectable project link/);
  // A missed activation window can never be recovered by Activate this project link, so
  // guidance must stop naming that click.
  const unactivated = await setup();
  const activationExpiresAt = Date.now() - 2_000;
  unactivated.f.patch(unactivated.link.linkId, { active: false, activationExpiresAt });
  const stale = await unactivated.f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  assert.equal(stale.linkStatus, "link_activation_expired");
  assert(stale.next.includes(`deadline of ${new Date(activationExpiresAt).toISOString()}`));
  assert.match(stale.next, /never activated and its recorded activation deadline/);
  assert.doesNotMatch(stale.next, /choose Activate this project link in section 2/);
  assert.doesNotMatch(stale.next, /different username/);
  // A lapsed agent access credential is the owner's to restore first; a new generation on
  // its own cannot be installed against a dead source.
  const sourceless = await setup();
  sourceless.f.patch(sourceless.f.find("credentials", "agent")._id, { lapsedAt: Date.now() });
  const starved = await sourceless.f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  assert.equal(starved.linkStatus, "link_source_unavailable");
  assert.match(starved.next, /agent access source credential it depends on is no longer available/);
  assert.match(starved.next, /must restore that source credential before any project link can be selected/);
  assert.match(starved.next, /signing in as another account will not produce a selectable one/);
  assert.doesNotMatch(starved.next, /different username/);
  // No state invents a deadline it does not have.
  assert.doesNotMatch(starved.next, /deadline of /);
  const deliberate = await setup();
  deliberate.f.patch(deliberate.link.linkId, { revokedAt: Date.now() });
  assert.doesNotMatch((await deliberate.f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult).next, /deadline of /);
});

test("a grant whose user has no recorded project link at all keeps the multi-account remedy", async () => {
  const { f } = await setup();
  // A second Application user with no link of its own. Here a different username really is
  // a candidate explanation, so this state keeps its original wording unchanged.
  const other = await f.call(oauth.createUser, { method: { name: "other", profile: {} } }) as Doc<"users">["_id"];
  f.browserUser = other; f.grant.userId = other;
  const missing = await f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  assert.equal(missing.state, "not_started"); assert.equal(missing.userId, other);
  assert.equal(missing.linkStatus, "no_selectable_link");
  assert.match(missing.next, /That user has no selectable project link/);
  assert.match(missing.next, /installed for a different username, run a fresh host login signed in as that account/);
  assert.match(missing.next, /cannot be moved to another Application user ID/);
  assert.doesNotMatch(missing.next, /recorded as revoked/);
  assert.doesNotMatch(missing.next, /not an account mismatch/);
});

test("link rows keep the activation record, the live verdict and the reason as separate facts", async () => {
  const { f, userId, link } = await setup();
  // A real owner install of the next generation revokes the activated one, exactly as a
  // deployment owner replacing authority does.
  await installGenerations(f, userId, 1);
  const rows = (await f.call(connect.linkPage, {}) as { links: Record<string, unknown>[] }).links;
  const row = (generation: number) => rows.find(candidate => candidate.generation === generation)!;
  const superseded = row(1);
  assert.equal(superseded.linkId, link.linkId);
  // The stored activation record stays true; only inForce reports whether it is live now,
  // so the exact selector can no longer be read as current authority.
  assert.equal(superseded.active, true); assert.equal(superseded.inForce, false);
  assert.equal(superseded.selectable, false); assert.equal(superseded.revoked, true);
  assert.equal(superseded.expired, false); assert.equal(superseded.reason, "revoked");
  const replacement = row(2);
  assert.equal(replacement.selectable, true); assert.equal(replacement.reason, null);
  assert.equal(replacement.active, false); assert.equal(replacement.inForce, false);
  assert.equal(replacement.revoked, false); assert.equal(replacement.expired, false);
  // identity exposes only selectable rows and carries the same two verdicts.
  const own = await f.call(connect.identity, {}) as { links: Record<string, unknown>[] };
  assert.deepEqual(own.links.map(entry => [entry.generation, entry.active, entry.inForce, entry.reason]), [[2, false, false, null]]);
  // Expiry and a starved source are separate recorded facts, not one shared sentence.
  const aged = await setup();
  aged.f.patch(aged.link.linkId, { expiresAt: Date.now() - 1 });
  const agedRow = (await aged.f.call(connect.linkPage, {}) as { links: Record<string, unknown>[] }).links[0]!;
  assert.equal(agedRow.reason, "expired"); assert.equal(agedRow.expired, true);
  assert.equal(agedRow.revoked, false); assert.equal(agedRow.active, true); assert.equal(agedRow.inForce, false);
  const starved = await setup();
  starved.f.patch(starved.f.find("credentials", "agent")._id, { revokedAt: Date.now() });
  const starvedRow = (await starved.f.call(connect.linkPage, {}) as { links: Record<string, unknown>[] }).links[0]!;
  assert.equal(starvedRow.reason, "source_unavailable"); assert.equal(starvedRow.revoked, false);
  assert.equal(starvedRow.expired, false); assert.equal(starvedRow.inForce, false);
  // Classification reads only the signed-in user's own rows and adds no cross-user field.
  const foreign = await starved.f.call(oauth.createUser, { method: { name: "foreign", profile: {} } }) as Doc<"users">["_id"];
  starved.f.browserUser = foreign;
  assert.deepEqual((await starved.f.call(connect.linkPage, {}) as { links: unknown[] }).links, []);
});

test("authorized, connected and terminal host states each carry their own exact next step", async () => {
  const consented = await setup();
  await reviewed(consented.f, consented.link);
  const awaiting = await consented.f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  assert.equal(awaiting.state, "authorized_awaiting_host"); assert.equal(awaiting.userId, consented.userId);
  assert.equal(awaiting.linkStatus, "active_link_ready"); assert.equal(awaiting.url, undefined, "only a pending attempt names a browser link");
  assert.match(awaiting.next, /Exact project consent is recorded, but this host has not bound it yet/);
  assert.match(awaiting.next, /"Finish connecting Coord again, then show its current project status\."/);
  await rpc(consented.f, "tools/call", { name: "coord_finish_connect", arguments: {} });
  const connected = await consented.f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  assert.equal(connected.state, "connected"); assert(connected.next.includes(consented.userId));
  assert.match(connected.next, /bound and a real project status read succeeded/);
  assert.match(connected.next, /restart this host's session/);
  assert.match(connected.next, /Do not re-authenticate or re-run its login to refresh them/);
  assert.doesNotMatch(connected.next, /re-list/);
  const untouched = await setup();
  const nothing = await untouched.f.call(connect.hostCancel, { bearer: "actual-access" }) as HostResult;
  assert.equal(nothing.state, "not_started"); assert.equal(nothing.userId, untouched.userId);
  assert.equal(nothing.linkStatus, "active_link_ready"); assert(nothing.next.includes(untouched.userId));
  const abandoned = await setup();
  await handoff(abandoned.f);
  const cancelled = await abandoned.f.call(connect.hostCancel, { bearer: "actual-access" }) as HostResult;
  assert.equal(cancelled.state, "cancelled"); assert.equal(cancelled.userId, abandoned.userId); assert.equal(cancelled.linkStatus, "active_link_ready");
  // A cancelled attempt that this grant can still follow says so, and deliberately does not
  // send the user back through a host login they do not need.
  assert.match(cancelled.next, /ended that attempt only; its old browser link is dead for good/);
  assert.match(cancelled.next, /Ask "Finish connecting Coord\." here again to start a new attempt/);
  assert.doesNotMatch(cancelled.next, /codex mcp login or claude mcp login/);
  assert.equal((await abandoned.f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult).state, "cancelled");
  const stale = await setup();
  const attempt = await handoff(stale.f);
  stale.f.patch(stale.f.find("connectHandoffs", attempt.handoffId)._id, { expiresAt: Date.now() - 1 });
  const expired = await stale.f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  assert.equal(expired.state, "expired"); assert.equal(expired.url, undefined, "a dead attempt names no browser link, and its successor has none yet");
  assert.match(expired.next, /expired after its ten-minute window, which ended that attempt only/);
  assert.match(expired.next, /Ask "Finish connecting Coord\." here again to start a new attempt/);
  assert.doesNotMatch(expired.next, /codex mcp login or claude mcp login/);
});

// The restart verdict and the link verdict are independent facts about one grant, and both
// reach the human. Losing either way round is a real failure: a restartable ending that hides
// why the link cannot be used sends someone to a browser link that will refuse them, and an
// unusable link that suppresses the restart offer sends them through a host login they do not
// need. These states are produced together on purpose.
test("a restartable ending and an unusable project link are both reported, neither suppressing the other", async () => {
  const { f, link } = await setup();
  const attempt = await handoff(f);
  const expiresAt = Date.now() - 1_000;
  f.patch(link.linkId, { expiresAt });
  const cancelled = await f.call(connect.hostCancel, { bearer: "actual-access" }) as HostResult;
  assert.equal(cancelled.state, "cancelled");
  // Commit 1's exact reason and recorded deadline survive PR #4's restart path.
  assert.equal(cancelled.linkStatus, "link_expired");
  assert(cancelled.next.includes(`deadline of ${new Date(expiresAt).toISOString()}`), "the recorded link deadline is still named");
  assert.match(cancelled.next, /past its recorded link access deadline/);
  assert.match(cancelled.next, /must install and activate a new generation of that project link for this exact Application user ID/);
  assert.match(cancelled.next, /signing in as another account will not produce a selectable one/);
  // PR #4's restart offer survives Commit 1's classifier, and still does not name a relogin.
  assert.match(cancelled.next, /ended that attempt only; its old browser link is dead for good/);
  assert.match(cancelled.next, /Ask "Finish connecting Coord\." here again to start a new attempt/);
  assert.doesNotMatch(cancelled.next, /codex mcp login or claude mcp login/);
  // Neither verdict reintroduces the multi-account suggestion the link reason replaced.
  assert.doesNotMatch(cancelled.next, /installed for a different username/);
  assert.doesNotMatch(cancelled.next, /That user has no selectable project link/);
  // hostStatus reports the same pair, and finish opens the successor attempt while still
  // naming the unusable link rather than silently handing over a link that cannot be used.
  const status = await f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  assert.equal(status.state, "cancelled"); assert.equal(status.linkStatus, "link_expired");
  assert.match(status.next, /Ask "Finish connecting Coord\." here again to start a new attempt/);
  assert.match(status.next, /past its recorded link access deadline/);
  const restarted = await f.call(connect.finish, { bearer: "actual-access" }) as HostResult & { handoffId: string };
  assert.equal(restarted.state, "pending");
  assert.notEqual(restarted.handoffId, attempt.handoffId, "the successor is a fresh attempt with its own selector");
  assert.equal(f.find("connectHandoffs", restarted.handoffId).attempt, 2);
  assert.equal(f.find("connectHandoffs", attempt.handoffId).state, "cancelled", "the superseded row stays terminal history");
  assert.equal(restarted.linkStatus, "link_expired");
  assert.match(restarted.next, /past its recorded link access deadline/);
  assert.doesNotMatch(restarted.next, /installed for a different username/);
});

test("added host guidance leaves the digested review tuple and its digest shape untouched", async () => {
  const { f, link } = await setup(), pending = await handoff(f);
  const view = await f.call(connect.review, { handoffId: pending.handoffId, ...link }) as { state: string; review: Record<string, unknown>; digest: string; offer: Record<string, unknown> };
  assert.deepEqual(Object.keys(view).sort(), ["digest", "offer", "review", "state"]);
  assert.deepEqual(Object.keys(view.review).sort(), ["absoluteExpiresAt", "backendId", "clientId", "generation", "grantCreatedAt", "grantId", "handoffId", "linkId", "projectId", "resource", "scopes", "sourceCredentialId", "userId"]);
  // Guidance is never digested: it would move a reviewed binding's digest for a display change.
  for (const added of ["linkStatus", "next", "url"]) assert.equal(Object.hasOwn(view.review, added), false, added);
  assert.equal(view.digest, await digest(canonical(view.review)), "the digest stays the canonical hash of exactly these fields");
});

test("onboarding tool descriptions require the host to relay the user, readiness and next step", async () => {
  const { f } = await setup();
  const listing = await (await rpc(f, "tools/list", {})).json() as { result: { tools: Array<{ name: string; description: string }> } };
  const described = Object.fromEntries(listing.result.tools.map(tool => [tool.name, tool.description]));
  assert.match(described.coord_finish_connect!, /Relay the returned userId, linkStatus, url and next to the user in plain language/);
  assert.match(described.coord_finish_connect!, /needs Activate this project link, is missing, or merely did not appear in the newest hundred recorded links/);
  assert.match(described.coord_finish_connect!, /pilot_link_permanently_unavailable, relay the fresh login steps/);
  assert.match(described.coord_connect_status!, /installed under a different username sees that mismatch immediately/);
  assert.match(described.coord_cancel_connect!, /Report its returned userId, linkStatus and next/);
  // Cancelling is idempotent and agents reach for it to tidy up, so its description must not
  // leave an agent telling the user their only remedy is another host login.
  assert.match(described.coord_cancel_connect!, /it ends this attempt alone/);
  assert.match(described.coord_cancel_connect!, /receive a new browser link/);
  assert.match(described.coord_cancel_connect!, /relay its fresh authorization steps/);
});

// Direct row seeding supplies link volume only: no handler wrote these rows, they confer
// nothing, and every protected operation still rechecks live authority. An explicit
// increasing _creationTime makes the simulated descending index order exact, so a real
// active link genuinely falls outside the bounded readiness window.
function seedRevokedLinks(f: ConnectFixture, userId: string, count: number) {
  const source = f.find("credentials", "agent")._id;
  return Array.from({ length: count }, (_unused, index) => f.seed("identityLinks", { id: `volume_${index}`, generation: 1_000 + index, userId, backendId: "backend", projectId: "project", sourceCredentialId: "agent", sourceDocumentId: source, memberId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + CONNECTION_CAP_MS, active: false, revokedAt: Date.now() }, Date.now() + 1_000 + index));
}

test("readiness covers exactly the hundred rows identity exposes and reports an unread tail as unread", async () => {
  // An active link pushed past the bounded window by newer unselectable rows. Claiming
  // "no selectable link" here would send the very multi-account user this guidance exists
  // for to a second account for a link they already hold.
  const { f, userId, link } = await setup();
  seedRevokedLinks(f, userId, 101);
  const truncated = await f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  assert.equal(truncated.linkStatus, "no_selectable_link_in_recent_history");
  assert.match(truncated.next, /No selectable project link appeared in the newest 100 recorded links for that user, and older links exist that this check did not read/);
  assert.match(truncated.next, /choose Show more project links in section 2 to read those older pages/);
  assert.doesNotMatch(truncated.next, /That user has no selectable project link/);
  // The claim is accurate: the browser's own paginated listing still reaches that link and
  // still reports it selectable, and consent accepts it by exact link ID with no bound.
  const walked = await walk("links", linkPage(f), 25);
  assert.equal(walked.pages.length, 5, "the active link really is reachable only on a later page");
  const listed = walked.pages.flat() as { linkId: string; selectable: boolean; active: boolean }[];
  assert.deepEqual(listed.filter(row => row.selectable).map(row => row.linkId), [link.linkId]);
  const pending = await f.call(connect.finish, { bearer: "actual-access" }) as HostResult & { handoffId: string };
  const view = await f.call(connect.review, { handoffId: pending.handoffId, ...link }) as { state: string; digest: string };
  assert.equal(view.state, "pending"); assert.match(view.digest, /^[a-f0-9]{64}$/);
  assert.equal(pending.linkStatus, "no_selectable_link_in_recent_history", "finish qualifies the same verdict");
  // At exactly 101 rows the active link is row 101, which identity excludes as its
  // more-history sentinel. Readiness now excludes it too instead of reporting a verdict
  // from a row identity.links omits.
  const boundary = await setup();
  seedRevokedLinks(boundary.f, boundary.userId, 100);
  const own = await boundary.f.call(connect.identity, {}) as { links: unknown[]; linksMore: boolean };
  assert.deepEqual(own.links, []); assert.equal(own.linksMore, true);
  assert.equal((await boundary.f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult).linkStatus, "no_selectable_link_in_recent_history");
  // Exactly one hundred rows with nothing selectable is a fully read range, so it stays an
  // unqualified verdict rather than the unread-tail sentinel.
  const bounded = await setup();
  bounded.f.patch(bounded.link.linkId, { revokedAt: Date.now() });
  seedRevokedLinks(bounded.f, bounded.userId, 99);
  const absent = await bounded.f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  // Those hundred rows exist for this exact user, so the verdict names why the newest one
  // cannot be selected instead of claiming no link, and still carries no unread-tail
  // qualification: the bound really was fully read.
  assert.equal(absent.linkStatus, "link_revoked");
  assert.match(absent.next, /recorded as revoked/);
  assert.doesNotMatch(absent.next, /newest 100 recorded links/);
  assert.doesNotMatch(absent.next, /Show more project links/);
  assert.doesNotMatch(absent.next, /different username/);
});

// Restarting an ended attempt. Cancellation and the ten-minute timeout are the only two
// endings that belong to the attempt rather than to the grant, so each may be followed by a
// new attempt on the same live host login. Every other ending stays terminal. A superseded
// row is never revived: it keeps its own state and its own selector and completes nothing.
const handoffRows = (f: ConnectFixture) => [...f.rows.values()].filter(row => row._table === "connectHandoffs");
const expire = (f: ConnectFixture, handoffId: string) => f.patch(f.find("connectHandoffs", handoffId)._id, { expiresAt: Date.now() - 1 });
// One grant's own recorded attempt as rows written before attempts were numbered look. No
// handler wrote it and it confers nothing; it pins the deployed-data case, where a grant
// already holds exactly one ended handoff and must become restartable rather than stay dead.
function seedUnnumberedAttempt(f: ConnectFixture, userId: string, ended: "cancelled" | "expired") {
  const createdAt = f.grant._creationTime + 1;
  return f.seed("connectHandoffs", { id: "c".repeat(64), grantId: f.grant._id, userId, clientId: f.grant.clientId, resource: f.grant.resource, grantCreatedAt: f.grant._creationTime, originalScopes: OFFERED, absoluteExpiresAt: f.grant._creationTime + CONNECTION_CAP_MS, createdAt, expiresAt: ended === "expired" ? Date.now() - 1 : createdAt + connect.HANDOFF_TTL_MS, state: ended === "cancelled" ? "cancelled" : "pending" });
}

test("a cancelled attempt ends only itself and the same live grant opens the next attempt", async () => {
  for (const by of ["browser", "host"] as const) {
    const { f } = await setup();
    const first = await handoff(f);
    if (by === "browser") await f.call(connect.cancel, { handoffId: first.handoffId });
    else await f.call(connect.hostCancel, { bearer: "actual-access" });
    assert.equal(f.find("connectHandoffs", first.handoffId).state, "cancelled", by);
    const second = await f.call(connect.finish, { bearer: "actual-access" }) as HostResult & { handoffId: string; url: string; expiresAt: number };
    assert.equal(second.state, "pending", by);
    assert.notEqual(second.handoffId, first.handoffId, "a new attempt never reuses a dead selector");
    assert.match(second.handoffId, /^[a-f0-9]{64}$/);
    assert.equal(second.url, `${site}/connect?handoff=${second.handoffId}`);
    assert(second.next.includes(second.url), by);
    // Its own ten-minute window, which this change deliberately leaves at ten minutes.
    assert.equal(connect.HANDOFF_TTL_MS, 10 * 60_000);
    assert(second.expiresAt > Date.now() + connect.HANDOFF_TTL_MS - 5_000, "the successor opens a full fresh window");
    assert.equal(handoffRows(f).length, 2, "the cancelled attempt is kept as history, never rewritten");
    assert.equal(f.find("connectHandoffs", first.handoffId).state, "cancelled", by);
    // The successor is pending, so a further retry is the ordinary idempotent read again.
    assert.deepEqual(await f.call(connect.finish, { bearer: "actual-access" }), second, by);
    assert.equal(handoffRows(f).length, 2, by);
  }
});

test("a ten-minute timeout ends only that attempt and the next one is genuinely usable", async () => {
  const { f, link } = await setup();
  const first = await handoff(f);
  expire(f, first.handoffId);
  const timedOut = await f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult;
  assert.equal(timedOut.state, "expired");
  assert.match(timedOut.next, /expired after its ten-minute window, which ended that attempt only/);
  const second = await f.call(connect.finish, { bearer: "actual-access" }) as HostResult & { handoffId: string; expiresAt: number };
  assert.equal(second.state, "pending");
  assert.notEqual(second.handoffId, first.handoffId);
  assert(second.expiresAt > Date.now() + connect.HANDOFF_TTL_MS - 5_000);
  assert.equal(handoffRows(f).length, 2);
  // Full browser sign-in and exact-project consent again: nothing is inherited.
  const view = await f.call(connect.review, { handoffId: second.handoffId, ...link }) as { state: string; digest: string };
  assert.equal(view.state, "pending");
  const done = await f.call(connect.complete, { handoffId: second.handoffId, ...link, digest: view.digest }) as { state: string };
  assert.equal(done.state, "authorized_awaiting_host");
  assert.equal((await f.call(connect.finish, { bearer: "actual-access" }) as { state: string }).state, "bound");
  assert.equal(f.find("connectHandoffs", first.handoffId).state, "pending", "the timed-out row is left exactly as it stood");
  assert.equal((await f.call(connect.status, { handoffId: first.handoffId }) as { state: string }).state, "expired");
});

test("a superseded attempt cannot be authorized or bound, and its consent cannot complete its successor", async () => {
  const { f, link } = await setup();
  const first = await handoff(f);
  const shown = await f.call(connect.review, { handoffId: first.handoffId, ...link }) as { digest: string };
  await f.call(connect.cancel, { handoffId: first.handoffId });
  const second = await f.call(connect.finish, { bearer: "actual-access" }) as { state: string; handoffId: string };
  assert.equal(second.state, "pending"); assert.notEqual(second.handoffId, first.handoffId);
  const before = structuredClone(f.rows);
  // handoffId is a digested field, so consent the browser recorded against the dead attempt
  // hashes to a digest the successor does not accept.
  await assert.rejects(f.call(connect.complete, { handoffId: second.handoffId, ...link, digest: shown.digest }), code("IDEMPOTENCY_CONFLICT"));
  // The dead attempt is still refused on its own selector, so neither row can be authorized.
  await assert.rejects(f.call(connect.complete, { handoffId: first.handoffId, ...link, digest: shown.digest }), code("FORBIDDEN"));
  assert.deepEqual(f.rows, before);
  assert(![...f.rows.values()].some(row => row._table === "mcpConnections"));
  assert.deepEqual(await f.call(connect.review, { handoffId: first.handoffId, ...link }), { state: "cancelled", review: null, digest: null, offer: null });
  const fresh = await f.call(connect.review, { handoffId: second.handoffId, ...link }) as { digest: string; review: { handoffId: string } };
  assert.notEqual(fresh.digest, shown.digest, "the successor's reviewed tuple is its own");
  assert.equal(fresh.review.handoffId, second.handoffId);
  await f.call(connect.complete, { handoffId: second.handoffId, ...link, digest: fresh.digest });
  await rpc(f, "tools/call", { name: "coord_finish_connect", arguments: {} });
  assert.equal((await f.call(connect.status, { handoffId: second.handoffId }) as { state: string }).state, "connected");
  // Binding the successor leaves the dead attempt dead and claims nothing on its behalf.
  assert.equal(f.find("connectHandoffs", first.handoffId).state, "cancelled");
  assert.equal(f.find("connectHandoffs", first.handoffId).connectedAt, undefined);
  assert.equal((await f.call(connect.status, { handoffId: first.handoffId }) as { state: string }).state, "cancelled");
});

test("a bound grant and a withdrawn connection are terminal for the grant, so no attempt opens", async () => {
  const { f, link } = await setup();
  const consent = await reviewed(f, link);
  const bound = await f.call(connect.finish, { bearer: "actual-access" }) as { state: string };
  assert.equal(bound.state, "bound"); assert.equal(handoffRows(f).length, 1);
  await rpc(f, "tools/call", { name: "coord_finish_connect", arguments: {} });
  assert.equal((await f.call(connect.status, { handoffId: consent.handoffId }) as { state: string }).state, "connected");
  // Cancellation cannot end an authorized attempt, so nothing here becomes restartable.
  const cancelled = await f.call(connect.hostCancel, { bearer: "actual-access" }) as HostResult;
  assert.equal(cancelled.state, "connected");
  assert.doesNotMatch(cancelled.next, /start a new attempt/);
  assert.equal((await f.call(connect.finish, { bearer: "actual-access" }) as { state: string }).state, "bound");
  assert.equal(handoffRows(f).length, 1);
  const connection = [...f.rows.values()].find(row => row._table === "mcpConnections")!;
  f.patch(String(connection._id), { revokedAt: Date.now() });
  const after = structuredClone(f.rows);
  await assert.rejects(f.call(connect.finish, { bearer: "actual-access" }), code("UNAUTHORIZED"));
  assert.deepEqual(f.rows, after, "a withdrawn connection writes no replacement attempt");
  assert.equal(handoffRows(f).length, 1);
});

test("past the grant's own twenty-four-hour deadline an ended attempt is never followed", async () => {
  const { f } = await setup();
  const first = await handoff(f);
  await f.call(connect.cancel, { handoffId: first.handoffId });
  f.grant._creationTime = Date.now() - CONNECTION_CAP_MS - 1;
  const before = structuredClone(f.rows);
  await assert.rejects(f.call(connect.finish, { bearer: "actual-access" }), code("UNAUTHORIZED"));
  await assert.rejects(f.call(connect.hostStatus, { bearer: "actual-access" }), code("UNAUTHORIZED"));
  await assert.rejects(f.call(connect.hostCancel, { bearer: "actual-access" }), code("UNAUTHORIZED"));
  assert.deepEqual(f.rows, before, "an elapsed cap writes no successor");
  assert.equal(handoffRows(f).length, 1);
});

test("one grant's attempt allowance is fixed, and its last word is the fresh host login", async () => {
  const { f } = await setup();
  const ids = [(await handoff(f)).handoffId];
  // Nine further restarts are allowed, so the tenth attempt is the last this grant can hold.
  for (let restart = 1; restart <= 9; restart++) {
    await f.call(connect.hostCancel, { bearer: "actual-access" });
    const next = await f.call(connect.finish, { bearer: "actual-access" }) as HostResult & { handoffId: string };
    assert.equal(next.state, "pending", `restart ${restart}`);
    ids.push(next.handoffId);
  }
  assert.equal(new Set(ids).size, 10, "every attempt has its own selector");
  assert.equal(handoffRows(f).length, 10);
  const spent = await f.call(connect.hostCancel, { bearer: "actual-access" }) as HostResult;
  assert.equal(spent.state, "cancelled");
  assert.match(spent.next, /cancelled and cannot be revived/);
  assert.match(spent.next, /codex mcp login or claude mcp login/);
  const refused = await f.call(connect.finish, { bearer: "actual-access" }) as HostResult & { handoffId: string };
  assert.equal(refused.state, "cancelled", "a spent allowance opens no eleventh attempt");
  assert.equal(refused.handoffId, ids[9]);
  assert.match(refused.next, /cancelled and cannot be revived/);
  assert.match(refused.next, /codex mcp login or claude mcp login/);
  assert.doesNotMatch(refused.next, /here again to start a new attempt/);
  assert.equal(handoffRows(f).length, 10, "rows stay bounded by the fixed allowance");
  assert.equal((await f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult).state, "cancelled");
});

test("concurrent finish on an ended attempt yields one successor, not two", async () => {
  const { f } = await setup();
  const first = await handoff(f);
  await f.call(connect.cancel, { handoffId: first.handoffId });
  // This fixture runs each handler as one serialized transaction, so this is the serialized
  // outcome Convex OCC produces after a retry, not evidence of real runtime contention.
  const results = await Promise.allSettled([f.call(connect.finish, { bearer: "actual-access" }), f.call(connect.finish, { bearer: "actual-access" })]);
  assert.deepEqual(results.map(result => result.status), ["fulfilled", "fulfilled"]);
  const [one, two] = results.map(result => (result as PromiseFulfilledResult<{ state: string; handoffId: string }>).value);
  assert.equal(one!.state, "pending");
  assert.deepEqual(one, two, "the second call reads the attempt the first opened");
  assert.equal(handoffRows(f).length, 2);
  assert.deepEqual(handoffRows(f).map(row => row.state).sort(), ["cancelled", "pending"]);
});

test("a grant whose only recorded attempt predates attempt numbering becomes restartable", async () => {
  for (const ended of ["cancelled", "expired"] as const) {
    const { f, userId, link } = await setup();
    const legacy = seedUnnumberedAttempt(f, userId, ended);
    assert.equal(f.rows.get(legacy)!.attempt, undefined, "the deployed row carries no attempt number");
    assert.equal((await f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult).state, ended);
    const successor = await f.call(connect.finish, { bearer: "actual-access" }) as HostResult & { handoffId: string };
    assert.equal(successor.state, "pending", ended);
    assert.notEqual(successor.handoffId, String(f.rows.get(legacy)!.id));
    assert.equal(handoffRows(f).length, 2, ended);
    // The unnumbered row reads as attempt 1, so the successor is attempt 2 and is what every
    // grant-scoped read now returns, while the old row keeps its own selector and state.
    assert.equal((await f.call(connect.hostStatus, { bearer: "actual-access" }) as HostResult & { handoffId: string }).handoffId, successor.handoffId, ended);
    const view = await f.call(connect.review, { handoffId: successor.handoffId, ...link }) as { state: string; digest: string };
    assert.equal(view.state, "pending", ended);
    await f.call(connect.complete, { handoffId: successor.handoffId, ...link, digest: view.digest });
    assert.equal((await f.call(connect.finish, { bearer: "actual-access" }) as { state: string }).state, "bound", ended);
    assert.equal(f.rows.get(legacy)!.state, ended === "cancelled" ? "cancelled" : "pending", "the superseded row is never rewritten");
    assert.equal(f.rows.get(legacy)!.attempt, undefined, "and is never renumbered");
  }
});

// Observed live on Claude Code: a bound grant that restated placeholder IDs was told
// "OAuth binding required" and sent back through the whole browser consent flow, and a
// grant that restated the real IDs was then refused for a first-party wire handshake
// whose constants are disclosed to no MCP host anywhere. These cover the fix on both
// surfaces without relaxing anything the domain transaction checks.
async function connected(f: ConnectFixture, link: { linkId: Doc<"identityLinks">["_id"]; generation: number }) {
  await reviewed(f, link);
  const finish = await (await rpc(f, "tools/call", { name: "coord_finish_connect", arguments: {} })).json();
  assert.match(JSON.stringify(finish), /connected/);
}
type ToolResult = { result?: { content?: Array<{ text: string }>; isError?: boolean }; error?: { message?: string } };
async function callTool(f: ConnectFixture, name: string, args: Record<string, unknown> = {}) {
  const response = await rpc(f, "tools/call", { name, arguments: args });
  assert.equal(response.status, 200);
  return await response.json() as ToolResult;
}
function toolPayload(result: ToolResult): Record<string, unknown> {
  assert.ok(result.result && !result.result.isError, JSON.stringify(result));
  return JSON.parse(result.result.content![0]!.text) as Record<string, unknown>;
}
const toolError = (result: ToolResult) => JSON.stringify(result);
const ruleSource = { kind: "repository" as const, repository: "https://example.test/repo", revision: "c".repeat(40), path: "src/editor.ts", contentHash: "d".repeat(64) };
const proposal = (memoryId: string) => ({ memoryId, content: "Preserve keyboard access in the editor.", sources: [ruleSource], applicability: ["src/editor.ts"], confidence: "Source inspection; human review required" });

test("bound project tools act on this grant's own project with no identity, target or handshake arguments", async () => {
  const { f, link } = await setup();
  await connected(f, link);
  f.patch(f.find("projects", "project")._id, { sharingApproved: true });
  // The advertised schemas never ask a host for an ID it cannot discover, and never ask it
  // to declare first-party capability names, which a host reads as an escalation request.
  const listing = await (await rpc(f, "tools/list", {})).json() as { result: { tools: Array<{ name: string; inputSchema: { properties?: Record<string, unknown>; required?: string[] }; annotations?: { idempotentHint?: boolean } }> } };
  const advertised = new Map(listing.result.tools.map(tool => [tool.name, tool.inputSchema]));
  for (const name of ["coord_status", "coord_project_rules", "coord_review_memories", "coord_review_memory", "coord_propose_rule", "coord_request_rule_approval", "coord_approval_request", "coord_cancel_approval_request"]) {
    const schema = advertised.get(name); assert.ok(schema, name);
    for (const field of ["protocolVersion", "clientVersion", "capabilities"]) assert.equal(schema.properties?.[field], undefined, `${name}.${field}`);
    for (const field of ["backendId", "projectId", "requestId"]) assert.ok(!(schema.required ?? []).includes(field), `${name}.${field}`);
  }
  assert.deepEqual(advertised.get("coord_status")!.required ?? [], []);
  // An optional requestId makes a host retry a second attempt, so the two writes that
  // cannot absorb one must not advertise themselves as safe to repeat. Cancel still can.
  const annotated = new Map(listing.result.tools.map(tool => [tool.name, tool.annotations]));
  for (const name of ["coord_propose_rule", "coord_request_rule_approval"]) assert.equal(annotated.get(name)?.idempotentHint, false, name);
  assert.equal(annotated.get("coord_cancel_approval_request")?.idempotentHint, true);
  // Two reads and three writes, every one of them called exactly as a host can call it.
  assert.equal((toolPayload(await callTool(f, "coord_status")).project as { id: string }).id, "project");
  assert.deepEqual(toolPayload(await callTool(f, "coord_project_rules")).rules, []);
  assert.deepEqual(toolPayload(await callTool(f, "coord_review_memories", { kind: "rule" })).memories, []);
  const proposed = toolPayload(await callTool(f, "coord_propose_rule", proposal("rule_default")));
  assert.equal(proposed.status, "proposed"); assert.equal(proposed.authorityGranted, false);
  assert.equal(f.find("memories", "rule_default").projectId, "project");
  const detail = toolPayload(await callTool(f, "coord_review_memory", { memoryId: "rule_default", revision: proposed.revision, hash: proposed.hash }));
  assert.equal(detail.complete, true);
  // The approval request's own ID is the server-generated request ID, and it is returned,
  // so a host that supplied nothing can still read that exact record back and withdraw it.
  const requested = toolPayload(await callTool(f, "coord_request_rule_approval", { memoryId: "rule_default", revision: proposed.revision, hash: proposed.hash }));
  assert.equal(requested.state, "pending"); assert.equal(requested.authorityGranted, false);
  const approvalRequestId = (requested.envelope as { id: string }).id;
  assert.match(approvalRequestId, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  assert.equal((toolPayload(await callTool(f, "coord_approval_request", { approvalRequestId })).envelope as { id: string }).id, approvalRequestId);
  assert.equal(toolPayload(await callTool(f, "coord_cancel_approval_request", { approvalRequestId })).state, "cancelled");
  const cancelled = structuredClone(f.find("approvalRequests", approvalRequestId));
  assert.equal(cancelled.state, "cancelled");
  // Repeating cancel under a second generated request ID succeeds and leaves the exact
  // record and the returned view untouched, which is why it keeps idempotentHint: true.
  assert.equal(toolPayload(await callTool(f, "coord_cancel_approval_request", { approvalRequestId })).state, "cancelled");
  assert.deepEqual(f.find("approvalRequests", approvalRequestId), cancelled);
  // Idempotency is preserved exactly: an explicit request ID still replays the identical
  // payload, and a generated one deliberately makes each call its own request.
  const pinned = toolPayload(await callTool(f, "coord_propose_rule", { ...proposal("rule_pinned"), requestId: "host_retry" }));
  assert.deepEqual(toolPayload(await callTool(f, "coord_propose_rule", { ...proposal("rule_pinned"), requestId: "host_retry" })), pinned);
  assert.equal([...f.rows.values()].filter(row => row._table === "memories").length, 2);
  assert.match(toolError(await callTool(f, "coord_propose_rule", proposal("rule_pinned"))), /Memory identity already used/);
  assert(!JSON.stringify([...f.rows.values()]).includes("actual-access"));
});

test("an explicit wrong target fails closed naming this connection's bound project instead of claiming it is unbound", async () => {
  const { f, link } = await setup();
  await connected(f, link);
  const { _id, _creationTime, ...project } = f.find("projects", "project"); void _id; void _creationTime;
  await f.context().db.insert("projects", { ...project, id: "other_project" });
  f.patch(f.find("credentials", "agent")._id, { projectIds: ["project", "other_project"] });
  // An explicitly supplied correct target is honoured, not just tolerated: the same `??`
  // branch that forwards a wrong target verbatim must forward a right one verbatim too.
  for (const target of [{ backendId: "backend" }, { projectId: "project" }, { backendId: "backend", projectId: "project" }]) {
    assert.equal((toolPayload(await callTool(f, "coord_status", target)).project as { id: string }).id, "project");
  }
  const before = structuredClone(f.rows);
  for (const target of [{ projectId: "other_project" }, { backendId: "other_backend" }, { backendId: "other_backend", projectId: "other_project" }]) {
    const refused = toolError(await callTool(f, "coord_status", target));
    assert.match(refused, /bound to project project on backend backend/);
    assert.match(refused, /remains bound and needs no re-authorization/);
    assert.doesNotMatch(refused, /OAuth binding required/);
  }
  // The same distinction holds for a direct Convex caller, as its own error code.
  await assert.rejects(f.call(projects.status, { ...request(), projectId: "other_project" }), code("FORBIDDEN"));
  await assert.rejects(f.call(projects.status, { ...request(), projectId: "other_project" }), (error: unknown) => /bound to project project on backend backend/.test((error as { data: { message: string } }).data.message));
  // A target mismatch is never silently redirected at the bound project, and never writes.
  assert.deepEqual(f.rows, before);
  assert.equal((await f.call(projects.status, request()) as { project: { id: string } }).project.id, "project");
});

test("an unbound grant lists no project tool and cannot call one even with no arguments", async () => {
  const { f } = await setup();
  const before = structuredClone(f.rows);
  const listing = await (await rpc(f, "tools/list", {})).json() as { result: { tools: Array<{ name: string }> } };
  assert.deepEqual(listing.result.tools.map(tool => tool.name), ["coord_finish_connect", "coord_connect_status", "coord_cancel_connect"]);
  for (const name of ["coord_status", "coord_project_rules", "coord_propose_rule"]) {
    assert.match(toolError(await callTool(f, name)), /error|not found|unknown/i);
    assert.doesNotMatch(toolError(await callTool(f, name)), /"isError":false/);
  }
  assert.deepEqual(f.rows, before);
});

test("optional target arguments grant no scope: a read-only connection still cannot propose", async () => {
  const { f, link } = await setup();
  f.grant.scopes = ["coord:read"];
  await connected(f, link);
  f.patch(f.find("projects", "project")._id, { sharingApproved: true });
  const listing = await (await rpc(f, "tools/list", {})).json() as { result: { tools: Array<{ name: string }> } };
  const names = listing.result.tools.map(tool => tool.name);
  assert(names.includes("coord_status"));
  for (const withheld of ["coord_propose_rule", "coord_request_rule_approval", "coord_cancel_approval_request"]) assert(!names.includes(withheld), withheld);
  assert.equal((await rpc(f, "tools/call", { name: "coord_propose_rule", arguments: proposal("rule_unscoped") })).status, 403);
  // Authority is the domain transaction's, not the MCP surface's: the same bearer calling
  // the registered mutation directly is refused by the OAuth scope check itself.
  await assert.rejects(f.call(memories.proposeRule, { ...request(), ...proposal("rule_unscoped") }), code("FORBIDDEN"));
  await assert.rejects(f.call(memories.proposeRule, { ...request(), ...proposal("rule_unscoped") }), (error: unknown) => /OAuth scope does not permit this operation/.test((error as { data: { message: string } }).data.message));
  assert(![...f.rows.values()].some(row => row._table === "memories"));
});

test("Connect read-only and proposal grants cannot discover or invoke filing, including direct Convex calls", async () => {
  for (const scopes of [["coord:read"], ["coord:read", "coord:propose"]]) {
    const { f, link } = await setup();
    f.grant.scopes = scopes;
    await connected(f, link);
    const before = structuredClone(f.rows);
    const listing = await (await rpc(f, "tools/list", {})).json() as { result: { tools: Array<{ name: string }> } };
    assert(!listing.result.tools.some(tool => tool.name === "coord_file_idea"));
    const args = { idea: "Add keyboard shortcut support", why: "The picker takes several clicks" };
    const result = await callTool(f, "coord_file_idea", args);
    assert(result.result?.isError || result.error, JSON.stringify(result));
    assert.match(toolError(result), /not found|unknown/i);
    await assert.rejects(f.call(ideas.file, { ...request(), ...args }), code("FORBIDDEN"));
    assert.deepEqual(f.rows, before);
  }
});

test("direct Convex callers still carry and still fail the first-party wire handshake", async () => {
  const { f, link } = await setup();
  await connected(f, link);
  assert.equal((await f.call(projects.status, request()) as { project: { id: string } }).project.id, "project");
  for (const incompatible of [{ protocolVersion: 2 }, { clientVersion: "0.0.1" }, { capabilities: [] }, { capabilities: ["auth-v1"] }]) {
    await assert.rejects(f.call(projects.status, { ...request(), ...incompatible }), code("PROTOCOL_INCOMPATIBLE"));
  }
});

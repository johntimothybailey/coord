import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { getFunctionAddress } from "convex/server";
import { BackendFixture } from "./backend.fixture.js";
import { bootstrap, digest, revoke } from "../convex/auth.js";
import * as connect from "../convex/connect.js";
import * as actions from "../convex/ownerLinking.js";
import { activateLink, installLink, revokeConnection, revokeLink, revokeMembership } from "../convex/oauthAuthority.js";
import { status as projectStatus } from "../convex/projects.js";
import { CAPABILITIES, CLIENT_VERSION, PROTOCOL_VERSION } from "../src/protocol.js";
import type { Doc, MutationCtx } from "../convex/server.js";

const site = "https://owner-link-fixture.convex.site";
process.env.CONVEX_SITE_URL = site;
const require = createRequire(import.meta.url);
const componentPath = join(dirname(require.resolve("@convex-dev/auth/package.json")), "dist/components/passkey/authentication.js");
const component = await import(pathToFileURL(componentPath).href) as { finishAuthentication: { _handler(ctx: unknown, args: unknown): Promise<unknown> } };
type Id<T extends Parameters<BackendFixture["seed"]>[0]> = Doc<T>["_id"];
type Row = Record<string, unknown>;
type DecisionArgs = {
  action: "issueOwn" | "issueTeammate" | "deny" | "revoke" | "openEntry";
  requestId?: Id<"ownerLinkRequests">; reference?: string; linkId?: Id<"identityLinks">; generation?: number; handoffId?: string;
};
type Result = {
  status?: string; state?: string; intentId?: Id<"ownerIntents">; requestId?: Id<"ownerLinkRequests">;
  reference?: string; entryCode?: string; challenge?: string; digest?: string; linkId?: Id<"identityLinks">; generation?: number;
  eligibility?: string;
};
const resultOf = async (promise: Promise<unknown>) => await promise as Result;
type IssuedPage = { links: Array<{ linkId: Id<"identityLinks">; generation: number; revoked: boolean }>; nextCursor: string | null };
const dashboard = async (f: Fixture) => await f.call(actions.dashboard, {}) as {
  owner: IssuedPage | null;
  pending: Array<{ intentId: string; proofStarted: boolean }>;
};
const buffersEqual = (a: unknown, b: unknown) => a instanceof ArrayBuffer && b instanceof ArrayBuffer
  ? Buffer.from(a).equals(Buffer.from(b)) : a === b;

class Fixture extends BackendFixture {
  currentUser: Id<"users"> | null = null;
  session = "session-1";
  failEffect = false;
  hiddenGrant: string | undefined;
  override context(): MutationCtx {
    const ctx = super.context();
    ctx.db.normalizeId = ((_table: string, id: string) => typeof id === "string" && this.rows.has(id) ? id : null) as typeof ctx.db.normalizeId;
    ctx.auth = { getUserIdentity: async () => this.currentUser ? { subject: this.session } : null } as MutationCtx["auth"];
    ctx.runQuery = (async (ref: unknown, args: Row) => {
      const address = getFunctionAddress(ref).reference ?? "";
      if (address.endsWith("public/getSession")) return this.currentUser ? { userId: this.currentUser } : null;
      if (address.endsWith("public/getUsername")) return "fixture-person";
      if (address.endsWith("grants/list")) return this.table("fixtureGrants").filter(row => row.userId === args.userId && row._id !== this.hiddenGrant);
      if (address.endsWith("tokens/verify")) {
        const grant = this.table("fixtureGrants").find(row => row.bearerHash === args.hash);
        return grant ? { ...grant, grantId: grant._id, kind: "access" } : null;
      }
      throw new Error("Unexpected query " + address);
    }) as MutationCtx["runQuery"];
    const insert = ctx.db.insert.bind(ctx.db);
    ctx.db.insert = (async (table: string, value: Row) => {
      if (table === "ownerEffects" && this.failEffect) throw new Error("Injected effect-write failure");
      return insert(table as never, value as never);
    }) as typeof ctx.db.insert;
    ctx.db.delete = (async (id: string) => { this.rows.delete(id); }) as typeof ctx.db.delete;
    ctx.runMutation = (async (ref: unknown, args: Row) => {
      const address = getFunctionAddress(ref).reference ?? "";
      if (address.endsWith("grants/revoke")) {
        const grant = this.table("fixtureGrants").find(row => row._id === args.grantId && row.userId === args.userId);
        if (!grant) return false;
        this.rows.delete(String(grant._id));
        return true;
      }
      if (address.endsWith("authentication/startAuthentication")) {
        // Fixture supplies the component challenge storage/scheduling boundary.
        const challenge = Uint8Array.from(randomBytes(32)).buffer;
        this.fake("challenges", { challenge, kind: "authentication", purpose: args.purpose, userId: args.userId });
        return { challenge, allowCredentials: this.table("passkeys").filter(row => row.userId === args.userId).map(row => ({ id: row.credentialId })) };
      }
      if (address.endsWith("authentication/finishAuthentication")) {
        const table = (name: string) => {
          let selected: Row[] = [];
          return {
            withIndex: (_name: string, filter: (q: unknown) => void) => {
              filter({ eq: (key: string, value: unknown) => { selected = this.table(name).filter(row => buffersEqual(row[key], value)); } });
              return { first: async () => selected[0] ?? null };
            },
          };
        };
        return component.finishAuthentication._handler({
          db: { query: table, delete: (_table: string, id: string) => this.rows.delete(id),
            patch: (_table: string, id: string, patch: Row) => this.patch(id, patch) },
        }, args);
      }
      throw new Error("Unexpected mutation " + address);
    }) as MutationCtx["runMutation"];
    return ctx;
  }
  table(table: string) { return [...this.rows.values()].filter(row => row._table === table); }
  fake(table: string, document: Row) {
    const id = `fake_${++this.serial}`;
    this.rows.set(id, { ...document, _id: id, _creationTime: Date.now(), _table: table });
    return id;
  }
  patch(id: string, fields: Row) { const old = this.rows.get(id); assert(old); this.rows.set(id, { ...old, ...structuredClone(fields) }); }
  key(userId: Id<"users">) {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const jwk = publicKey.export({ format: "jwk" });
    // COSE EC2 ES256 public key, a five-entry CBOR map containing P-256 coordinates.
    const cose = Buffer.concat([Buffer.from("a5010203262001215820", "hex"), Buffer.from(jwk.x!, "base64url"),
      Buffer.from("225820", "hex"), Buffer.from(jwk.y!, "base64url")]);
    const raw = Uint8Array.from(randomBytes(20));
    const id = Buffer.from(raw).toString("base64url");
    const keyId = this.fake("passkeys", { credentialId: raw.buffer, publicKey: Uint8Array.from(cose).buffer, userId, counter: 0, transports: [] });
    const respond = (challenge: string, options: { origin?: string; flags?: number } = {}) => {
      const client = Buffer.from(JSON.stringify({ challenge, type: "webauthn.get", origin: options.origin ?? site }));
      const auth = Buffer.concat([createHash("sha256").update(new URL(site).hostname).digest(), Buffer.from([options.flags ?? 5, 0, 0, 0, 1])]);
      const bytes = Buffer.concat([auth, createHash("sha256").update(client).digest()]);
      return { id, rawId: id, type: "public-key" as const, clientExtensionResults: {},
        response: { clientDataJSON: client.toString("base64url"), authenticatorData: auth.toString("base64url"), signature: sign("sha256", bytes, privateKey).toString("base64url") } };
    };
    return { respond, keyId };
  }
}
async function setup() {
  const f = new Fixture();
  await f.call(bootstrap, { backendId: "backend", projectId: "project", repository: "https://example.test/repo", remote: "origin", defaultBranch: "main",
    allowedPaths: ["src"], excludedPaths: [], ruleTargets: [], humanId: "human", humanDigest: await digest("1".repeat(64)),
    agentId: "agent", agentDigest: await digest("2".repeat(64)), expiresAt: Date.now() + 172_800_000 });
  const user = f.seed("users", { enabled: true, createdAt: Date.now() }) as Id<"users">;
  const teammate = f.seed("users", { enabled: true, createdAt: Date.now() }) as Id<"users">;
  const key = f.key(user);
  f.currentUser = user;
  const pilot = f.seed("ownerPilots", { deployment: "sandbox", backendId: "backend", projectId: "project", sourceCredentialId: "agent",
    setupEnabled: true, intakeEnabled: true, issueEnabled: true, emergencyReady: true, policy: "solo_allowed", policyRevision: 1 }) as Id<"ownerPilots">;
  const principal = { issuer: "https://issuer.test", tenant: "tenant", subject: "fixture-immutable-subject" };
  const binding = f.seed("ownerPrincipalBindings", { pilotId: pilot, userId: user, ...principal, provenance: "protected_enrollment", revision: 1 }) as Id<"ownerPrincipalBindings">;
  const setupIntent = async () => {
    const prepared = await resultOf(f.call(actions.prepare, { pilotId: pilot, action: "appoint" }));
    assert.equal(prepared.status, "control_required");
    return prepared.intentId!;
  };
  const attest = (intentId: Id<"ownerIntents">) => f.seed("ownerSetupAttestations", {
    pilotId: pilot, intentId, bindingId: binding, bindingRevision: 1, controlReceipt: "fixture-receipt", ...principal,
    deployment: "sandbox", backendId: "backend", projectId: "project", sourceCredentialId: "agent",
    policyRevision: 1, expiresAt: Date.now() + 300_000,
  }) as Id<"ownerSetupAttestations">;
  const start = async (intentId: Id<"ownerIntents">) => {
    const review = await resultOf(f.call(actions.review, { intentId }));
    const begun = await resultOf(f.call(actions.beginProof, { intentId, digest: review.digest! }));
    return key.respond(begun.challenge!);
  };
  const appoint = async () => {
    const intentId = await setupIntent();
    attest(intentId);
    const response = await start(intentId);
    const result = await resultOf(f.call(actions.finish, { intentId, response }));
    assert.equal(result.status, "committed");
    return result;
  };
  const reviewAction = async (args: DecisionArgs) => {
    const prepared = await resultOf(f.call(actions.prepare, { pilotId: pilot, ...args }));
    assert.equal(prepared.status, "review");
    return { intentId: prepared.intentId!, response: await start(prepared.intentId!) };
  };
  return { f, pilot, user, teammate, key, binding, setupIntent, start, attest, appoint, reviewAction };
}

test("first appointment requires trusted mapped control and a fresh, exact installed-component assertion", async () => {
  const { f, pilot, user, binding, setupIntent, start, attest } = await setup();
  const a = await setupIntent();
  await assert.rejects(f.call(actions.review, { intentId: a }));
  const attestation = attest(a);
  f.patch(attestation, { deployment: "different-deployment" });
  await assert.rejects(f.call(actions.review, { intentId: a }));
  f.patch(attestation, { deployment: "sandbox" });
  const proof = await start(a);
  f.patch(attestation, { subject: "different-provider-principal" });
  assert.equal((await resultOf(f.call(actions.finish, { intentId: a, response: proof }))).status, "stale");
  const changed = await setupIntent();
  attest(changed);
  const changedProof = await start(changed);
  f.patch(binding, { revision: 2 });
  assert.equal((await resultOf(f.call(actions.finish, { intentId: changed, response: changedProof }))).status, "stale");
  f.patch(binding, { revision: 1 });
  const winner = await setupIntent();
  attest(winner);
  const winningProof = await start(winner);
  const competing = await setupIntent();
  attest(competing);
  const secondProof = await start(competing);
  const race = await Promise.allSettled([
    f.call(actions.finish, { intentId: winner, response: winningProof }),
    f.call(actions.finish, { intentId: competing, response: secondProof }),
  ]);
  assert.deepEqual(race.map(value => value.status === "fulfilled" ? (value.value as Result).status : "error"), ["committed", "stale"]);
  assert.equal(f.table("ownerAppointments").length, 1);
  assert.equal(f.table("ownerAppointments")[0]!.userId, user);
  assert.equal(f.table("identityLinks").length, 0);
  assert.equal(f.table("mcpConnections").length, 0);
  await assert.rejects(f.call(actions.finish, { intentId: winner, response: winningProof }));
  assert.equal((await resultOf(f.call(actions.receipt, { intentId: winner }))).status, "committed");
  await f.call(actions.closePilot, { pilotId: pilot, closeOwnership: true });
  assert.equal((await resultOf(f.call(actions.receipt, { intentId: winner }))).status, "committed");
  f.patch(pilot, { setupEnabled: true });
  await assert.rejects(setupIntent());
});

test("witness-required policy refuses solo setup and stale proof", async () => {
  const { f, pilot, setupIntent, attest, start } = await setup();
  const a = await setupIntent();
  attest(a);
  f.patch(pilot, { policy: "witness_required" });
  await assert.rejects(f.call(actions.review, { intentId: a }));
  f.patch(pilot, { policy: "solo_allowed" });
  const response = await start(a);
  f.patch(a, { proofExpiresAt: Date.now() - 1 });
  assert.equal((await resultOf(f.call(actions.finish, { intentId: a, response }))).status, "stale");
  assert.equal(f.table("ownerAppointments").length, 0);
});

test("privileged review and finish require the appointed binding while operator containment stays available", async () => {
  const { f, pilot, binding, appoint, reviewAction } = await setup();
  await appoint();
  const issued = await resultOf(f.call(actions.finish, await reviewAction({ action: "issueOwn" })));
  const prepared = await resultOf(f.call(actions.prepare, { pilotId: pilot, action: "openEntry" }));
  f.patch(binding, { revision: 2 });
  await assert.rejects(f.call(actions.review, { intentId: prepared.intentId! }));
  f.patch(binding, { revision: 1 });
  const revised = await reviewAction({ action: "openEntry" });
  f.patch(binding, { revision: 2 });
  assert.equal((await resultOf(f.call(actions.finish, revised))).status, "stale");
  f.patch(binding, { revision: 1 });
  const entry = await reviewAction({ action: "openEntry" });
  const exact = { linkId: issued.linkId!, generation: issued.generation! };
  const revoke = await reviewAction({ action: "revoke", ...exact });
  f.patch(binding, { retiredAt: Date.now() });
  assert.equal((await dashboard(f)).owner, null);
  await assert.rejects(f.call(actions.prepare, { pilotId: pilot, action: "openEntry" }));
  assert.equal((await resultOf(f.call(actions.finish, entry))).status, "stale");
  assert.equal((await resultOf(f.call(actions.finish, revoke))).status, "stale");
  assert.equal(f.rows.get(pilot)?.entryHash, undefined);
  assert.equal(f.rows.get(exact.linkId)?.revokedAt, undefined);
  f.patch(f.find("credentials", "agent")._id, { revokedAt: Date.now() });
  await f.call(actions.closePilot, { pilotId: pilot, closeOwnership: true });
  await f.call(revokeLink, exact);
  assert.equal(typeof f.rows.get(exact.linkId)?.revokedAt, "number");
  assert.equal(f.table("ownerAppointments").length, 1);
});

for (const change of ["missing", "retired", "revision", "provenance", "duplicate binding", "duplicate appointment", "disabled owner", "suspended"]) {
  test(`new intake requires exact current owner authority (${change})`, async () => {
    const { f, user, teammate, binding, appoint, reviewAction } = await setup();
    await appoint();
    const code = (await resultOf(f.call(actions.finish, await reviewAction({ action: "openEntry" })))).entryCode!;
    const other = f.seed("users", { enabled: true, createdAt: Date.now() }) as Id<"users">;
    const aliasHandoff = fixtureHandoff(f, teammate, "1");
    const freshHandoff = fixtureHandoff(f, other, "2");
    f.currentUser = teammate;
    const args = { code, submissionId: "accepted" };
    const accepted = await resultOf(f.call(actions.requestAccess, args));
    assert.equal(accepted.status, "recorded");
    assert.deepEqual(await f.call(actions.requestAccess, { ...args, submissionId: "valid_alias" }), accepted);
    const appointment = f.table("ownerAppointments")[0]!;
    switch (change) {
      case "missing": f.rows.delete(binding); break;
      case "retired": f.patch(binding, { retiredAt: Date.now() }); break;
      case "revision": f.patch(binding, { revision: 2 }); break;
      case "provenance": f.patch(binding, { provenance: "verified_provider" }); break;
      case "duplicate binding": f.seed("ownerPrincipalBindings", f.rows.get(binding)!); break;
      case "duplicate appointment": f.seed("ownerAppointments", appointment); break;
      case "disabled owner": f.patch(user, { enabled: false, disabledAt: Date.now() }); break;
      case "suspended": f.patch(String(appointment._id), { suspendedAt: Date.now() }); break;
    }
    const before = structuredClone(f.rows);
    const unavailable = { status: "unavailable" };
    assert.deepEqual(await f.call(actions.requestAccess, args), accepted);
    assert.deepEqual(await f.call(actions.requestAccess, { ...args, handoffId: aliasHandoff.handoffId }), unavailable);
    for (const handoffId of [undefined, aliasHandoff.handoffId]) {
      assert.deepEqual(await f.call(actions.requestAccess, { code, submissionId: "new_alias", handoffId }), unavailable);
    }
    f.currentUser = other;
    for (const handoffId of [undefined, freshHandoff.handoffId]) {
      assert.deepEqual(await f.call(actions.requestAccess, { code, submissionId: "fresh", handoffId }), unavailable);
    }
    assert.deepEqual(f.rows, before);
  });
}

test("the authorized owner can discover and revoke an older live link after a page of history", async () => {
  const { f, pilot, user, teammate, appoint, reviewAction } = await setup();
  await appoint();
  const issued = await resultOf(f.call(actions.finish, await reviewAction({ action: "issueOwn" })));
  const exact = { linkId: issued.linkId!, generation: issued.generation! };
  await f.call(activateLink, exact);
  for (let generation = 2; generation <= 27; generation++) {
    const linkId = f.seed("identityLinks", { ...f.rows.get(exact.linkId), id: `history-${generation}`, generation, revokedAt: Date.now() }, Date.now() + generation) as Id<"identityLinks">;
    f.seed("ownerIssuedLinks", { pilotId: pilot, linkId, generation });
  }
  const first = (await dashboard(f)).owner!;
  assert.equal(first.links.length, 25);
  assert(first.links.every(link => link.revoked));
  const page = { pilotId: pilot, cursor: first.nextCursor! };
  f.currentUser = teammate;
  await assert.rejects(f.call(actions.issuedLinkPage, page));
  f.currentUser = user;
  const older = await f.call(actions.issuedLinkPage, page) as IssuedPage;
  assert.equal(older.nextCursor, null);
  assert.deepEqual(older.links.filter(link => !link.revoked).map(link => ({ linkId: link.linkId, generation: link.generation })), [exact]);
  assert.equal((await resultOf(f.call(actions.finish, await reviewAction({ action: "revoke", ...exact })))).status, "committed");
  assert.equal(typeof f.rows.get(exact.linkId)?.revokedAt, "number");
});

test("pending lookup and cancellation use the originating session, while committed readback is account-scoped", async () => {
  const { f, setupIntent, attest, start, reviewAction } = await setup();
  const intentId = await setupIntent();
  const attestation = attest(intentId);
  assert.deepEqual((await dashboard(f)).pending.map(row => [row.intentId, row.proofStarted]), [[intentId, false]]);
  const response = await start(intentId);
  const pending = (await dashboard(f)).pending[0]!;
  assert.deepEqual(pending, { intentId, action: "appoint", proofStarted: true });
  f.session = "second-session";
  assert.deepEqual((await dashboard(f)).pending, []);
  assert.deepEqual(await f.call(actions.receipt, { intentId }), { status: "unavailable" });
  assert.deepEqual(await f.call(actions.cancel, { intentId }), { status: "unavailable" });
  assert(f.rows.has(attestation));
  await assert.rejects(f.call(actions.finish, { intentId, response }));
  f.session = "session-1";
  assert.equal((await resultOf(f.call(actions.finish, { intentId, response }))).status, "committed");
  f.session = "second-session";
  assert.equal((await resultOf(f.call(actions.cancel, { intentId }))).status, "committed");
  assert.equal((await resultOf(f.call(actions.receipt, { intentId }))).status, "committed");
  f.session = "session-1";
  const decision = await reviewAction({ action: "issueOwn" });
  assert.equal((await resultOf(f.call(actions.cancel, { intentId: decision.intentId }))).status, "cancelled");
  assert.equal((await resultOf(f.call(actions.finish, decision))).status, "cancelled");
  f.session = "second-session";
  assert.equal((await resultOf(f.call(actions.receipt, { intentId: decision.intentId }))).status, "cancelled");
  assert.equal(f.table("ownerEffects").length, 1);
});

test("closing and re-enabling setup retires prior attestations and proofs while a new review can appoint", async () => {
  const { f, pilot, setupIntent, attest, start } = await setup();
  const old = await setupIntent();
  attest(old);
  const response = await start(old);
  await f.call(actions.closePilot, { pilotId: pilot, closeOwnership: false });
  f.patch(pilot, { setupEnabled: true });
  assert.equal((await resultOf(f.call(actions.receipt, { intentId: old }))).status, "stale");
  assert.equal((await resultOf(f.call(actions.finish, { intentId: old, response }))).status, "stale");
  assert.equal(f.table("ownerSetupAttestations").length, 0);
  assert.equal(f.table("ownerAppointments").length, 0);
  const fresh = await setupIntent();
  attest(fresh);
  assert.equal((await resultOf(f.call(actions.finish, { intentId: fresh, response: await start(fresh) }))).status, "committed");
});

test("closing retires issuance and entry proofs even after reopening with the owner retained", async () => {
  const { f, pilot, user, teammate, appoint, reviewAction } = await setup();
  await appoint();
  const code = (await resultOf(f.call(actions.finish, await reviewAction({ action: "openEntry" })))).entryCode!;
  f.currentUser = teammate;
  const request = await resultOf(f.call(actions.requestAccess, { code, submissionId: "before_close" }));
  f.currentUser = user;
  const issued = await f.call(installLink, { id: "control", generation: 1, userId: f.seed("users", { enabled: true, createdAt: Date.now() }) as Id<"users">,
    backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"],
    activationExpiresAt: Date.now() + 10_000, expiresAt: Date.now() + 20_000 }) as { linkId: Id<"identityLinks">; generation: number };
  f.seed("ownerIssuedLinks", { pilotId: pilot, ...issued });
  const revoke = await reviewAction({ action: "revoke", ...issued });
  f.patch(pilot, { entryHash: undefined, entryExpiresAt: undefined });
  const entry = await reviewAction({ action: "openEntry" });
  const own = await reviewAction({ action: "issueOwn" });
  const team = await reviewAction({ action: "issueTeammate", requestId: request.requestId!, reference: request.reference! });
  const preparedOnly = await resultOf(f.call(actions.prepare, { pilotId: pilot, action: "issueOwn" }));
  await f.call(actions.closePilot, { pilotId: pilot, closeOwnership: false });
  f.patch(pilot, { setupEnabled: true, intakeEnabled: true, issueEnabled: true });
  for (const reviewed of [entry, own, team]) {
    assert.equal((await resultOf(f.call(actions.receipt, { intentId: reviewed.intentId }))).status, "stale");
    assert.equal((await resultOf(f.call(actions.finish, reviewed))).status, "stale");
  }
  await assert.rejects(f.call(actions.review, { intentId: preparedOnly.intentId! }));
  assert.equal(f.rows.get(pilot)?.entryHash, undefined);
  assert.equal(f.table("identityLinks").length, 1);
  assert.equal((await resultOf(f.call(actions.finish, revoke))).status, "committed");
  assert.equal((await resultOf(f.call(actions.finish, await reviewAction({ action: "issueOwn" })))).status, "committed");
});

test("the exact pilot request follows only its authenticated handoff and an eligible same-grant retry", async () => {
  const { f, user, teammate, appoint, reviewAction } = await setup();
  await appoint();
  const code = (await resultOf(f.call(actions.finish, await reviewAction({ action: "openEntry" })))).entryCode!;
  const now = Date.now();
  const resource = site + "/mcp";
  const grant = { userId: teammate, kind: "oauth", clientId: "fixture-host", resource, scopes: ["coord:read"] };
  const createGrant = (bearerHash?: string) => { const id = f.fake("fixtureGrants", { ...grant, bearerHash }); f.patch(id, { _creationTime: now }); return id; };
  const bearer = "fixture-selected";
  const selectedGrant = createGrant(await digest(bearer)), unrelatedGrant = createGrant();
  const add = (id: string, grantId: string, attempt: number) => {
    f.seed("connectHandoffs", { id, grantId, attempt, userId: teammate, clientId: grant.clientId, resource, originalScopes: grant.scopes,
      grantCreatedAt: now, absoluteExpiresAt: now + 86_400_000, expiresAt: now + 600_000, state: "pending" });
  };
  const original = "a".repeat(64), otherTab = "b".repeat(64);
  add(original, selectedGrant, 1);
  add(otherTab, unrelatedGrant, 1);
  f.seed("projects", { ...f.find("projects", "project"), id: "other-project", backendId: "other-backend" });
  f.seed("credentials", { ...f.find("credentials", "agent"), id: "other-agent", backendId: "other-backend", projectIds: ["other-project"] });
  const control = await f.call(installLink, { id: "other-link", generation: 1, userId: teammate, backendId: "other-backend",
    projectId: "other-project", sourceCredentialId: "other-agent", scopes: ["coord:read"], activationExpiresAt: now + 10_000, expiresAt: now + 20_000 }) as { linkId: Id<"identityLinks">; generation: number };
  f.currentUser = teammate;
  await f.call(activateLink, control);
  const previouslyReviewed = await resultOf(f.call(connect.review, { handoffId: original, ...control }));
  const req = await resultOf(f.call(actions.requestAccess, { code, submissionId: "intended", handoffId: original }));
  const selection = (id: string) => f.call(connect.status, { handoffId: id }) as Promise<{ pilotSelection?: { state: string; link?: { linkId: string } } }>;
  assert.equal((await selection(original)).pilotSelection?.state, "waiting");
  assert.equal((await selection(otherTab)).pilotSelection, undefined);
  await assert.rejects(f.call(connect.review, { handoffId: original, ...control }));
  await assert.rejects(f.call(connect.complete, { handoffId: original, ...control, digest: previouslyReviewed.digest! }));
  await f.call(connect.review, { handoffId: otherTab, ...control });
  f.currentUser = user;
  const link = await resultOf(f.call(actions.finish, await reviewAction({ action: "issueTeammate", requestId: req.requestId!, reference: req.reference! })));
  f.currentUser = teammate;
  assert.equal((await selection(original)).pilotSelection?.link?.linkId, link.linkId);
  const exact = { linkId: link.linkId!, generation: link.generation! };
  await f.call(activateLink, exact);
  await f.call(connect.cancel, { handoffId: original });
  const sourceId = f.find("credentials", "agent")._id;
  f.patch(sourceId, { lapsedAt: Date.now() });
  assert.deepEqual(await selection(original), { state: "cancelled" });
  assert.match((await f.call(connect.hostStatus, { bearer }) as { next: string }).next, /new attempt on this same host login/);
  const { handoffId: retry } = await f.call(connect.finish, { bearer }) as { handoffId: string };
  assert.notEqual(retry, original);
  assert.deepEqual(await selection(retry), { state: "pending", pilotSelection: { state: "unavailable" } });
  f.patch(sourceId, { lapsedAt: undefined });
  assert.equal((await selection(original)).pilotSelection, undefined);
  assert.equal((await selection(retry)).pilotSelection?.link?.linkId, link.linkId);
  assert.equal((await selection(otherTab)).pilotSelection, undefined);
  await assert.rejects(f.call(connect.review, { handoffId: retry, ...control }));
  await f.call(connect.review, { handoffId: retry, ...exact });
  f.patch(f.find("connectHandoffs", retry)._id, { expiresAt: Date.now() - 1 });
  assert.deepEqual(await selection(retry), { state: "expired" });
  assert.match((await f.call(connect.hostStatus, { bearer }) as { next: string }).next, /new attempt on this same host login/);
  const { handoffId: afterExpiry } = await f.call(connect.finish, { bearer }) as { handoffId: string };
  assert.notEqual(afterExpiry, retry);
  assert.equal((await selection(afterExpiry)).pilotSelection?.link?.linkId, link.linkId);
  await f.call(revokeLink, exact);
  assert.deepEqual((await selection(afterExpiry)).pilotSelection, { state: "unavailable", freshGrantRequired: true });
  assert.deepEqual(await selection(retry), { state: "expired", freshGrantRequired: true });
  assert.deepEqual(await selection(original), { state: "cancelled", freshGrantRequired: true });
  assert.equal((await selection(otherTab)).pilotSelection, undefined);
});

const cutoffCases = (["link", "source", "membership"] as const).flatMap(cutoff =>
  (["cancelled", "expired"] as const).map(terminal => ({ cutoff, terminal })));
for (const { cutoff, terminal } of cutoffCases) {
  test(`a revoked pilot ${cutoff} requires fresh authorization in browser and host after the attempt is ${terminal}`, async () => {
    const { f, user, teammate, appoint, reviewAction } = await setup();
    await appoint();
    const access = async (bearer: string) => {
      f.fake("fixtureGrants", { userId: user, bearerHash: await digest(bearer), kind: "oauth", clientId: "fixture-host",
        resource: site + "/mcp", scopes: ["coord:read"] });
      return { bearer };
    };
    const pinned = await access("fixture-pinned");
    const browserArgs = (await f.call(connect.finish, pinned)) as { handoffId: string };
    const selector = { handoffId: browserArgs.handoffId };
    const issued = await resultOf(f.call(actions.finish, await reviewAction({ action: "issueOwn", ...selector })));
    const exact = { linkId: issued.linkId!, generation: issued.generation! };
    await f.call(activateLink, exact);
    const originalAttempt = f.find("connectHandoffs", selector.handoffId);
    const finish = async (token: { bearer: string }) => await f.call(connect.finish, token) as Result & { handoffId: string; next: string; url?: string };
    const hostStatus = async (token: { bearer: string }) => await f.call(connect.hostStatus, token) as Result & { next: string; url?: string };
    const hostCancel = async (token: { bearer: string }) => await f.call(connect.hostCancel, token) as Result & { next: string };
    const requiresFresh = (result: { next: string; url?: string }, state: string) => {
      assert.equal((result as Result).state, state);
      assert.match(result.next, /pilot generation.*cannot be used again/i);
      assert.match(result.next, /ask the project owner to arrange an eligible link.*before/i);
      assert.match(result.next, /fresh host login/i);
      assert.doesNotMatch(result.next, /same host login|Authorize this exact project|active project link ready to select/i);
      assert.equal(result.url, undefined);
    };
    if (cutoff === "link") await f.call(revokeLink, exact);
    else {
      const source = f.find("credentials", "agent");
      const membershipId = f.table("memberships").find(row => row.linkId === exact.linkId)?._id as Id<"memberships">;
      assert(membershipId);
      if (cutoff === "source") {
        // A tombstone for a different document bearing the same stable ID is no evidence
        // about the exact document this link references. A lapse is recoverable.
        const decoy = f.seed("credentials", { ...source, revokedAt: Date.now() });
        f.patch(source._id, { lapsedAt: Date.now() });
        assert.deepEqual(await f.call(connect.status, selector), { state: "pending", pilotSelection: { state: "unavailable" } });
        assert((await finish(pinned)).url);
        f.rows.delete(decoy);
        await f.call(revoke, { token: "1".repeat(64), protocolVersion: PROTOCOL_VERSION, clientVersion: CLIENT_VERSION,
          capabilities: [...CAPABILITIES], backendId: "backend", projectId: "project", requestId: "fixture-cutoff", credentialId: "agent" });
      } else {
        // A tombstone on a row with the wrong generation must not become evidence.
        f.patch(membershipId, { generation: exact.generation + 1, revokedAt: Date.now() });
        assert.deepEqual(await f.call(connect.status, selector), { state: "pending", pilotSelection: { state: "unavailable" } });
        assert((await finish(pinned)).url);
        f.patch(membershipId, { generation: exact.generation, revokedAt: undefined });
        const duplicate = f.seed("memberships", { ...f.rows.get(membershipId), revokedAt: Date.now() });
        assert.deepEqual(await f.call(connect.status, selector), { state: "pending", pilotSelection: { state: "unavailable" } });
        f.rows.delete(duplicate);
        await f.call(revokeMembership, { membershipId, generation: exact.generation });
      }
      assert.equal(f.rows.get(exact.linkId)?.revokedAt, undefined);
    }
    f.seed("projects", { ...f.find("projects", "project"), id: "other-project", backendId: "other-backend" });
    f.seed("credentials", { ...f.find("credentials", "agent"), id: "other-agent", backendId: "other-backend",
      projectIds: ["other-project"], lapsedAt: undefined, revokedAt: undefined });
    const replacement = await f.call(installLink, { id: "fixture-legacy-replacement", generation: 1, userId: user, backendId: "other-backend",
      projectId: "other-project", sourceCredentialId: "other-agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000,
      expiresAt: Date.now() + 600_000 }) as { linkId: Id<"identityLinks">; generation: number };
    await f.call(activateLink, replacement);
    assert.deepEqual(await f.call(connect.status, selector), { state: "pending", pilotSelection: { state: "unavailable", freshGrantRequired: true } });
    requiresFresh(await hostStatus(pinned), "pending");
    requiresFresh(await finish(pinned), "pending");
    await assert.rejects(f.call(connect.review, { ...selector, ...replacement }));
    if (terminal === "cancelled") requiresFresh(await hostCancel(pinned), terminal);
    else f.patch(originalAttempt._id, { expiresAt: Date.now() - 1 });
    const readback = await f.call(connect.status, selector);
    assert.deepEqual(readback, { state: terminal, freshGrantRequired: true });
    const terminalReview = await f.call(connect.review, { ...selector, ...exact });
    assert.deepEqual(terminalReview, { ...readback as object, review: null, digest: null, offer: null });
    requiresFresh(await hostStatus(pinned), terminal);
    requiresFresh(await hostCancel(pinned), terminal);
    requiresFresh(await finish(pinned), terminal);
    assert.equal(f.table("connectHandoffs").length, 1, "dead pin must not consume another attempt");
    f.currentUser = teammate;
    await assert.rejects(f.call(connect.status, selector));
    f.currentUser = user;
    const other = await access("fixture-unrelated");
    const opened = await finish(other);
    assert.equal(opened.state, "pending");
    assert(opened.url);
    await f.call(connect.review, { handoffId: opened.handoffId, ...replacement });
    await f.call(connect.cancel, { handoffId: opened.handoffId });
    assert.match((await hostStatus(other)).next, /new attempt on this same host login/);
    assert.notEqual((await finish(other)).handoffId, opened.handoffId);
    assert.equal(f.table("mcpConnections").length, 0);
  });
}

test("scoped receipts distinguish pending, abandoned and historical success from current link eligibility", async () => {
  const { f, user, teammate, appoint, reviewAction } = await setup();
  await appoint();
  const abandoned = await reviewAction({ action: "issueOwn" });
  f.currentUser = teammate;
  assert.deepEqual(await f.call(actions.cancel, abandoned), { status: "unavailable" });
  f.currentUser = user;
  assert.equal((await resultOf(f.call(actions.receipt, abandoned))).status, "pending");
  assert.equal((await resultOf(f.call(actions.cancel, abandoned))).status, "cancelled");
  assert.equal((await resultOf(f.call(actions.finish, abandoned))).status, "cancelled");
  const decided = await reviewAction({ action: "issueOwn" });
  const issued = await resultOf(f.call(actions.finish, decided));
  const read = () => resultOf(f.call(actions.receipt, { intentId: decided.intentId }));
  assert.equal((await read()).eligibility, "awaiting_activation");
  assert.equal((await resultOf(f.call(actions.cancel, decided))).status, "committed");
  await f.call(activateLink, { linkId: issued.linkId!, generation: issued.generation! });
  assert.equal((await read()).eligibility, "active");
  const source = f.find("credentials", "agent")._id;
  f.patch(source, { revokedAt: Date.now() });
  assert.equal((await read()).eligibility, "unavailable");
  f.patch(issued.linkId!, { expiresAt: Date.now() - 1 });
  assert.equal((await read()).eligibility, "expired");
  assert.equal((await read()).status, "committed");
  assert.equal(f.table("ownerEffects").filter(row => row.action === "issueOwn").length, 1);
});

test("separate own issue, explicit activation, and exact revoke after source loss and pilot closure", async () => {
  const { f, pilot, user, appoint, reviewAction } = await setup();
  await appoint();
  const date = Date.now();
  const resource = site + "/mcp";
  const grantId = f.fake("fixtureGrants", { userId: user, kind: "oauth", clientId: "host", resource, scopes: ["coord:read", "coord:propose"] });
  f.patch(grantId, { _creationTime: date });
  const handoffId = "a".repeat(64);
  const handoff = { id: handoffId, grantId, userId: user, clientId: "host", resource, grantCreatedAt: date,
    originalScopes: ["coord:read", "coord:propose"], absoluteExpiresAt: date + 86_400_000,
    createdAt: date, expiresAt: date + 600_000, state: "pending" };
  f.seed("connectHandoffs", handoff);
  const decision = await reviewAction({ action: "issueOwn", handoffId });
  assert.deepEqual(await f.call(connect.status, { handoffId }), { state: "pending", pilotSelection: { state: "waiting" } });
  const issued = await resultOf(f.call(actions.finish, decision));
  assert.equal(issued.status, "committed");
  assert.deepEqual(f.table("identityLinks")[0]!.scopes, ["coord:read"]);
  assert.equal(f.table("identityLinks")[0]!.active, false);
  assert.equal(f.table("mcpConnections").length, 0);
  assert.equal(f.table("memberships")[0]!.active, false);
  await f.call(activateLink, { linkId: issued.linkId!, generation: issued.generation! });
  assert.equal(f.table("identityLinks")[0]!.active, true);
  assert.equal(f.table("mcpConnections").length, 0);
  const selection = { handoffId, linkId: issued.linkId!, generation: issued.generation! };
  const exact = await resultOf(f.call(connect.review, selection));
  await f.call(connect.complete, { ...selection, digest: exact.digest! });
  assert.deepEqual(f.table("mcpConnections")[0]!.scopes, ["coord:read"]);
  assert.equal((await resultOf(f.call(connect.status, { handoffId }))).state, "authorized_awaiting_host");
  const unrelated = f.seed("identityLinks", { id: "control", backendId: "backend", projectId: "project", userId: user, generation: 9 });
  const revoke = await reviewAction({ action: "revoke", linkId: issued.linkId!, generation: issued.generation! });
  f.patch(f.find("credentials", "agent")._id, { revokedAt: Date.now() });
  await f.call(actions.closePilot, { pilotId: pilot, closeOwnership: false });
  await assert.rejects(f.call(actions.prepare, { pilotId: pilot, action: "issueOwn" }));
  assert.equal((await resultOf(f.call(actions.finish, revoke))).status, "committed");
  await assert.rejects(f.call(connect.status, { handoffId }));
  const freshGrant = f.fake("fixtureGrants", { userId: user, kind: "oauth", clientId: "host", resource, scopes: ["coord:read"] });
  f.patch(freshGrant, { _creationTime: date });
  f.seed("connectHandoffs", { ...handoff, id: "b".repeat(64), grantId: freshGrant });
  await assert.rejects(f.call(connect.review, { ...selection, handoffId: "b".repeat(64) }));
  assert.equal(f.rows.get(unrelated)?.revokedAt, undefined);
  assert.equal(f.table("identityLinks").filter(row => row.revokedAt !== undefined).length, 1);
  assert.equal(f.table("ownerAppointments")[0]!.suspendedAt, undefined);
});

test("Disconnect keeps the old grant revoked while a fresh grant can explicitly consent to the still-active pilot link", async () => {
  const { f, user, appoint, reviewAction } = await setup();
  await appoint();
  const resource = site + "/mcp";
  const newGrant = async (bearer: string) => f.fake("fixtureGrants", {
    userId: user, kind: "oauth", clientId: "host", resource, scopes: ["coord:read"], bearerHash: await digest(bearer),
  });
  const oldBearer = "old-fixture-bearer";
  const oldGrant = await newGrant(oldBearer);
  const start = (bearer: string) => f.call(connect.finish, { bearer }) as Promise<{ handoffId: string; state: string; backendId: string; projectId: string; grantId: string }>;
  const old = await start(oldBearer);
  const issued = await resultOf(f.call(actions.finish, await reviewAction({ action: "issueOwn", handoffId: old.handoffId })));
  const link = { linkId: issued.linkId!, generation: issued.generation! };
  await f.call(activateLink, link);
  const authorize = async (handoffId: string) => {
    const review = await resultOf(f.call(connect.review, { handoffId, ...link }));
    await f.call(connect.complete, { handoffId, ...link, digest: review.digest! });
  };
  await authorize(old.handoffId);
  const oldBinding = await start(oldBearer);
  await f.call(projectStatus, connect.connectIdentity(oldBearer, oldBinding, oldGrant));
  const oldConnection = f.table("mcpConnections").find(row => row.grantId === oldGrant)!;
  await f.call(revokeConnection, { connectionId: oldConnection._id as Id<"mcpConnections"> });
  assert(!f.rows.has(oldGrant));
  assert(f.rows.get(String(oldConnection._id))?.revokedAt);
  assert.equal(f.rows.get(link.linkId)?.active, true);
  await assert.rejects(f.call(projectStatus, connect.connectIdentity(oldBearer, oldBinding, oldGrant)));

  const freshBearer = "fresh-fixture-bearer";
  const freshGrant = await newGrant(freshBearer);
  const firstFresh = await start(freshBearer);
  assert.deepEqual(await f.call(connect.status, { handoffId: firstFresh.handoffId }), { state: "pending" });
  assert.equal(f.table("mcpConnections").some(row => row.grantId === freshGrant), false);
  await f.call(connect.cancel, { handoffId: firstFresh.handoffId });
  const retry = await start(freshBearer);
  assert.notEqual(retry.handoffId, firstFresh.handoffId);
  await assert.rejects(f.call(connect.complete, { handoffId: firstFresh.handoffId, ...link, digest: "0".repeat(64) }));
  await assert.rejects(f.call(connect.review, { handoffId: retry.handoffId, ...link, generation: link.generation + 1 }));
  await authorize(retry.handoffId);
  const bound = await start(freshBearer);
  assert.equal(bound.state, "bound");
  const read = await f.call(projectStatus, connect.connectIdentity(freshBearer, bound, freshGrant)) as { project: { id: string } };
  assert.equal(read.project.id, "project");
  await f.call(connect.confirmStatus, { bearer: freshBearer });
  assert.equal((await resultOf(f.call(connect.status, { handoffId: retry.handoffId }))).state, "connected");
  assert(f.rows.get(String(oldConnection._id))?.revokedAt);
  await f.call(actions.finish, await reviewAction({ action: "revoke", ...link }));
  await assert.rejects(f.call(projectStatus, connect.connectIdentity(freshBearer, bound, freshGrant)));
  const afterRevoke = "after-revoke-fixture-bearer";
  await newGrant(afterRevoke);
  const refusedHandoff = await start(afterRevoke);
  await assert.rejects(f.call(connect.review, { handoffId: refusedHandoff.handoffId, ...link }));
});

test("teammate request matching is zero-authority, stays scoped, and refuses replacement of an expired link", async () => {
  const { f, user, pilot, teammate, appoint, reviewAction } = await setup();
  await appoint();
  const codeResult = await resultOf(f.call(actions.finish, await reviewAction({ action: "openEntry" })));
  assert(codeResult.entryCode);
  const code = codeResult.entryCode;
  f.currentUser = teammate;
  const request = await resultOf(f.call(actions.requestAccess, { code, submissionId: "submission" }));
  assert.equal(request.status, "recorded");
  assert.equal(f.table("identityLinks").length, 0);
  assert.equal(f.table("memberships").length, 0);
  assert.deepEqual(await f.call(actions.requestAccess, { code, submissionId: "other_id" }), request);
  f.currentUser = user;
  await assert.rejects(f.call(actions.requestStatus, { requestId: request.requestId! }));
  const wrong = await resultOf(f.call(actions.prepare, { pilotId: pilot, action: "issueTeammate", requestId: request.requestId!, reference: "0".repeat(16) }));
  assert.equal(wrong.status, "unavailable");
  const decision = await reviewAction({ action: "issueTeammate", requestId: request.requestId!, reference: request.reference! });
  const old = await resultOf(f.call(installLink, { id: "old", generation: 1, userId: teammate, backendId: "backend", projectId: "project",
    sourceCredentialId: "agent", activationExpiresAt: Date.now() + 10_000, expiresAt: Date.now() + 20_000, scopes: ["coord:read"] }));
  f.patch(old.linkId!, { expiresAt: Date.now() - 1, projectId: "another-project" });
  assert.equal((await resultOf(f.call(actions.finish, decision))).status, "stale");
  assert.equal(f.rows.get(old.linkId!)?.revokedAt, undefined);
  assert.equal(f.table("ownerLinkRequests")[0]!.state, "pending");
  f.currentUser = teammate;
  assert.equal((await resultOf(f.call(actions.withdraw, { requestId: request.requestId! }))).state, "withdrawn");
  f.patch(request.requestId!, { purgeAt: Date.now() - 1 });
  await f.call(actions.sweep, {});
  assert.equal(f.table("ownerLinkRequests").length, 0);
  assert(f.table("audit").some(row => row.operation === "ownerLinking.withdraw"));
});

test("component refuses nonmatching challenge, session, missing UV and revoked keys; fixture rolls back component and link rows", async () => {
  const { f, key, appoint, reviewAction } = await setup();
  await appoint();
  const a = await reviewAction({ action: "issueOwn" });
  const b = await reviewAction({ action: "issueOwn" });
  f.session = "different-session";
  await assert.rejects(f.call(actions.finish, a));
  f.session = "session-1";
  const mismatched = await reviewAction({ action: "issueOwn" });
  assert.equal((await resultOf(f.call(actions.finish, { ...mismatched, response: b.response }))).status, "refused");
  assert.equal((await resultOf(f.call(actions.receipt, { intentId: mismatched.intentId }))).status, "refused");
  const challenge = String(f.rows.get(b.intentId)?.challenge);
  assert.equal((await resultOf(f.call(actions.finish, { ...b, response: key.respond(challenge, { flags: 1 }) }))).status, "refused");
  f.failEffect = true;
  await assert.rejects(f.call(actions.finish, a), /Injected effect-write/);
  assert.equal(f.table("identityLinks").length, 0);
  assert.equal(f.table("memberships").length, 0);
  f.failEffect = false;
  assert.equal((await resultOf(f.call(actions.finish, a))).status, "committed");
  await assert.rejects(f.call(actions.finish, a));
  const issued = f.table("identityLinks")[0]!;
  const revoke = await reviewAction({ action: "revoke", linkId: issued._id as Id<"identityLinks">, generation: Number(issued.generation) });
  f.rows.delete(key.keyId);
  assert.equal((await resultOf(f.call(actions.finish, revoke))).status, "refused");
  assert.equal(f.table("identityLinks")[0]!.revokedAt, undefined);
});

function fixtureHandoff(f: Fixture, userId: Id<"users">, digit: string, createdAt = Date.now()) {
  const grant = { userId, kind: "oauth", clientId: "fixture-client", resource: site + "/mcp", scopes: ["coord:read"] };
  const grantId = f.fake("fixtureGrants", grant);
  f.patch(grantId, { _creationTime: createdAt });
  const handoffId = digit.repeat(64);
  const handoffDocumentId = f.seed("connectHandoffs", { id: handoffId, grantId, userId, clientId: grant.clientId, resource: grant.resource,
    attempt: 1, grantCreatedAt: createdAt, expiresAt: createdAt + 600_000, absoluteExpiresAt: createdAt + 86_400_000, state: "pending" });
  return { grantId, userId, handoffId, handoffDocumentId };
}

function verifiedOrigin(f: Fixture, pilotId: Id<"ownerPilots">, handoff: ReturnType<typeof fixtureHandoff>,
  basis: Doc<"ownerPilotGrantOrigins">["basis"] = { kind: "workflow" }) {
  const { deployment, backendId, projectId } = f.rows.get(pilotId)!;
  return f.seed("ownerPilotGrantOrigins", { pilotId, deployment, backendId, projectId, handoffId: handoff.handoffDocumentId,
    userId: handoff.userId, grantId: handoff.grantId, attempt: 1, revision: 1, basis });
}

test("unmarked fresh grants and old markers cannot establish cleanup origin after suspension", async () => {
  const { f, user, pilot, appoint, reviewAction } = await setup();
  await appoint();
  const issued = await resultOf(f.call(actions.finish, await reviewAction({ action: "issueOwn" })));
  const exact = { linkId: issued.linkId!, generation: issued.generation! };
  await f.call(actions.finish, await reviewAction({ action: "revoke", ...exact }));
  f.patch(exact.linkId, { revokedAt: Date.now() - 10 });
  await f.call(actions.closePilot, { pilotId: pilot, closeOwnership: true });
  const target = fixtureHandoff(f, user, "a");
  const control = fixtureHandoff(f, user, "b");
  const args = { handoffId: target.handoffId, ...exact };
  await assert.rejects(f.call(actions.recordFreshCleanupHandoff, args));
  assert.equal(f.table("ownerPilotHandoffs").length, 0);
  f.seed("ownerPilotHandoffs", { pilotId: pilot, handoffId: target.handoffId, userId: user, grantId: target.grantId });
  await assert.rejects(f.call(actions.cleanUnboundGrant, { pilotId: pilot, handoffId: target.handoffId }));
  assert.equal(f.table("ownerPilotHandoffs")[0]!.cutoffEvidence, undefined);
  assert(f.rows.has(target.grantId));
  assert(f.rows.has(control.grantId));
  const historical = fixtureHandoff(f, user, "c");
  f.seed("ownerPilotHandoffs", { pilotId: pilot, handoffId: historical.handoffId, userId: user,
    grantId: historical.grantId, cleanedAt: 10, cutoffEvidence: "component_revoked" });
  f.rows.delete(historical.grantId);
  assert.deepEqual(await f.call(actions.cleanUnboundGrant, { pilotId: pilot, handoffId: historical.handoffId }),
    { status: "cutoff", cleanedAt: 10, evidence: "component_revoked" });
  assert.equal(f.table("audit").filter(row => row.operation === "ownerLinking.cleanUnboundGrant").length, 0);
});

test("fresh cleanup requires independent exact origin and the same authorization through revoke", async () => {
  const { f, user, teammate, pilot, appoint, reviewAction } = await setup();
  await appoint();
  const issued = await resultOf(f.call(actions.finish, await reviewAction({ action: "issueOwn" })));
  const exact = { linkId: issued.linkId!, generation: issued.generation! };
  await f.call(actions.finish, await reviewAction({ action: "revoke", ...exact }));
  f.patch(exact.linkId, { revokedAt: Date.now() - 10 });
  await f.call(actions.closePilot, { pilotId: pilot, closeOwnership: true });
  const target = fixtureHandoff(f, user, "d");
  const control = fixtureHandoff(f, user, "e");
  const args = { handoffId: target.handoffId, ...exact };
  const clean = { pilotId: pilot, handoffId: target.handoffId };
  const basis = { kind: "freshRevokedLink" as const, ...exact };
  const proof = verifiedOrigin(f, pilot, target, basis);
  const original = structuredClone(f.rows.get(proof)!);
  const mismatches = { pilotId: "wrong", deployment: "wrong", backendId: "wrong", projectId: "wrong", userId: teammate,
    grantId: control.grantId, handoffId: control.handoffDocumentId, attempt: 2, retiredAt: Date.now(),
    basis: { ...basis, generation: exact.generation + 1 } };
  for (const [field, value] of Object.entries(mismatches)) {
    f.patch(proof, { [field]: value });
    await assert.rejects(f.call(actions.recordFreshCleanupHandoff, args), field);
    assert.equal(f.table("ownerPilotHandoffs").length, 0);
    f.rows.set(proof, structuredClone(original));
  }
  const duplicate = verifiedOrigin(f, pilot, target, basis);
  await assert.rejects(f.call(actions.recordFreshCleanupHandoff, args));
  f.rows.delete(duplicate);
  f.currentUser = teammate;
  await assert.rejects(f.call(actions.recordFreshCleanupHandoff, args));
  f.currentUser = user;
  f.patch(pilot, { emergencyReady: false });
  await assert.rejects(f.call(actions.recordFreshCleanupHandoff, args));
  f.patch(pilot, { emergencyReady: true });
  await assert.rejects(f.call(actions.recordFreshCleanupHandoff, { ...args, generation: exact.generation + 1 }));
  assert.deepEqual(await f.call(actions.recordFreshCleanupHandoff, args), { status: "recorded" });
  const mark = structuredClone(f.table("ownerPilotHandoffs")[0]!);
  f.rows.delete(proof);
  const replacement = verifiedOrigin(f, pilot, target, basis);
  await assert.rejects(f.call(actions.recordFreshCleanupHandoff, args));
  await assert.rejects(f.call(actions.cleanUnboundGrant, clean));
  f.rows.delete(replacement);
  f.rows.set(proof, structuredClone(original));
  const duplicateAtCleanup = verifiedOrigin(f, pilot, target, basis);
  await assert.rejects(f.call(actions.cleanUnboundGrant, clean));
  f.rows.delete(duplicateAtCleanup);
  f.patch(proof, { basis: { ...basis, kind: "issuedLink" } });
  await assert.rejects(f.call(actions.cleanUnboundGrant, clean));
  f.rows.set(proof, structuredClone(original));
  for (const [field, value] of Object.entries({ ...mismatches, revision: 2 })) {
    f.patch(proof, { [field]: value });
    await assert.rejects(f.call(actions.cleanUnboundGrant, clean), field);
    assert.deepEqual(f.table("ownerPilotHandoffs")[0], mark);
    f.rows.set(proof, structuredClone(original));
  }
  const bound = f.seed("mcpConnections", { grantId: target.grantId });
  await assert.rejects(f.call(actions.cleanUnboundGrant, clean));
  f.rows.delete(bound);
  assert(f.rows.has(target.grantId));
  const receipt = await f.call(actions.cleanUnboundGrant, clean);
  assert.equal((receipt as { evidence?: string }).evidence, "component_revoked");
  f.rows.delete(proof);
  assert.deepEqual(await f.call(actions.cleanUnboundGrant, clean), receipt);
  assert(!f.rows.has(target.grantId));
  assert(f.rows.has(control.grantId));
  assert.equal(f.table("audit").filter(row => row.operation === "ownerLinking.cleanUnboundGrant").length, 1);
});

test("successful teammate proof issues one inactive link while exact unbound-grant cleanup leaves control intact", async () => {
  const { f, pilot, user, teammate, appoint, reviewAction } = await setup();
  await appoint();
  const code = (await resultOf(f.call(actions.finish, await reviewAction({ action: "openEntry" })))).entryCode!;
  const createdAt = Date.now() - 1000;
  const grant = { userId: teammate, kind: "oauth", clientId: "fixture-client", resource: site + "/mcp", scopes: ["coord:read"] };
  const grantId = f.fake("fixtureGrants", grant);
  const controlId = f.fake("fixtureGrants", grant);
  f.patch(grantId, { _creationTime: createdAt });
  const handoffId = "c".repeat(64);
  const handoffRow = f.seed("connectHandoffs", { id: handoffId, attempt: 1, grantId, userId: teammate, clientId: grant.clientId, resource: grant.resource,
    grantCreatedAt: createdAt, expiresAt: createdAt + 600_000, absoluteExpiresAt: createdAt + 86_400_000, state: "pending" });
  f.currentUser = teammate;
  const request = await resultOf(f.call(actions.requestAccess, { code, submissionId: "from_original", handoffId }));
  const second = { code, submissionId: "coalesced", handoffId };
  assert.deepEqual(await f.call(actions.requestAccess, second), request);
  f.currentUser = user;
  const reviewed = await reviewAction({ action: "issueTeammate", requestId: request.requestId!, reference: request.reference! });
  const effect = await resultOf(f.call(actions.finish, reviewed));
  assert.equal(effect.status, "committed");
  assert.equal(f.table("identityLinks")[0]!.userId, teammate);
  assert.equal(f.table("identityLinks")[0]!.active, false);
  assert.equal(f.table("mcpConnections").length, 0);
  await assert.rejects(f.call(activateLink, { linkId: effect.linkId!, generation: effect.generation! }));
  f.patch(handoffRow, { state: "cancelled" });
  const rotated = (await resultOf(f.call(actions.finish, await reviewAction({ action: "openEntry" })))).entryCode!;
  f.currentUser = teammate;
  const replay = await resultOf(f.call(actions.requestAccess, second));
  assert.equal(replay.state, "issued");
  assert.equal(replay.reference, undefined);
  assert.deepEqual(await f.call(actions.requestAccess, { ...second, code: rotated }), { status: "unavailable" });
  assert.deepEqual(await f.call(actions.requestAccess, { ...second, handoffId: undefined }), { status: "unavailable" });
  assert(!JSON.stringify(f.table("ownerRequestSubmissions")).includes(code));
  await assert.rejects(f.call(actions.cleanUnboundGrant, { pilotId: pilot, handoffId: "0".repeat(64) }));
  f.hiddenGrant = grantId;
  await assert.rejects(f.call(actions.cleanUnboundGrant, { pilotId: pilot, handoffId }));
  verifiedOrigin(f, pilot, { grantId, userId: teammate, handoffId, handoffDocumentId: handoffRow },
    { kind: "issuedLink", linkId: effect.linkId!, generation: effect.generation! });
  const cleaned = await f.call(actions.cleanUnboundGrant, { pilotId: pilot, handoffId });
  assert.equal((cleaned as { evidence?: string }).evidence, "component_revoked");
  assert.deepEqual(await f.call(actions.cleanUnboundGrant, { pilotId: pilot, handoffId }), cleaned);
  assert.equal(f.rows.has(grantId), false);
  assert.equal(f.rows.has(controlId), true);
  f.currentUser = teammate;
  await f.call(activateLink, { linkId: effect.linkId!, generation: effect.generation! });
  assert.equal(f.table("identityLinks")[0]!.active, true);
  assert.equal(f.table("mcpConnections").length, 0);
  f.currentUser = user;
  await f.call(actions.finish, await reviewAction({ action: "revoke", linkId: effect.linkId, generation: effect.generation }));
  const fresh = fixtureHandoff(f, teammate, "e");
  const freshLink = { handoffId: fresh.handoffId, linkId: effect.linkId!, generation: effect.generation! };
  f.currentUser = teammate;
  await assert.rejects(f.call(actions.recordFreshCleanupHandoff, freshLink));
  assert.equal(f.table("ownerPilotHandoffs").find(row => row.handoffId === fresh.handoffId), undefined);
  assert.equal(f.rows.has(controlId), true);
  assert.equal(f.table("audit").filter(row => row.operation === "ownerLinking.cleanUnboundGrant").length, 1);
});

test("positively proven prior cleanup survives suspension and sweep while a missing grant stays unconfirmed", async () => {
  const { f, pilot, teammate, appoint, reviewAction } = await setup();
  await appoint();
  const code = (await resultOf(f.call(actions.finish, await reviewAction({ action: "openEntry" })))).entryCode!;
  const target = fixtureHandoff(f, teammate, "1");
  const missingGrant = fixtureHandoff(f, teammate, "2");
  const control = fixtureHandoff(f, teammate, "3");
  f.currentUser = teammate;
  const request = await resultOf(f.call(actions.requestAccess, { code, submissionId: "prior", handoffId: target.handoffId }));
  await f.call(actions.requestAccess, { code, submissionId: "missing_grant", handoffId: missingGrant.handoffId });
  verifiedOrigin(f, pilot, target);
  verifiedOrigin(f, pilot, missingGrant);
  await f.call(actions.closePilot, { pilotId: pilot, closeOwnership: true });
  f.patch(request.requestId!, { purgeAt: Date.now() - 1 });
  for (const row of f.table("ownerRequestSubmissions")) f.patch(String(row._id), { purgeAt: Date.now() - 1 });
  await f.call(actions.sweep, {});
  assert.equal(f.table("ownerLinkRequests").length, 0);
  assert.equal(f.table("ownerRequestSubmissions").length, 0);
  f.rows.delete(missingGrant.grantId);
  assert.deepEqual(await f.call(actions.cleanUnboundGrant, { pilotId: pilot, handoffId: missingGrant.handoffId }), { status: "unconfirmed" });
  assert.equal(f.table("ownerPilotHandoffs").find(row => row.handoffId === missingGrant.handoffId)?.cutoffEvidence, undefined);
  const args = { pilotId: pilot, handoffId: target.handoffId };
  const receipt = await f.call(actions.cleanUnboundGrant, args);
  assert.equal((receipt as { evidence?: string }).evidence, "component_revoked");
  assert.deepEqual(await f.call(actions.cleanUnboundGrant, args), receipt);
  assert(!f.rows.has(target.grantId));
  assert(f.rows.has(control.grantId));
});

test("request aliases still replay expiry and withdrawal after intake closes, then purge with request metadata", async () => {
  const { f, pilot, teammate, appoint, reviewAction } = await setup();
  await appoint();
  const code = (await resultOf(f.call(actions.finish, await reviewAction({ action: "openEntry" })))).entryCode!;
  f.currentUser = teammate;
  const first = await resultOf(f.call(actions.requestAccess, { code, submissionId: "first" }));
  await f.call(actions.requestAccess, { code, submissionId: "alias" });
  const expired = await resultOf(f.call(actions.requestAccess, { code, submissionId: "expired_alias" }));
  assert.equal(expired.requestId, first.requestId);
  f.patch(first.requestId!, { expiresAt: Date.now() - 1 });
  const fresh = await resultOf(f.call(actions.requestAccess, { code, submissionId: "fresh" }));
  await f.call(actions.withdraw, { requestId: fresh.requestId! });
  await f.call(actions.closePilot, { pilotId: pilot, closeOwnership: false });
  assert.equal((await resultOf(f.call(actions.requestAccess, { code, submissionId: "alias" }))).state, "expired");
  assert.equal((await resultOf(f.call(actions.requestAccess, { code, submissionId: "fresh" }))).state, "withdrawn");
  for (const row of [...f.table("ownerLinkRequests"), ...f.table("ownerRequestSubmissions")]) f.patch(String(row._id), { purgeAt: Date.now() - 1 });
  await f.call(actions.sweep, {});
  assert.equal(f.table("ownerRequestSubmissions").length, 0);
  assert.equal(f.table("ownerLinkRequests").length, 0);
  assert(f.table("audit").some(row => row.operation === "ownerLinking.withdraw"));
  assert.deepEqual(await f.call(actions.requestAccess, { code, submissionId: "alias" }), { status: "unavailable" });
});

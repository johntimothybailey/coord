import test from "node:test";
import assert from "node:assert/strict";
import { httpRouter } from "convex/server";
import { registerConnectRoutes, connectHtml } from "../convex/connectPage.js";
import { connectJs } from "../convex/connectAssets.generated.js";
import { startConnect, creationOptions, requestOptions, credentialResponse, scopeDescription, expiryDescription } from "../web/connect.js";

const site = "https://connect-ui.convex.site", backend = "https://connect-ui.convex.cloud";
// Browser API and RPC fixtures only: no authenticator, signed JWT, live account
// or Convex deployment is qualified by these tests.
class Element {
  textContent = ""; open = false; hidden = false; disabled = false; value = ""; className = ""; type = ""; children: Element[] = [];
  parent?: Element;
  onclick?: () => void; onchange?: () => void; onsubmit?: (event: { preventDefault(): void }) => void;
  constructor(readonly tag: string) {}
  append(child: Element) { child.parent?.detach(child); child.parent = this; this.children.push(child); if (this.tag === "select" && !this.value) this.value = child.value; }
  detach(child: Element) { const index = this.children.indexOf(child); if (index >= 0) this.children.splice(index, 1); }
  replaceChildren() { for (const child of this.children) child.parent = undefined; this.children = []; this.value = ""; }
  removeAttribute(name: string) { if (name === "disabled") this.disabled = false; }
}
class Storage {
  items = new Map<string, string>();
  get length() { return this.items.size; }
  key(index: number) { return [...this.items.keys()][index] ?? null; }
  getItem(key: string) { return this.items.get(key) ?? null; }
  setItem(key: string, value: string) { this.items.set(key, value); }
  removeItem(key: string) { this.items.delete(key); }
}
async function until(check: () => boolean) { for (let i = 0; i < 100; i++) { if (check()) return; await new Promise(resolve => setTimeout(resolve, 2)); } assert.fail("Browser fixture did not settle"); }
const content = (element: Element): string => [element.textContent, ...element.children.map(content)].join(" ");
const descend = (element: Element): Element[] => [element, ...element.children.flatMap(descend)];
const control = (element: Element, label: string) => descend(element).find(child => child.tag === "button" && child.textContent === label);
const cards = (element: Element) => element.children.filter(child => child.className === "item");
const selector = (card: Element, key: "connectionId" | "linkId") => String((JSON.parse(descend(card).find(child => child.tag === "pre")!.textContent) as Record<string, unknown>)[key]);
const tokens = { accessToken: "fixture.access.signature", refreshToken: "private-refresh-canary", refreshTokenExpiresAt: Date.now() + 600_000, userId: "public-user" };
type Row = Record<string, unknown>;
type Section = "links" | "connections";
async function browser(query = "", options: { existing?: boolean; nativeNull?: boolean; clipboard?: boolean; authRequest?: string; review?: () => Promise<unknown>; finish?: () => Promise<unknown>; listing?: { links?: Row[][]; connections?: Row[][]; malformed?: Section } } = {}) {
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const install = (name: string, value: unknown) => { saved.set(name, Object.getOwnPropertyDescriptor(globalThis, name)); Object.defineProperty(globalThis, name, { configurable: true, writable: true, value }); };
  const elements = new Map<string, Element>(), all: Element[] = [];
  for (const match of connectHtml.matchAll(/<(\w+)[^>]*\bid="([^"]+)"([^>]*)>/g)) { const element = new Element(match[1]!); element.hidden = match[3]!.includes("hidden"); elements.set(match[2]!, element); all.push(element); }
  const storage = new Storage(), calls: { path: string; args: Record<string, unknown> }[] = [];
  const history: string[] = [], navigation: string[] = [];
  // Page rows always carry an explicit selectability verdict; links classify on it alone.
  const link = { linkId: "link", generation: 1, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 600_000, active: false, selectable: true };
  const connection = { connectionId: "connection", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  let state = "pending", nativeCalls = 0, failPage: Section | null = null, failStatus = false;
  const copied: string[] = [];
  // Each section is an independent list of pages served by connect:linkPage /
  // connect:connectionPage. identity serves no page and no cursor at all.
  const pageOf = (key: Section, cursor: unknown) => {
    const all = options.listing?.[key] ?? [[key === "links" ? link : connection] as Row[]];
    const index = typeof cursor === "string" && cursor ? Number(cursor) : 0;
    const complete = index >= all.length - 1;
    return { rows: all[index] ?? [], complete, nextCursor: complete ? null : String(index + 1) };
  };
  const credential = { id: "public-key-id", rawId: new Uint8Array([1, 2]).buffer, response: { clientDataJSON: new Uint8Array([3]).buffer, attestationObject: new Uint8Array([4]).buffer, authenticatorData: new Uint8Array([5]).buffer, signature: new Uint8Array([6]).buffer, userHandle: null, getTransports: () => ["internal"] } };
  install("window", { isSecureContext: true, addEventListener() {}, removeEventListener() {} });
  install("PublicKeyCredential", class {});
  // Only an opted-in fixture exposes a Clipboard API, so the absent-clipboard path this
  // page must degrade through is the default here.
  install("navigator", { credentials: { create: async () => { nativeCalls++; return options.nativeNull ? null : credential; }, get: async () => { nativeCalls++; return options.nativeNull ? null : credential; } }, ...(options.clipboard ? { clipboard: { writeText: async (value: string) => { copied.push(value); } } } : {}) });
  install("document", { getElementById: (id: string) => elements.get(id), querySelectorAll: () => all.filter(element => element.tag === "button"), createElement: (tag: string) => { const element = new Element(tag); all.push(element); return element; } });
  install("sessionStorage", storage); install("history", { replaceState: (_a: unknown, _b: unknown, value: string) => history.push(value) });
  install("location", { origin: site, pathname: "/connect", search: query, assign: (value: string) => navigation.push(value) });
  install("fetch", async (input: string, init?: RequestInit) => {
    if (input === "/connect/config") return Response.json({ siteOrigin: site, backendUrl: backend });
    assert.ok(String(input).startsWith(backend + "/api/"));
    const payload = JSON.parse(String(init?.body)) as { path: string; args: Record<string, unknown>[] }; const args = payload.args[0]!; calls.push({ path: payload.path, args });
    let value: unknown;
    switch (payload.path) {
      case "authSignin:startSignInWithUsernamePasskey": value = { success: true, step: options.existing ? "authenticate" : "register", options: { challenge: "AQI", rp: { id: "connect-ui.convex.site", name: "Coord" }, rpId: "connect-ui.convex.site", user: { id: "Aw", name: "name", displayName: "name" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }], excludeCredentials: [], allowCredentials: [], userVerification: "required" } }; break;
      case "authSignin:finishSignUpWithUsernamePasskey": case "authSignin:finishSignInWithUsernamePasskey": value = options.finish ? await options.finish() : { status: "complete", tokens }; break;
      case "authCore:refreshSession": value = { kind: "rotated", tokens }; break;
      case "authCore:signOut": value = null; break;
      case "connect:identity": {
        // New contract: no pagination, no cursor, no completion flag and no pageSize
        // argument. A bounded non-failing read of at most 100 rows per list plus a "more"
        // boolean, kept only so a tab on old JavaScript still sees its records. This client
        // reads userId and deliberately ignores both lists.
        assert.deepEqual(args, {}, "identity is called with no arguments");
        const links = (options.listing?.links ?? [[link] as Row[]]).flat();
        const connections = (options.listing?.connections ?? [[connection] as Row[]]).flat();
        const visible = links.filter(row => row.selectable !== false).slice(0, 100).map(({ selectable: _verdict, ...row }) => row);
        value = { userId: "public-user", links: visible, linksMore: links.length > 100, connections: connections.slice(0, 100), connectionsMore: connections.length > 100 };
        break;
      }
      // malformed makes one section's own page query return an unreadable listing. Rendering
      // comes from the page queries now, so this is where a broken section originates.
      case "connect:linkPage": { if (failPage === "links") throw new Error("Synthetic listing failure"); const page = pageOf("links", args.cursor); value = options.listing?.malformed === "links" ? { links: "unavailable", complete: true, nextCursor: null } : { links: page.rows, complete: page.complete, nextCursor: page.nextCursor }; break; }
      case "connect:connectionPage": { if (failPage === "connections") throw new Error("Synthetic listing failure"); const page = pageOf("connections", args.cursor); value = options.listing?.malformed === "connections" ? { connections: "unavailable", complete: true, nextCursor: null } : { connections: page.rows, complete: page.complete, nextCursor: page.nextCursor }; break; }
      case "oauthAuthority:activateLink": link.active = true; value = { active: true }; break;
      // Revocation marks the exact record the caller named, as the backend does, and deletes
      // nothing: a revoked connection stays listed as a tombstone on the next page read.
      case "oauthAuthority:revokeConnection": { if (args.connectionId === connection.connectionId) connection.revoked = true; for (const page of options.listing?.connections ?? []) for (const row of page) if (row.connectionId === args.connectionId) row.revoked = true; value = { revoked: true }; break; }
      // failStatus reproduces the live refusal: currentConnection refuses a revoked row, so
      // connect:status stops returning any state for the handoff bound to it.
      case "connect:status": { if (failStatus) throw new Error("Synthetic refused handoff"); value = { state }; break; }
      case "connect:review": value = options.review ? await options.review() : { state, review: { handoffId: args.handoffId, grantId: "grant", userId: "public-user", clientId: "client", resource: backend.replace(".cloud", ".site") + "/mcp", grantCreatedAt: Date.now() - 1_000, backendId: "backend", projectId: "project", sourceCredentialId: "agent", linkId: "link", generation: 1, scopes: ["coord:read"], absoluteExpiresAt: connection.absoluteExpiresAt }, digest: "d".repeat(64) }; break;
      case "connect:complete": state = "authorized_awaiting_host"; value = { state, projectId: "project", absoluteExpiresAt: connection.absoluteExpiresAt }; break;
      case "connect:cancel": state = "cancelled"; value = { state }; break;
      // authRequest "absent" is the unavailable/expired selector; any other value is the
      // authoritative status this page must report rather than assume.
      case "mcpConsent:getAuthRequest": value = options.authRequest === "absent" ? null : { kind: "redirect", clientId: "client", clientName: "<img src=untrusted> declared client", redirectUri: "http://127.0.0.1:1234/callback", scopes: ["coord:read"], status: options.authRequest ?? "pending" }; break;
      case "mcpConsent:authorize": value = { redirectUrl: "http://127.0.0.1:1234/callback?code=private-code-canary&state=private-state-canary" }; break;
      default: throw new Error("Unexpected fixture RPC " + payload.path);
    }
    return Response.json({ status: "success", value, logLines: [] });
  });
  const get = (id: string) => elements.get(id)!;
  await startConnect();
  const submit = async () => { get("signin-form").onsubmit!({ preventDefault() {} }); await until(() => !get("login").disabled); };
  return { get, calls, storage, navigation, history, all, link, connection, copied, get nativeCalls() { return nativeCalls; }, setState(value: string) { state = value; }, setFailPage(value: Section | null) { failPage = value; }, setFailStatus(value: boolean) { failStatus = value; }, submit, restore() { for (const [name, descriptor] of saved) descriptor ? Object.defineProperty(globalThis, name, descriptor) : Reflect.deleteProperty(globalThis, name); } };
}

test("Connect routes derive public origins, preserve security headers and version fixed assets without changing approval routes", async () => {
  const previous = { site: process.env.CONVEX_SITE_URL, cloud: process.env.CONVEX_CLOUD_URL };
  process.env.CONVEX_SITE_URL = site; process.env.CONVEX_CLOUD_URL = backend;
  try {
    const router = httpRouter(); registerConnectRoutes(router);
    const get = async (path: string, origin = site) => { const route = router.lookup(path, "GET"); assert(route); return (route[0] as unknown as { _handler(ctx: unknown, request: Request): Promise<Response> })._handler({}, new Request(origin + path)); };
    const html = await get("/connect"); assert.equal(html.status, 200); assert.equal(html.headers.get("Cache-Control"), "no-store"); assert.equal(html.headers.get("Referrer-Policy"), "no-referrer"); assert.equal(html.headers.get("X-Frame-Options"), "DENY"); assert.match(html.headers.get("Content-Security-Policy")!, /connect-src 'self' https:\/\/connect-ui.convex.cloud/);
    assert.match(await html.text(), /app.js\?v=[a-f0-9]{64}" integrity="sha256-/);
    assert.deepEqual(await (await get("/connect/config")).json(), { siteOrigin: site, backendUrl: backend });
    assert.equal((await get("/connect", "https://foreign.example")).status, 403);
    assert.match(await (await get("/connect/third-party-notices.txt")).text(), /Apache License/); assert.equal(await (await get("/connect/app.js")).text(), connectJs); assert.equal(router.lookup("/approval", "GET"), null);
    delete process.env.CONVEX_CLOUD_URL; assert.equal((await get("/connect")).status, 503);
  } finally { if (previous.site === undefined) delete process.env.CONVEX_SITE_URL; else process.env.CONVEX_SITE_URL = previous.site; if (previous.cloud === undefined) delete process.env.CONVEX_CLOUD_URL; else process.env.CONVEX_CLOUD_URL = previous.cloud; }
});

test("native WebAuthn conversion uses only the installed method's wire fields", () => {
  assert.deepEqual([...new Uint8Array(creationOptions({ challenge: "AQI", user: { id: "Aw", name: "u", displayName: "u" }, excludeCredentials: [{ id: "BA", type: "public-key" }] }).challenge as Uint8Array<ArrayBuffer>)], [1, 2]);
  assert.equal(requestOptions({ challenge: "AQI", allowCredentials: [{ id: "Aw", type: "public-key" }] }).allowCredentials?.[0]?.type, "public-key");
  const response = credentialResponse({ id: "id", rawId: new Uint8Array([1]).buffer, response: { clientDataJSON: new Uint8Array([2]).buffer, authenticatorData: new Uint8Array([3]).buffer, signature: new Uint8Array([4]).buffer, userHandle: null } } as unknown as PublicKeyCredential, false);
  assert.deepEqual(response, { id: "id", rawId: "AQ", type: "public-key", clientExtensionResults: {}, response: { clientDataJSON: "Ag", authenticatorData: "Aw", signature: "BA" } });
});

test("browser confirms account creation, activates exact own link, reviews binding and distinguishes awaiting host from connected", async () => {
  const f = await browser("?handoff=" + "a".repeat(64) + "&code=must-not-store&state=must-not-store");
  try {
    f.get("username").value = "new-user"; await f.submit();
    assert.match(f.get("status").textContent, /username is new/); assert.equal(f.get("login").textContent, "Create account with passkey"); assert.equal(f.nativeCalls, 0);
    await f.submit(); assert.equal(f.get("user-id").textContent, "public-user"); assert.equal(f.nativeCalls, 1); assert.equal(f.get("account").hidden, false);
    assert.match(content(f.get("links")), /Agent access source agent/); assert.match(content(f.get("links")), /UTC/); assert.match(content(f.get("links")), /Read this project's status, approved rules/);
    assert.equal(f.get("links").children[0]!.children.find(child => child.tag === "details")!.open, false);
    assert.match(content(f.get("connection-list")), /Registered record — current authority is not confirmed/);
    f.get("links").children[0]!.children.find(child => child.tag === "button")!.onclick!(); await until(() => f.link.active && !f.get("refresh").disabled);
    f.get("review").onclick!(); await until(() => !f.get("complete").hidden); assert.match(f.get("binding").textContent, /"projectId": "project"/);
    const readable = content(f.get("binding-summary"));
    assert.match(readable, /Project project/); assert.match(readable, /Backend backend/); assert.match(readable, /Agent access source agent/); assert.match(readable, /UTC/); assert.match(readable, /browser-clock estimate/); assert.match(readable, /Read this project's status, approved rules/);
    assert.equal(f.get("binding-details").hidden, false); assert.equal(f.get("binding-details").open, false);
    for (const field of ["grantId", "userId", "resource", "generation", "digest"]) assert.match(f.get("binding").textContent, new RegExp(field));
    assert.match(f.get("binding-boundary").textContent || connectHtml, /no human approval authority/);
    f.get("complete").onclick!(); await until(() => f.get("status").textContent.includes("awaiting the host")); assert.doesNotMatch(f.get("status").textContent, /^Connected/);
    assert.match(f.get("handoff-note").textContent, /return to your interactive host chat session \(Codex or Claude Code\) and ask "Finish connecting Coord again, then show its current project status\."/);
    assert.deepEqual(f.calls.find(call => call.path === "connect:complete")?.args, { handoffId: "a".repeat(64), linkId: "link", generation: 1, digest: "d".repeat(64) });
    f.setState("connected"); f.get("refresh").onclick!(); await until(() => f.get("status").textContent.startsWith("Connected:"));
    assert.deepEqual(f.history, ["/connect"]); assert(!JSON.stringify([...f.storage.items]).includes("must-not-store"));
    assert(!f.all.some(element => /private-refresh-canary|fixture.access.signature/.test(element.textContent)));
    f.storage.setItem("coord-connect:https://other-backend.convex.cloud:auth:keep", "unrelated-session");
    f.get("signout").onclick!(); await until(() => !f.get("login").disabled); assert.equal(f.storage.length, 1); assert.equal(f.storage.getItem("coord-connect:https://other-backend.convex.cloud:auth:keep"), "unrelated-session"); assert.equal(f.get("account").hidden, true); assert.equal(f.calls.find(call => call.path === "authCore:signOut")?.args.refreshToken, tokens.refreshToken);
  } finally { f.restore(); }
});

test("OAuth labels stay text, denial remains separate and authorization codes never enter DOM/storage", async () => {
  const f = await browser("?request=mcp_req_fixture", { existing: true });
  try {
    f.get("username").value = "existing"; await f.submit(); assert.equal(f.get("login").textContent, "Sign in with passkey"); await f.submit();
    assert.match(f.get("oauth-details").textContent, /<img src=untrusted>/); assert.match(content(f.get("oauth-summary")), /unverified label/); assert.match(content(f.get("oauth-summary")), /Read this project's status, approved rules/); assert.match(content(f.get("oauth-summary")), /pending/); assert.equal(f.get("oauth-exact").open, false); f.get("oauth-deny").onclick!(); await until(() => !f.get("return-client").hidden);
    assert.match(f.get("status").textContent, /denied/); assert.equal(f.calls.find(call => call.path === "mcpConsent:authorize")?.args.approve, false);
    assert(!f.all.some(element => /private-code-canary|private-state-canary/.test(element.textContent))); assert(!JSON.stringify([...f.storage.items]).includes("private-code-canary"));
    f.get("return-client").onclick!(); assert.match(f.navigation[0]!, /code=private-code-canary/);
  } finally { f.restore(); }
});

test("a late sign-in result after cancellation cannot restore local identity or session", async () => {
  let finish!: (value: unknown) => void;
  const f = await browser("", { finish: () => new Promise(resolve => { finish = resolve; }) });
  try {
    f.get("username").value = "cancelled"; await f.submit(); f.get("signin-form").onsubmit!({ preventDefault() {} }); await until(() => typeof finish === "function");
    f.get("abort").onclick!(); finish({ status: "complete", tokens }); await until(() => f.calls.some(call => call.path === "authCore:signOut"));
    assert.equal(f.get("account").hidden, true); assert.equal(f.storage.length, 0); assert.match(f.get("status").textContent, /cancelled locally/);
  } finally { f.restore(); }
});


test("pending cancellation and expired readback never offer project authorization", async () => {
  const f = await browser("?handoff=" + "b".repeat(64));
  try {
    f.get("username").value = "cancel-attempt"; await f.submit(); await f.submit();
    f.get("cancel").onclick!(); await until(() => f.get("status").textContent.includes("cancelled"));
    assert.equal(f.get("review").hidden, true); assert.equal(f.get("complete").hidden, true); assert.equal(f.get("cancel").hidden, true);
    f.setState("expired"); f.get("refresh").onclick!(); await until(() => f.get("status").textContent.includes("expired"));
    assert.equal(f.get("review").hidden, true); assert.equal(f.get("complete").hidden, true);
    assert.equal(f.calls.some(call => call.path === "connect:complete"), false);
  } finally { f.restore(); }
});


test("a null native passkey result reports cancellation and a retry starts a fresh challenge", async () => {
  const f = await browser("", { nativeNull: true });
  try {
    f.get("username").value = "native-cancel"; await f.submit(); await f.submit();
    assert.match(f.get("status").textContent, /Passkey interaction cancelled/);
    assert.equal(f.calls.some(call => call.path.includes(":finishSign")), false); assert.equal(f.storage.length, 0);
    await f.submit(); assert.equal(f.calls.filter(call => call.path === "authSignin:startSignInWithUsernamePasskey").length, 2);
  } finally { f.restore(); }
});


test("a late project review cannot authorize a changed selection", async () => {
  let review!: (value: unknown) => void;
  const f = await browser("?handoff=" + "c".repeat(64), { review: () => new Promise(resolve => { review = resolve; }) });
  try {
    f.get("username").value = "selection-race"; await f.submit(); await f.submit();
    f.get("links").children[0]!.children.find(child => child.tag === "button")!.onclick!(); await until(() => f.link.active && !f.get("refresh").disabled);
    f.get("review").onclick!(); await until(() => typeof review === "function");
    f.get("project-choice").value = "another-selection"; f.get("project-choice").onchange!();
    review({ state: "pending", review: { projectId: "old-project" }, digest: "d".repeat(64) });
    await new Promise(resolve => setTimeout(resolve, 5));
    assert.equal(f.get("complete").hidden, true); assert.equal(f.get("binding-details").hidden, true); assert.equal(f.get("binding-summary").hidden, true);
    assert.match(f.get("handoff-note").textContent, /selection changed/); assert.equal(f.calls.some(call => call.path === "connect:complete"), false);
  } finally { f.restore(); }
});


test("scope and expiry summaries explain permissions without inventing authority or an OAuth request deadline", () => {
  assert.match(scopeDescription("coord:approval-request"), /routing for a human decision; it can never make the decision/);
  assert.match(scopeDescription("coord:propose"), /a proposal approves nothing by itself/);
  // The five permissions Connect no longer offers keep an accurate description and say so.
  assert.match(scopeDescription("coord:run"), /separately admitted, qualified/);
  assert.match(scopeDescription("coord:run"), /Connect does not offer this permission for a new connection/);
  assert.match(scopeDescription("unknown"), /Unrecognized permission/);
  assert.match(expiryDescription(Date.UTC(2026, 10, 18, 5, 0), Date.UTC(2026, 10, 18, 4, 0)), /2026-11-18 05:00:00.000 UTC · about 1 hour 0 minutes remaining/);
  assert.match(expiryDescription(undefined), /Expiry unavailable/);
  assert.equal(connectHtml.includes('<details id="binding-details" open'), false);
  assert.equal(connectHtml.includes('<details id="oauth-exact" open'), false);
});

test("paged listings offer Show more only with a live cursor, append the next page and withhold actions from non-current records", async () => {
  const current = { connectionId: "connection-current", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  const expired = { connectionId: "connection-expired", projectId: "project", absoluteExpiresAt: Date.now() - 1_000, revoked: false, expired: true };
  const revoked = { connectionId: "connection-revoked", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: true, expired: false };
  const active = { linkId: "active-link", generation: 2, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 600_000, active: true, selectable: true };
  const stale = { ...active, linkId: "stale-link", generation: 1, selectable: false };
  const f = await browser("", { listing: { links: [[active], [stale]], connections: [[current], [expired, revoked]] } });
  try {
    f.get("username").value = "paged"; await f.submit(); await f.submit();
    assert(control(f.get("links"), "Show more project links"), "a live link cursor offers Show more");
    assert(control(f.get("connection-list"), "Show more connections"), "a live connection cursor offers Show more");
    assert.equal(cards(f.get("connection-list")).length, 1);
    assert(control(f.get("connection-list"), "Disconnect this exact connection"), "an unrevoked record offers Disconnect");
    control(f.get("connection-list"), "Show more connections")!.onclick!();
    await until(() => cards(f.get("connection-list")).length === 3);
    // The second page appends; no record is replaced and the exhausted cursor drops the control.
    assert.deepEqual(cards(f.get("connection-list")).map(card => selector(card, "connectionId")), [current.connectionId, expired.connectionId, revoked.connectionId]);
    assert.equal(control(f.get("connection-list"), "Show more connections"), undefined);
    // Expiry is Coord's application cap, not grant revocation, so credential cleanup stays
    // offered on the expired record; only the revoked tombstone has nothing left to remove.
    assert.deepEqual(cards(f.get("connection-list")).filter(card => control(card, "Disconnect this exact connection")).map(card => selector(card, "connectionId")), [current.connectionId, expired.connectionId]);
    assert.match(content(f.get("connection-list")), /Coord access expired — this is not the same as the grant being revoked/);
    assert.match(content(f.get("connection-list")), /Revoked record — it was disconnected and its OAuth grant was removed/);
    // A non-selectable link is listed as a card with no Activate button and stays out of the select.
    assert.deepEqual(f.get("project-choice").children.map(option => option.value), ["active-link"]);
    control(f.get("links"), "Show more project links")!.onclick!();
    await until(() => cards(f.get("links")).length === 2);
    const listed = cards(f.get("links"));
    assert.deepEqual(listed.map(card => selector(card, "linkId")), ["active-link", "stale-link"]);
    assert.equal(control(listed[1]!, "Activate this project link"), undefined);
    assert.match(content(listed[1]!), /Not selectable — current authority unavailable/);
    assert.match(content(listed[1]!), /no project permission is implied/);
    assert.deepEqual(f.get("project-choice").children.map(option => option.value), ["active-link"]);
    assert.equal(control(f.get("links"), "Show more project links"), undefined);
  } finally { f.restore(); }
});

test("a failed listing page clears only its own section and offers a reload that re-reads page one", async () => {
  const first = { connectionId: "connection-one", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  const next = { connectionId: "connection-two", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  const f = await browser("", { listing: { connections: [[first], [next]] } });
  try {
    f.get("username").value = "failing"; await f.submit(); await f.submit();
    assert.equal(cards(f.get("connection-list")).length, 1);
    f.setFailPage("connections");
    control(f.get("connection-list"), "Show more connections")!.onclick!();
    await until(() => !!control(f.get("connection-list"), "Reload connections"));
    // The failed section discards its rows and its cursor, and claims nothing.
    assert.equal(cards(f.get("connection-list")).length, 0);
    assert.match(content(f.get("connection-list")), /The connection listing is unavailable or incomplete/);
    assert.match(content(f.get("connection-list")), /listing failure alone neither performs nor undoes a disconnect/);
    assert.equal(control(f.get("connection-list"), "Show more connections"), undefined);
    assert.equal(cards(f.get("links")).length, 1, "the link section is unaffected");
    assert.match(f.get("link-note").textContent, /Activate the exact pending generation/);
    f.setFailPage(null);
    const before = f.calls.length;
    control(f.get("connection-list"), "Reload connections")!.onclick!();
    await until(() => cards(f.get("connection-list")).length === 1);
    assert.deepEqual(f.calls.slice(before).filter(call => call.path === "connect:connectionPage").map(call => call.args), [{}], "recovery re-reads page one with no cursor");
    assert.deepEqual(cards(f.get("connection-list")).map(card => selector(card, "connectionId")), [first.connectionId]);
    assert(control(f.get("connection-list"), "Show more connections"), "the live cursor is offered again");
  } finally { f.restore(); }
});

test("an unreadable link listing leaves connections listed and Disconnect reachable", async () => {
  const f = await browser("", { listing: { malformed: "links" } });
  try {
    f.get("username").value = "degraded"; await f.submit(); await f.submit();
    assert.equal(cards(f.get("links")).length, 0);
    assert.match(f.get("link-note").textContent, /The project link listing is unavailable or incomplete/);
    assert.match(f.get("link-note").textContent, /No project permission is confirmed/);
    assert(control(f.get("links"), "Reload project links"));
    assert.equal(f.get("project-choice").children.length, 0);
    assert.equal(cards(f.get("connection-list")).length, 1);
    assert(control(f.get("connection-list"), "Disconnect this exact connection"), "Disconnect stays reachable when the link listing fails");
  } finally { f.restore(); }
});

test("an unreadable connection listing leaves the project links listed and selectable", async () => {
  // The symmetric case: a malformed connections listing must not disable the links section.
  const f = await browser("", { listing: { malformed: "connections" } });
  try {
    f.get("username").value = "degraded-connections"; await f.submit(); await f.submit();
    assert.equal(cards(f.get("connection-list")).length, 0);
    assert.match(content(f.get("connection-list")), /The connection listing is unavailable or incomplete/);
    assert.match(content(f.get("connection-list")), /listing failure alone neither performs nor undoes a disconnect/);
    assert(control(f.get("connection-list"), "Reload connections"));
    assert.equal(control(f.get("connection-list"), "Show more connections"), undefined);
    assert.equal(cards(f.get("links")).length, 1, "the link section stays rendered");
    assert.match(f.get("link-note").textContent, /Activate the exact pending generation/);
    assert(control(f.get("links"), "Activate this project link"), "the link section stays usable");
  } finally { f.restore(); }
});

// Revocation and the follow-up listing read are independent outcomes, so exactly one of
// three post-disconnect messages is reported. All three confirm the revocation and say the
// record is retained as a tombstone; they differ only in what they claim about the listing,
// and none may name a control this page does not render.
test("a successful disconnect whose reload leaves a live cursor names Show more connections", async () => {
  const target = { connectionId: "connection-page-one", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  const later = { connectionId: "connection-page-two", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  const f = await browser("", { listing: { connections: [[target], [later]] } });
  try {
    f.get("username").value = "disconnecting-paged"; await f.submit(); await f.submit();
    control(f.get("connection-list"), "Disconnect this exact connection")!.onclick!();
    await until(() => /revoked tombstone/.test(f.get("status").textContent));
    const status = f.get("status").textContent;
    assert.match(status, /This connection is now revoked: its next protected operation is refused/);
    assert.match(status, /record is retained as a revoked tombstone and was not deleted/);
    assert.match(status, /The connection listing restarted at page one/);
    // More records exist beyond page one, so the revoked record may not be visible there.
    assert.match(status, /if that revoked record is not shown there, choose Show more connections/);
    assert.doesNotMatch(status, /could not be refreshed/, "the reload succeeded");
    assert.doesNotMatch(status, /complete set of records/, "an unexhausted cursor shows no complete set");
    assert(control(f.get("connection-list"), "Show more connections"), "the named control is actually rendered");
    assert.equal(target.revoked, true);
    assert.match(content(f.get("connection-list")), /Revoked record — it was disconnected and its OAuth grant was removed/);
    assert.equal(control(f.get("connection-list"), "Disconnect this exact connection"), undefined, "a revoked record offers no Disconnect");
  } finally { f.restore(); }
});

test("a successful disconnect whose reload exhausts the listing states the complete set is shown", async () => {
  const f = await browser("");
  try {
    f.get("username").value = "disconnecting-single"; await f.submit(); await f.submit();
    control(f.get("connection-list"), "Disconnect this exact connection")!.onclick!();
    await until(() => /revoked tombstone/.test(f.get("status").textContent));
    const status = f.get("status").textContent;
    assert.match(status, /This connection is now revoked: its next protected operation is refused/);
    assert.match(status, /record is retained as a revoked tombstone and was not deleted/);
    assert.match(status, /restarted at page one and shows the complete set of records, so the revoked record is listed there/);
    // With one page there is no Show more control, so the note must not name one.
    assert.doesNotMatch(status, /Show more connections/);
    assert.doesNotMatch(status, /could not be refreshed/, "the reload succeeded");
    assert.equal(control(f.get("connection-list"), "Show more connections"), undefined);
    assert.equal(f.connection.revoked, true);
    assert.match(content(f.get("connection-list")), /Revoked record — it was disconnected and its OAuth grant was removed/);
    assert.equal(control(f.get("connection-list"), "Disconnect this exact connection"), undefined, "a revoked record offers no Disconnect");
  } finally { f.restore(); }
});

test("a confirmed disconnect whose reload fails reports both outcomes separately and claims no page one", async () => {
  const target = { connectionId: "connection-stale", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  // The page read fails only on the post-disconnect reload: the listing the human is looking
  // at was rendered from a good read, and the revoke itself already succeeded.
  const listing: { connections?: Row[][]; malformed?: Section } = { connections: [[target]] };
  const f = await browser("", { listing });
  try {
    f.get("username").value = "disconnect-stale"; await f.submit(); await f.submit();
    assert.equal(cards(f.get("connection-list")).length, 1);
    listing.malformed = "connections";
    control(f.get("connection-list"), "Disconnect this exact connection")!.onclick!();
    await until(() => /revoked tombstone/.test(f.get("status").textContent));
    const status = f.get("status").textContent;
    assert.match(status, /This connection is now revoked: its next protected operation is refused/);
    assert.match(status, /record is retained as a revoked tombstone and was not deleted/);
    assert.match(status, /Separately, the connection listing could not be refreshed, so this page is not showing current records/);
    assert.match(status, /choose Reload connections to read the first page again/);
    // A read that failed rendered no page one, so the note cannot claim one.
    assert.doesNotMatch(status, /restarted at page one/);
    assert.doesNotMatch(status, /complete set of records/);
    assert.doesNotMatch(status, /Show more connections/);
    assert.equal(target.revoked, true, "the revocation itself was confirmed");
    assert.equal(cards(f.get("connection-list")).length, 0);
    assert(control(f.get("connection-list"), "Reload connections"), "the only named control is rendered");
    assert.equal(control(f.get("connection-list"), "Show more connections"), undefined);
    // The failed section still claims nothing about the disconnect it did not read.
    assert.match(content(f.get("connection-list")), /listing failure alone neither performs nor undoes a disconnect/);
  } finally { f.restore(); }
});

test("an expired unrevoked connection keeps Disconnect for credential cleanup while a revoked one offers none", async () => {
  // absoluteExpiresAt is Coord's application cap: the host's OAuth grant and refresh
  // credentials can outlive it, so the one control that removes them must stay offered.
  const expired = { connectionId: "connection-expired", projectId: "project", absoluteExpiresAt: Date.now() - 1_000, revoked: false, expired: true };
  const revoked = { connectionId: "connection-revoked", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: true, expired: false };
  const f = await browser("", { listing: { connections: [[expired, revoked]] } });
  try {
    f.get("username").value = "expired-unrevoked"; await f.submit(); await f.submit();
    const [expiredCard, revokedCard] = cards(f.get("connection-list")) as [Element, Element];
    assert.deepEqual([expiredCard, revokedCard].map(card => selector(card, "connectionId")), [expired.connectionId, revoked.connectionId]);
    assert.match(content(expiredCard), /Coord access expired — this is not the same as the grant being revoked/);
    assert.match(content(expiredCard), /Coord already refuses this connection/);
    assert.match(content(expiredCard), /may still exist at the authorization server, and Disconnect remains available to remove them/);
    assert(control(expiredCard, "Disconnect this exact connection"), "expiry alone never removes the host grant, so cleanup stays available");
    assert.doesNotMatch(content(expiredCard), /its OAuth grant was removed/, "an expired record makes no removal claim");
    assert.match(content(revokedCard), /Revoked record — it was disconnected and its OAuth grant was removed; Coord refuses it/);
    assert.equal(control(revokedCard, "Disconnect this exact connection"), undefined, "only a revoked record has nothing left to remove");
    assert.doesNotMatch(content(f.get("connection-list")), /nothing left to disconnect/);
    // Disconnecting the expired record is a real revocation, not a no-op.
    control(expiredCard, "Disconnect this exact connection")!.onclick!();
    await until(() => /revoked tombstone/.test(f.get("status").textContent));
    assert.deepEqual(f.calls.filter(call => call.path === "oauthAuthority:revokeConnection").map(call => call.args), [{ connectionId: expired.connectionId }]);
    assert.equal(expired.revoked, true);
    assert.equal(cards(f.get("connection-list")).filter(card => control(card, "Disconnect this exact connection")).length, 0);
  } finally { f.restore(); }
});

test("listed link rows that are not selectable never claim that no project link exists", async () => {
  const unusable = { linkId: "unusable-link", generation: 3, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() - 1_000, expiresAt: Date.now() + 600_000, active: false, selectable: false };
  const listed = await browser("", { listing: { links: [[unusable]] } });
  try {
    listed.get("username").value = "none-selectable"; await listed.submit(); await listed.submit();
    assert.equal(cards(listed.get("links")).length, 1, "the exact record is still listed");
    assert.match(listed.get("link-note").textContent, /listed, but none is currently selectable/);
    assert.doesNotMatch(listed.get("link-note").textContent, /No project link exists/);
    assert.equal(listed.get("project-choice").children.length, 0);
    assert.equal(control(listed.get("links"), "Activate this project link"), undefined);
    assert.equal(control(listed.get("links"), "Show more project links"), undefined);
  } finally { listed.restore(); }
  // "No project link exists" stays reserved for an account with no link row at all.
  const empty = await browser("", { listing: { links: [[]] } });
  try {
    empty.get("username").value = "no-links"; await empty.submit(); await empty.submit();
    assert.equal(cards(empty.get("links")).length, 0);
    assert.match(empty.get("link-note").textContent, /No project link exists/);
  } finally { empty.restore(); }
});

test("the page numbers every Connect step and explains that each username has its own user ID", () => {
  for (const heading of ["1. Sign in", "2. Project access", "3. Authorize host OAuth login", "4. Confirm exact project connection"])
    assert.ok(connectHtml.includes(`<h2>${heading}</h2>`), heading);
  // The superseded unnumbered and misnumbered headings must not survive anywhere.
  assert.equal(connectHtml.includes("<h2>Agent authorization request</h2>"), false);
  assert.equal(connectHtml.includes("<h2>3. Confirm exact project connection</h2>"), false);
  assert.match(connectHtml, /Each username has its own Application user ID/);
  for (const id of ["step-progress", "copy-user-id", "copy-note", "oauth-note"]) assert.match(connectHtml, new RegExp(`id="${id}"`), id);
  // Return to the requesting client stays an explicit button click, never an automatic redirect.
  assert.match(connectHtml, /<button id="return-client" type="button" hidden>Return to the requesting client<\/button>/);
});

test("Copy user ID copies the public identifier and degrades where no clipboard exists", async () => {
  const absent = await browser();
  try {
    absent.get("username").value = "no-clipboard"; await absent.submit(); await absent.submit();
    assert.match(absent.get("step-progress").textContent, /Connect takes four steps/);
    assert.match(absent.get("step-progress").textContent, /No agent request or handoff is open/);
    absent.get("copy-user-id").onclick!(); await until(() => !!absent.get("copy-note").textContent);
    assert.match(absent.get("copy-note").textContent, /did not allow copying/);
    assert.deepEqual(absent.copied, []);
  } finally { absent.restore(); }
  const present = await browser("", { clipboard: true });
  try {
    present.get("username").value = "with-clipboard"; await present.submit(); await present.submit();
    present.get("copy-user-id").onclick!(); await until(() => present.copied.length === 1);
    assert.deepEqual(present.copied, ["public-user"]);
    assert.match(present.get("copy-note").textContent, /public identifier, not a credential/);
    // Only the displayed public ID is ever copied; no session value is reachable from here.
    assert(!present.copied.some(value => /private-refresh-canary|fixture.access.signature/.test(value)));
  } finally { present.restore(); }
});

test("an OAuth decision is restated in #oauth-summary and numbers the login-exit and chat steps", async () => {
  const f = await browser("?request=mcp_req_fixture", { existing: true });
  try {
    f.get("username").value = "approving"; await f.submit(); await f.submit();
    assert.match(f.get("oauth-note").textContent, /only authenticates the requesting host client for Application user ID public-user/);
    assert.match(f.get("oauth-note").textContent, /project link is not active yet/);
    assert.match(f.get("step-progress").textContent, /continue with step 3 below/);
    f.get("oauth-approve").onclick!(); await until(() => !f.get("return-client").hidden);
    // The summary no longer leaves the pre-decision server status on screen.
    assert.match(content(f.get("oauth-summary")), /Request status approved — click Return to the requesting client below/);
    assert.doesNotMatch(content(f.get("oauth-summary")), /Request status pending/);
    const note = f.get("oauth-note").textContent;
    assert.match(note, /\(1\) Choose Return to the requesting client below now/);
    assert.match(note, /codex mcp login or claude mcp login is still blocked/);
    assert.match(note, /exit back to your shell prompt/);
    assert.match(note, /\(2\) Then, at that shell prompt, start an interactive host chat session \(run codex or claude\) and ask "Finish connecting Coord\."/);
    assert.match(note, /Do not type that question into the waiting mcp login command/);
    // No authorization code or state reaches the DOM through the restated decision.
    assert(!f.all.some(element => /private-code-canary|private-state-canary/.test(element.textContent)));
  } finally { f.restore(); }
});

test("an OAuth request for an account with no selectable link warns inline before approval", async () => {
  const f = await browser("?request=mcp_req_fixture", { existing: true, listing: { links: [[]] } });
  try {
    f.get("username").value = "other-account"; await f.submit(); await f.submit();
    const note = f.get("oauth-note").textContent;
    assert.match(note, /Application user ID public-user has no selectable project link/);
    assert.match(note, /an OAuth grant stays bound to the user who approved it/);
    assert.match(f.get("step-progress").textContent, /Section 2 lists no selectable project link for Application user ID public-user/);
    f.get("oauth-deny").onclick!(); await until(() => !f.get("return-client").hidden);
    assert.match(f.get("oauth-note").textContent, /receives that denial, completes its local callback and exits back to your shell prompt/);
  } finally { f.restore(); }
});

test("the pending handoff note names the exact next click for each link availability", async () => {
  const f = await browser("?handoff=" + "d".repeat(64));
  try {
    f.get("username").value = "pending-link"; await f.submit(); await f.submit();
    assert.match(f.get("handoff-note").textContent, /not active yet. Choose Activate this project link in section 2 above/);
    f.get("links").children[0]!.children.find(child => child.tag === "button")!.onclick!(); await until(() => f.link.active && !f.get("refresh").disabled);
    assert.match(f.get("handoff-note").textContent, /Choose your Authorized project below, choose Review exact connection, then choose Authorize this exact project connection/);
    f.get("review").onclick!(); await until(() => !f.get("complete").hidden);
    assert.match(f.get("handoff-note").textContent, /Compare the project, backend, agent access source and absolute deadline, then choose Authorize this exact project connection/);
  } finally { f.restore(); }
  const none = await browser("?handoff=" + "d".repeat(64), { listing: { links: [[]] } });
  try {
    none.get("username").value = "no-link"; await none.submit(); await none.submit();
    const note = none.get("handoff-note").textContent;
    assert.match(note, /Application user ID public-user has no selectable project link, so there is nothing to authorize here yet/);
    assert.match(note, /Install and activate an owner link plan for this exact ID/);
    assert.match(note, /start a fresh host mcp login signed in as that account/);
    assert.equal(none.get("project-choice").children.length, 0);
  } finally { none.restore(); }
});

test("disconnecting this tab's own handoff connection clears the stale Connected note without failing the page", async () => {
  const f = await browser("?handoff=" + "e".repeat(64));
  try {
    f.get("username").value = "self-disconnect"; await f.submit(); await f.submit();
    f.setState("connected"); f.get("refresh").onclick!(); await until(() => f.get("handoff-note").textContent.startsWith("Connected:"));
    // From here connect:status refuses this handoff, exactly as the backend does once
    // currentConnection refuses the revoked row the handoff is bound to.
    f.setFailStatus(true);
    control(f.get("connection-list"), "Disconnect this exact connection")!.onclick!();
    await until(() => /no longer active for Coord/.test(f.get("handoff-note").textContent));
    assert.doesNotMatch(f.get("handoff-note").textContent, /Connected/);
    for (const id of ["review", "project-choice", "cancel", "complete", "binding-summary", "binding-details"]) assert.equal(f.get(id).hidden, true, id);
    // The confirmed disconnect still reports its own outcome, and nothing claims uncertainty.
    assert.match(f.get("status").textContent, /revoked tombstone/);
    assert.doesNotMatch(f.get("status").textContent, /Outcome uncertain/);
    // A later refresh keeps every other section rendered rather than aborting on the refusal.
    const before = f.calls.length;
    f.get("refresh").onclick!();
    await until(() => f.calls.slice(before).some(call => call.path === "connect:connectionPage") && /no longer active for Coord/.test(f.get("status").textContent));
    await until(() => !f.get("refresh").disabled);
    assert.equal(cards(f.get("links")).length, 1, "a refused handoff read never clears the other sections");
    assert.match(f.get("link-note").textContent, /Activate the exact pending generation|choose an active link below/);
    assert.doesNotMatch(f.get("status").textContent, /Outcome uncertain/);
  } finally { f.restore(); }
});

// Guidance in sections 3 and 4 is derived from the link rows rendered so far, so a later
// link-page read must rewrite it. The two directions are asserted separately: a reveal
// that makes a project selectable, and a failure that clears one.
const activeRow = (linkId: string) => ({ linkId, generation: 2, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 600_000, active: true, selectable: true });

test("Show more project links rewrites the open OAuth and handoff notes once a project becomes selectable", async () => {
  const f = await browser("?handoff=" + "1".repeat(64) + "&request=mcp_req_fixture", { existing: true, listing: { links: [[], [activeRow("late-link")]] } });
  try {
    f.get("username").value = "late-link"; await f.submit(); await f.submit();
    assert.match(f.get("handoff-note").textContent, /has no selectable project link, so there is nothing to authorize here yet/);
    assert.match(f.get("handoff-note").textContent, /More project link pages are unread/);
    assert.match(f.get("oauth-note").textContent, /has no selectable project link, so step 4 would have nothing to bind/);
    assert.match(f.get("step-progress").textContent, /Section 2 lists no selectable project link/);
    control(f.get("links"), "Show more project links")!.onclick!();
    await until(() => f.get("project-choice").children.length === 1 && !f.get("refresh").disabled);
    // Every surface is rewritten, and the now-false unread-pages sentence is gone everywhere.
    assert.match(f.get("handoff-note").textContent, /Choose your Authorized project below, choose Review exact connection, then choose Authorize this exact project connection/);
    assert.doesNotMatch(f.get("handoff-note").textContent, /More project link pages are unread|nothing to authorize here yet/);
    assert.match(f.get("step-progress").textContent, /Section 2 lists an active project link for this account/);
    assert.doesNotMatch(f.get("step-progress").textContent, /More project link pages are unread/);
    assert.match(f.get("oauth-note").textContent, /only authenticates the requesting host client/);
    assert.doesNotMatch(f.get("oauth-note").textContent, /Warning/);
    assert.equal(f.get("review").hidden, false); assert.equal(f.get("project-choice").hidden, false);
    assert.equal(control(f.get("links"), "Show more project links"), undefined);
    // The revealed link is the one the page actually offers, so Review really resolves it.
    f.get("review").onclick!(); await until(() => !f.get("complete").hidden);
  } finally { f.restore(); }
});

test("a failed link page withdraws the project controls and never leaves a note naming them", async () => {
  const f = await browser("?handoff=" + "2".repeat(64) + "&request=mcp_req_fixture", { existing: true, listing: { links: [[activeRow("first-link")], [activeRow("second-link")]] } });
  try {
    f.get("username").value = "cleared-links"; await f.submit(); await f.submit();
    assert.match(f.get("handoff-note").textContent, /Choose your Authorized project below/);
    assert.equal(f.get("review").hidden, false);
    f.setFailPage("links");
    control(f.get("links"), "Show more project links")!.onclick!();
    await until(() => !!control(f.get("links"), "Reload project links"));
    // A listing that failed is unread, not empty: nothing claims a link is absent, nothing
    // sends the human to a second account, and no withdrawn control is named.
    assert.match(f.get("handoff-note").textContent, /No project is selectable here while that listing is unread/);
    assert.match(f.get("handoff-note").textContent, /nothing here claims a link is absent/);
    assert.doesNotMatch(f.get("handoff-note").textContent, /Choose your Authorized project|Review exact connection|another username/);
    assert.match(f.get("oauth-note").textContent, /Warning: The project link listing could not be read/);
    assert.doesNotMatch(f.get("oauth-note").textContent, /has no selectable project link/);
    assert.match(f.get("step-progress").textContent, /The project link listing could not be read/);
    assert.doesNotMatch(f.get("step-progress").textContent, /lists no selectable project link/);
    for (const id of ["review", "project-choice", "complete", "binding-summary", "binding-details"]) assert.equal(f.get(id).hidden, true, id);
    assert.equal(f.get("cancel").hidden, false, "cancelling the pending attempt never depended on a link");
    // Recovery re-reads page one and restores exactly what that page supports.
    f.setFailPage(null);
    control(f.get("links"), "Reload project links")!.onclick!();
    await until(() => f.get("project-choice").children.length === 1 && !f.get("refresh").disabled);
    assert.match(f.get("handoff-note").textContent, /Choose your Authorized project below/);
    assert.equal(f.get("review").hidden, false);
  } finally { f.restore(); }
});

test("the step callout describes what each selector's own read reported, not what the URL supplied", async () => {
  const absent = await browser("?request=mcp_req_fixture", { existing: true, authRequest: "absent" });
  try {
    absent.get("username").value = "request-absent"; await absent.submit(); await absent.submit();
    assert.match(absent.get("step-progress").textContent, /unavailable or expired, so step 3 cannot be completed here/);
    assert.doesNotMatch(absent.get("step-progress").textContent, /continue with step 3 below/);
  } finally { absent.restore(); }
  const settled = await browser("?request=mcp_req_fixture", { existing: true, authRequest: "expired" });
  try {
    settled.get("username").value = "request-expired"; await settled.submit(); await settled.submit();
    assert.match(settled.get("step-progress").textContent, /no longer pending — it reports expired — so step 3 cannot be allowed or denied here/);
    assert.doesNotMatch(settled.get("step-progress").textContent, /continue with step 3 below/);
  } finally { settled.restore(); }
  for (const terminal of ["cancelled", "expired"] as const) {
    const f = await browser("?handoff=" + "3".repeat(64), { existing: true });
    try {
      f.setState(terminal);
      f.get("username").value = "handoff-" + terminal; await f.submit(); await f.submit();
      assert.match(f.get("step-progress").textContent, /The project handoff on this page is no longer available, so step 4 cannot be completed with it/, terminal);
      assert.doesNotMatch(f.get("step-progress").textContent, /continue with step 4 below/, terminal);
    } finally { f.restore(); }
  }
  // A still-usable handoff is described by its own state rather than lumped in as open.
  const awaiting = await browser("?handoff=" + "4".repeat(64), { existing: true });
  try {
    awaiting.setState("authorized_awaiting_host");
    awaiting.get("username").value = "handoff-awaiting"; await awaiting.submit(); await awaiting.submit();
    assert.match(awaiting.get("step-progress").textContent, /Step 4 is authorized on this page and is waiting for your host/);
    awaiting.setState("connected"); awaiting.get("refresh").onclick!();
    await until(() => /Step 4 is complete for this handoff/.test(awaiting.get("step-progress").textContent));
  } finally { awaiting.restore(); }
  // A local decision settles the request immediately, without waiting for another read,
  // and its numbered return instructions then survive a later link-page read: once Return
  // to the requesting client is rendered, no listing read may replace that note.
  const decided = await browser("?request=mcp_req_fixture", { existing: true, listing: { links: [[activeRow("decided-first")], [activeRow("decided-second")]] } });
  try {
    decided.get("username").value = "request-decided"; await decided.submit(); await decided.submit();
    assert.match(decided.get("step-progress").textContent, /continue with step 3 below/);
    decided.get("oauth-deny").onclick!(); await until(() => !decided.get("return-client").hidden);
    assert.match(decided.get("step-progress").textContent, /no longer pending — it reports denied/);
    control(decided.get("links"), "Show more project links")!.onclick!();
    await until(() => decided.get("project-choice").children.length === 2 && !decided.get("refresh").disabled);
    assert.match(decided.get("oauth-note").textContent, /receives that denial, completes its local callback and exits back to your shell prompt/);
    assert.doesNotMatch(decided.get("step-progress").textContent, /continue with step 3 below/);
  } finally { decided.restore(); }
});

// A local decision recorded in this tab is an outcome the human already saw confirmed, so a
// later link-page read may add rows but must never rewrite it back to a pre-decision prompt
// or re-render a control that decision retired. The two decisions are asserted separately,
// and the status a server supplies is read inside those sentences, so it is escaped there too.
test("a later link page keeps a reviewed binding and a confirmed authorization instead of retracting either", async () => {
  const handoff = (digit: string) => digit.repeat(64);
  const reviewed = await browser("?handoff=" + handoff("5"), { existing: true, listing: { links: [[activeRow("reviewed-link")], [activeRow("appended-link")]] } });
  try {
    reviewed.get("username").value = "reviewed-then-page"; await reviewed.submit(); await reviewed.submit();
    reviewed.get("review").onclick!(); await until(() => !reviewed.get("complete").hidden);
    const note = reviewed.get("handoff-note").textContent;
    assert.match(note, /This exact connection is displayed below/);
    control(reviewed.get("links"), "Show more project links")!.onclick!();
    await until(() => reviewed.get("project-choice").children.length === 2 && !reviewed.get("refresh").disabled);
    // The appended page adds a row and nothing else: the reviewed binding keeps its note,
    // its exact record and its Authorize button.
    assert.equal(reviewed.get("handoff-note").textContent, note, "an appended link page never replaces a post-review note");
    assert.doesNotMatch(reviewed.get("handoff-note").textContent, /Choose your Authorized project below/);
    for (const id of ["complete", "binding-summary", "binding-boundary", "binding-details", "review", "project-choice"]) assert.equal(reviewed.get(id).hidden, false, id);
    // What survived is still the exact page-one binding, not the row the append introduced.
    reviewed.get("complete").onclick!(); await until(() => reviewed.get("status").textContent.includes("awaiting the host"));
    assert.deepEqual(reviewed.calls.find(call => call.path === "connect:complete")?.args, { handoffId: handoff("5"), linkId: "reviewed-link", generation: 2, digest: "d".repeat(64) });
  } finally { reviewed.restore(); }
  const authorized = await browser("?handoff=" + handoff("6"), { existing: true, listing: { links: [[activeRow("bound-link")], [activeRow("later-link")]] } });
  try {
    authorized.get("username").value = "authorized-then-page"; await authorized.submit(); await authorized.submit();
    authorized.get("review").onclick!(); await until(() => !authorized.get("complete").hidden);
    authorized.get("complete").onclick!(); await until(() => authorized.get("status").textContent.includes("awaiting the host"));
    const note = authorized.get("handoff-note").textContent;
    assert.match(note, /Project authorized; awaiting the host/);
    assert.match(authorized.get("step-progress").textContent, /Step 4 is authorized on this page and is waiting for your host/);
    control(authorized.get("links"), "Show more project links")!.onclick!();
    await until(() => authorized.get("project-choice").children.length === 2 && !authorized.get("refresh").disabled);
    // Nothing here may say the authorization still has to happen, and no control the
    // authorize click retired may come back.
    assert.equal(authorized.get("handoff-note").textContent, note, "an appended link page never retracts a confirmed authorization");
    assert.match(authorized.get("step-progress").textContent, /Step 4 is authorized on this page and is waiting for your host/);
    assert.doesNotMatch(authorized.get("step-progress").textContent, /continue with step 4 below/);
    for (const id of ["review", "project-choice", "complete", "cancel"]) assert.equal(authorized.get(id).hidden, true, id);
  } finally { authorized.restore(); }
  // The authoritative status is still quoted verbatim, so the control and format characters
  // in it are escaped in the sentences that quote it, as they already are in record fields.
  const hostile = await browser("?request=mcp_req_fixture", { existing: true, authRequest: "exp\u0000ir\u200bed" });
  try {
    hostile.get("username").value = "hostile-status"; await hostile.submit(); await hostile.submit();
    assert.match(hostile.get("oauth-note").textContent, /already exp\\u0000ir\\u200bed, so there is nothing to allow or deny here/);
    assert.match(hostile.get("step-progress").textContent, /it reports exp\\u0000ir\\u200bed —/);
    for (const id of ["step-progress", "oauth-note", "oauth-summary", "status"]) assert.doesNotMatch(content(hostile.get(id)), /[\p{Cc}\p{Cf}]/u, id);
  } finally { hostile.restore(); }
});

import test from "node:test";
import assert from "node:assert/strict";
import { httpRouter } from "convex/server";
import { registerConnectRoutes, connectHtml, connectCss } from "../convex/connectPage.js";
import { connectJs } from "../convex/connectAssets.generated.js";
import { startConnect, creationOptions, requestOptions, credentialResponse, scopeDescription, expiryDescription } from "../web/connect.js";

const site = "https://connect-ui.convex.site", backend = "https://connect-ui.convex.cloud";
// Browser API and RPC fixtures only: no authenticator, signed JWT, live account
// or Convex deployment is qualified by these tests.
class Element {
  textContent = ""; open = false; hidden = false; disabled = false; value = ""; className = ""; type = ""; children: Element[] = [];
  attributes = new Map<string, string>();
  parent?: Element;
  onclick?: () => void; onchange?: () => void; onsubmit?: (event: { preventDefault(): void }) => void;
  constructor(readonly tag: string) {}
  append(child: Element) { child.parent?.detach(child); child.parent = this; this.children.push(child); if (this.tag === "select" && !this.value) this.value = child.value; }
  detach(child: Element) { const index = this.children.indexOf(child); if (index >= 0) this.children.splice(index, 1); }
  replaceChildren() { for (const child of this.children) child.parent = undefined; this.children = []; this.value = ""; }
  setAttribute(name: string, value: string) { if (name === "disabled") { this.disabled = true; return; } this.attributes.set(name, value); }
  removeAttribute(name: string) { if (name === "disabled") this.disabled = false; else this.attributes.delete(name); }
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
const content = (element: Element): string => [element.textContent, ...element.children.map(content)].join(" ").replace(/ {2,}/g, " ");
const descend = (element: Element): Element[] => [element, ...element.children.flatMap(descend)];
const control = (element: Element, label: string) => descend(element).find(child => child.tag === "button" && child.textContent === label);
const cards = (element: Element) => element.children.filter(child => child.className.startsWith("record-card"));
const selector = (card: Element, key: "connectionId" | "linkId") => String((JSON.parse(descend(card).find(child => child.tag === "pre")!.textContent) as Record<string, unknown>)[key]);
const badgeOf = (card: Element) => descend(card).filter(child => child.className.startsWith("badge")).map(child => child.textContent);
const tokens = { accessToken: "fixture.access.signature", refreshToken: "private-refresh-canary", refreshTokenExpiresAt: Date.now() + 600_000, userId: "public-user" };
type Row = Record<string, unknown>;
type Section = "links" | "connections";
async function browser(query = "", options: { existing?: boolean; nativeNull?: boolean; clipboard?: boolean; authRequest?: string; userId?: string; review?: () => Promise<unknown>; finish?: () => Promise<unknown>; listing?: { links?: Row[][]; connections?: Row[][]; malformed?: Section } } = {}) {
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const install = (name: string, value: unknown) => { saved.set(name, Object.getOwnPropertyDescriptor(globalThis, name)); Object.defineProperty(globalThis, name, { configurable: true, writable: true, value }); };
  const elements = new Map<string, Element>(), all: Element[] = [], missing: string[] = [];
  for (const match of connectHtml.matchAll(/<(\w+)[^>]*\bid="([^"]+)"([^>]*)>/g)) { const element = new Element(match[1]!); element.hidden = match[3]!.includes("hidden"); elements.set(match[2]!, element); all.push(element); }
  // The scrape above is flat, so static markup nesting is reconstructed from connectHtml
  // itself. Without it, asserting that a badge is "visible" would only read its own hidden
  // flag and would pass while an ancestor is not rendered at all — exactly the case for
  // #secondary-badge, which lives inside the drawer toggle that the tabbed view hides.
  const ancestry = new Map<string, string[]>();
  {
    const open: (string | undefined)[] = [];
    for (const match of connectHtml.matchAll(/<(\/?)([a-z0-9!]+)([^>]*)>/g)) {
      const tag = match[2]!;
      if (["!doctype", "meta", "link", "input", "br", "img", "hr"].includes(tag)) continue;
      if (match[1] === "/") { open.pop(); continue; }
      const id = /\bid="([^"]+)"/.exec(match[3]!)?.[1];
      if (id) ancestry.set(id, open.filter((value): value is string => value !== undefined));
      open.push(id);
    }
  }
  const storage = new Storage(), calls: { path: string; args: Record<string, unknown> }[] = [];
  const history: string[] = [], navigation: string[] = [];
  const userId = options.userId ?? "public-user";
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
  // A lookup for an element this markup does not render is recorded rather than silently
  // returning undefined, so the ID coverage audit can assert the page script never reaches
  // for a control the page does not contain.
  install("document", { getElementById: (id: string) => { const element = elements.get(id); if (!element) missing.push(id); return element; }, querySelectorAll: () => all.filter(element => element.tag === "button"), createElement: (tag: string) => { const element = new Element(tag); all.push(element); return element; } });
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
        value = { userId, links: visible, linksMore: links.length > 100, connections: connections.slice(0, 100), connectionsMore: connections.length > 100 };
        break;
      }
      // malformed makes one section's own page query return an unreadable listing. Rendering
      // comes from the page queries now, so this is where a broken section originates.
      case "connect:linkPage": { if (failPage === "links") throw new Error("Synthetic listing failure"); const page = pageOf("links", args.cursor); value = options.listing?.malformed === "links" ? { links: "unavailable", complete: true, nextCursor: null } : { links: page.rows, complete: page.complete, nextCursor: page.nextCursor }; break; }
      case "connect:connectionPage": { if (failPage === "connections") throw new Error("Synthetic listing failure"); const page = pageOf("connections", args.cursor); value = options.listing?.malformed === "connections" ? { connections: "unavailable", complete: true, nextCursor: null } : { connections: page.rows, complete: page.complete, nextCursor: page.nextCursor }; break; }
      case "oauthAuthority:activateLink": link.active = true; for (const page of options.listing?.links ?? []) for (const row of page) if (row.linkId === args.linkId) row.active = true; value = { active: true }; break;
      // Revocation marks the exact record the caller named, as the backend does, and deletes
      // nothing: a revoked connection stays listed as a tombstone on the next page read.
      case "oauthAuthority:revokeConnection": { if (args.connectionId === connection.connectionId) connection.revoked = true; for (const page of options.listing?.connections ?? []) for (const row of page) if (row.connectionId === args.connectionId) row.revoked = true; value = { revoked: true }; break; }
      // failStatus reproduces the live refusal: currentConnection refuses a revoked row, so
      // connect:status stops returning any state for the handoff bound to it.
      case "connect:status": { if (failStatus) throw new Error("Synthetic refused handoff"); value = { state }; break; }
      case "connect:review": value = options.review ? await options.review() : { state, review: { handoffId: args.handoffId, grantId: "grant", userId, clientId: "client", resource: backend.replace(".cloud", ".site") + "/mcp", grantCreatedAt: Date.now() - 1_000, backendId: "backend", projectId: "project", sourceCredentialId: "agent", linkId: "link", generation: 1, scopes: ["coord:read"], absoluteExpiresAt: connection.absoluteExpiresAt }, digest: "d".repeat(64) }; break;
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
  // Visible means actually rendered: the element's own hidden flag and every ancestor's,
  // following real parents for dynamically created nodes and connectHtml's nesting for the
  // static ones.
  const visible = (target: Element | string): boolean => {
    let node = typeof target === "string" ? get(target) : target;
    for (;;) { if (node.hidden) return false; if (!node.parent) break; node = node.parent; }
    const id = [...elements].find(([, element]) => element === node)?.[0];
    return (ancestry.get(id ?? "") ?? []).every(ancestor => !get(ancestor).hidden);
  };
  await startConnect();
  const submit = async () => { get("signin-form").onsubmit!({ preventDefault() {} }); await until(() => !get("login").disabled); };
  return { get, visible, calls, storage, navigation, history, all, missing, link, connection, copied, get nativeCalls() { return nativeCalls; }, setState(value: string) { state = value; }, setFailPage(value: Section | null) { failPage = value; }, setFailStatus(value: boolean) { failStatus = value; }, submit, restore() { for (const [name, descriptor] of saved) descriptor ? Object.defineProperty(globalThis, name, descriptor) : Reflect.deleteProperty(globalThis, name); } };
}

test("Connect routes derive public origins, preserve security headers and version fixed assets without changing approval routes", async () => {
  const previous = { site: process.env.CONVEX_SITE_URL, cloud: process.env.CONVEX_CLOUD_URL };
  process.env.CONVEX_SITE_URL = site; process.env.CONVEX_CLOUD_URL = backend;
  try {
    const router = httpRouter(); registerConnectRoutes(router);
    const get = async (path: string, origin = site) => { const route = router.lookup(path, "GET"); assert(route); return (route[0] as unknown as { _handler(ctx: unknown, request: Request): Promise<Response> })._handler({}, new Request(origin + path)); };
    const html = await get("/connect"); assert.equal(html.status, 200); assert.equal(html.headers.get("Cache-Control"), "no-store"); assert.equal(html.headers.get("Referrer-Policy"), "no-referrer"); assert.equal(html.headers.get("X-Frame-Options"), "DENY"); assert.equal(html.headers.get("Cross-Origin-Resource-Policy"), "same-origin"); assert.match(html.headers.get("Permissions-Policy")!, /publickey-credentials-get=\(self\)/); assert.match(html.headers.get("Content-Security-Policy")!, /connect-src 'self' https:\/\/connect-ui.convex.cloud/);
    assert.match(await html.text(), /app.js\?v=[a-f0-9]{64}" integrity="sha256-/);
    assert.deepEqual(await (await get("/connect/config")).json(), { siteOrigin: site, backendUrl: backend });
    assert.equal((await get("/connect", "https://foreign.example")).status, 403);
    assert.match(await (await get("/connect/third-party-notices.txt")).text(), /Apache License/); assert.equal(await (await get("/connect/app.js")).text(), connectJs); assert.equal(router.lookup("/approval", "GET"), null);
    delete process.env.CONVEX_CLOUD_URL; assert.equal((await get("/connect")).status, 503);
  } finally { if (previous.site === undefined) delete process.env.CONVEX_SITE_URL; else process.env.CONVEX_SITE_URL = previous.site; if (previous.cloud === undefined) delete process.env.CONVEX_CLOUD_URL; else process.env.CONVEX_CLOUD_URL = previous.cloud; }
});

test("the redesigned page loads nothing external and reaches the DOM only through textContent", () => {
  // A redesign is exactly where a CDN font, icon sprite or markup helper creeps in, so both
  // fixed assets are re-checked for any off-origin reference and any HTML-writing sink.
  for (const [name, source] of [["markup", connectHtml], ["stylesheet", connectCss]] as const) {
    assert.doesNotMatch(source, /https?:\/\//, `${name} loads no external origin`);
    assert.doesNotMatch(source, /url\(/, `${name} fetches no external asset`);
  }
  for (const sink of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "new Function"]) assert.equal(connectJs.includes(sink), false, sink);
  assert.doesNotMatch(connectJs, /\beval\s*\(/);
  assert.doesNotMatch(connectHtml, /<script(?! src="\/connect\/app\.js" defer>)/, "the page carries no inline script");
  assert.doesNotMatch(connectHtml, /\son\w+=/, "the page carries no inline event handler attribute");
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
    await f.submit(); assert.equal(f.get("user-id-full").textContent, "public-user"); assert.equal(f.nativeCalls, 1); assert.equal(f.get("identity").hidden, false);
    assert.match(content(f.get("links")), /Agent access source agent/); assert.match(content(f.get("links")), /UTC/); assert.match(content(f.get("links")), /Read this project's status, approved rules/);
    assert.equal(cards(f.get("links"))[0]!.children.find(child => child.tag === "details")!.open, false);
    assert.match(content(f.get("connection-list")), /Registered record — current authority is not confirmed/);
    control(f.get("links"), "Activate this project link")!.onclick!(); await until(() => f.link.active && !f.get("refresh").disabled);
    f.get("review").onclick!(); await until(() => !f.get("complete").hidden); assert.match(f.get("binding").textContent, /"projectId": "project"/);
    const readable = content(f.get("binding-summary"));
    assert.match(readable, /Project and backend\s+project · backend/); assert.match(readable, /Agent access source agent/); assert.match(readable, /UTC/); assert.match(readable, /browser-clock estimate/);
    assert.match(content(f.get("binding-scopes")), /Read this project's status, approved rules/);
    assert.equal(f.get("binding-details").hidden, false); assert.equal(f.get("binding-details").open, false);
    for (const field of ["grantId", "userId", "resource", "generation", "digest"]) assert.match(f.get("binding").textContent, new RegExp(field));
    assert.match(f.get("binding-boundary").textContent || connectHtml, /no human approval authority/);
    f.get("complete").onclick!(); await until(() => f.get("handoff-note").textContent.includes("awaiting the host"));
    assert.match(f.get("status").textContent, /Not connected until your host binds it/); assert.doesNotMatch(f.get("status").textContent, /^Connected/);
    assert.match(f.get("handoff-note").textContent, /return to your interactive host chat session \(Codex or Claude Code\) and ask "Finish connecting Coord again, then show its current project status\."/);
    assert.deepEqual(f.calls.find(call => call.path === "connect:complete")?.args, { handoffId: "a".repeat(64), linkId: "link", generation: 1, digest: "d".repeat(64) });
    f.setState("connected"); f.get("refresh").onclick!(); await until(() => f.get("status").textContent.startsWith("Connected:"));
    assert.deepEqual(f.history, ["/connect"]); assert(!JSON.stringify([...f.storage.items]).includes("must-not-store"));
    assert(!f.all.some(element => /private-refresh-canary|fixture.access.signature/.test(element.textContent)));
    f.storage.setItem("coord-connect:https://other-backend.convex.cloud:auth:keep", "unrelated-session");
    f.get("signout").onclick!(); await until(() => !f.get("login").disabled); assert.equal(f.storage.length, 1); assert.equal(f.storage.getItem("coord-connect:https://other-backend.convex.cloud:auth:keep"), "unrelated-session"); assert.equal(f.get("identity").hidden, true); assert.equal(f.get("secondary").hidden, true); assert.equal(f.calls.find(call => call.path === "authCore:signOut")?.args.refreshToken, tokens.refreshToken);
  } finally { f.restore(); }
});

test("OAuth labels stay text, denial remains separate and authorization codes never enter DOM/storage", async () => {
  const f = await browser("?request=mcp_req_fixture", { existing: true });
  try {
    f.get("username").value = "existing"; await f.submit(); assert.equal(f.get("login").textContent, "Sign in with passkey"); await f.submit();
    assert.match(f.get("oauth-details").textContent, /<img src=untrusted>/);
    assert.match(content(f.get("oauth-summary")), /<img src=untrusted> declared client/);
    assert.match(content(f.get("oauth-summary")), /Unverified label/);
    assert.match(content(f.get("oauth-scopes")), /Read this project's status, approved rules/);
    assert.match(content(f.get("oauth-summary")), /pending/); assert.equal(f.get("oauth-exact").open, false);
    f.get("oauth-deny").onclick!(); await until(() => !f.get("return-client").hidden);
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
    assert.equal(f.get("identity").hidden, true); assert.equal(f.storage.length, 0); assert.match(f.get("status").textContent, /cancelled locally/);
  } finally { f.restore(); }
});


test("pending cancellation and expired readback never offer project authorization", async () => {
  const f = await browser("?handoff=" + "b".repeat(64));
  try {
    f.get("username").value = "cancel-attempt"; await f.submit(); await f.submit();
    f.get("cancel").onclick!(); await until(() => f.get("handoff-note").textContent.includes("cancelled"));
    for (const id of ["review", "complete", "cancel", "cancel-zone", "project-choice", "project-label", "project-row"]) assert.equal(f.get(id).hidden, true, id);
    f.setState("expired"); f.get("refresh").onclick!(); await until(() => f.get("handoff-note").textContent.includes("expired"));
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
    control(f.get("links"), "Activate this project link")!.onclick!(); await until(() => f.link.active && !f.get("refresh").disabled);
    f.get("review").onclick!(); await until(() => typeof review === "function");
    f.get("project-choice").value = "another-selection"; f.get("project-choice").onchange!();
    review({ state: "pending", review: { projectId: "old-project" }, digest: "d".repeat(64) });
    await new Promise(resolve => setTimeout(resolve, 5));
    assert.equal(f.get("complete").hidden, true); assert.equal(f.get("binding-details").hidden, true); assert.equal(f.get("binding-summary").hidden, true); assert.equal(f.get("binding-scopes").hidden, true);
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
  // Every exact-record expandable ships closed: the compact card never pre-expands raw JSON.
  for (const id of ["binding-details", "oauth-exact", "activate-exact", "user-id-exact"]) assert.doesNotMatch(connectHtml, new RegExp(`<details id="${id}"[^>]*\\bopen\\b`), id);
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
    assert.deepEqual(cards(f.get("connection-list")).map(card => badgeOf(card)[0]), ["Registered", "Coord access expired", "Revoked tombstone"]);
    assert.match(content(f.get("connection-list")), /Coord's application cap has passed, so Coord already refuses this connection/);
    assert.match(content(f.get("connection-list")), /its OAuth grant was removed and Coord refuses it/);
    // A non-selectable link is listed as a card with no Activate button and stays out of the select.
    assert.deepEqual(f.get("project-choice").children.map(option => option.value), ["active-link"]);
    control(f.get("links"), "Show more project links")!.onclick!();
    await until(() => cards(f.get("links")).length === 2);
    const listed = cards(f.get("links"));
    assert.deepEqual(listed.map(card => selector(card, "linkId")), ["active-link", "stale-link"]);
    assert.deepEqual(listed.map(card => badgeOf(card)[0]), ["Active", "Unavailable / superseded"]);
    assert.equal(control(listed[1]!, "Activate this project link"), undefined);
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
    assert.match(content(f.get("connection-list")), /its OAuth grant was removed and Coord refuses it/);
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
    assert.match(content(f.get("connection-list")), /its OAuth grant was removed and Coord refuses it/);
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
    assert.deepEqual(badgeOf(expiredCard), ["Coord access expired"]);
    assert.match(content(expiredCard), /This is not revocation/);
    assert.match(content(expiredCard), /Coord already refuses this connection/);
    assert.match(content(expiredCard), /may still exist at the authorization server, and Disconnect remains available to remove them/);
    assert(control(expiredCard, "Disconnect this exact connection"), "expiry alone never removes the host grant, so cleanup stays available");
    assert.doesNotMatch(content(expiredCard), /its OAuth grant was removed/, "an expired record makes no removal claim");
    assert.deepEqual(badgeOf(revokedCard), ["Revoked tombstone"]);
    assert.match(content(revokedCard), /its OAuth grant was removed and Coord refuses it/);
    assert.match(content(revokedCard), /retained as a revoked tombstone and was not deleted/);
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
    // A row this page refuses to act on never promotes an Activate focus card.
    assert.equal(listed.get("activate-link").hidden, true);
  } finally { listed.restore(); }
  // "No project link exists" stays reserved for an account with no link row at all.
  const empty = await browser("", { listing: { links: [[]] } });
  try {
    empty.get("username").value = "no-links"; await empty.submit(); await empty.submit();
    assert.equal(cards(empty.get("links")).length, 0);
    assert.match(empty.get("link-note").textContent, /No project link exists/);
  } finally { empty.restore(); }
});

test("the page keeps every numbered Connect step that host chat guidance names and orders the workflow above the listings", () => {
  // Host guidance in convex/connect.ts sends people to "section 2" (convex/connect.ts:136-137)
  // and to "section 4" (convex/connect.ts:147) and names the exact control labels below, so
  // every one of those numbered headings must exist literally in this markup.
  assert.ok(connectHtml.includes('<h2 class="card-title">1. Sign in</h2>'));
  assert.ok(connectHtml.includes('<h2 class="panel-title">2. Project links</h2>'));
  assert.ok(connectHtml.includes('<h2 class="card-title">3. Approve agent login request</h2>'));
  assert.ok(connectHtml.includes('<h2 class="card-title">4. Bind project to this agent session</h2>'));
  for (const step of ["Step 1 of 4", "Step 2 of 4", "Step 3 of 4", "Step 4 of 4"]) assert.ok(connectHtml.includes(step), step);
  assert.ok(connectHtml.includes('<h2 class="card-title">Activate your new project link</h2>'));
  for (const label of ["Sign in", "Project link", "Approve client", "Bind project"]) assert.ok(connectHtml.includes(`<span class="step-label">${label}</span>`), label);
  for (const label of ["Activate this project link", "Review exact connection", "Authorize this exact project connection", "Cancel pending connection", "Authorized project", "Existing project connections"]) assert.ok(connectHtml.includes(label), label);
  // Disconnect's exact consequence is stated once, where both the drawer and the tab show it,
  // instead of repeated as a paragraph on every record card.
  assert.match(connectHtml, /Disconnect revokes the selected connection and retains its record as a tombstone; Sign out only ends this browser session/);
  assert.match(connectHtml, /A listed record is never proof of current authority/);
  // The superseded unnumbered and misnumbered headings must not survive anywhere.
  assert.equal(connectHtml.includes("<h2>Agent authorization request</h2>"), false);
  assert.equal(connectHtml.includes("<h2>3. Confirm exact project connection</h2>"), false);
  assert.match(connectHtml, /Each username has its own Application user ID/);
  for (const id of ["step-progress", "step-rail", "copy-user-id", "copy-note", "oauth-note", "identity", "secondary-toggle", "listing-tabs"]) assert.match(connectHtml, new RegExp(`id="${id}"`), id);
  // Return to requesting client stays an explicit button click, never an automatic redirect.
  assert.match(connectHtml, /<button id="return-client" type="button" class="btn btn-primary" hidden>Return to requesting client<\/button>/);
  // Workflow first: identity strip, status and rail precede the focus cards, and both
  // listings come last so an open approval is never pushed below the fold.
  const order = (id: string) => { const index = connectHtml.indexOf(`id="${id}"`); assert.notEqual(index, -1, id); return index; };
  for (const [before, after] of [["identity", "status"], ["status", "step-rail"], ["step-rail", "step-progress"], ["step-progress", "signin"], ["signin", "oauth"], ["oauth", "handoff"], ["handoff", "activate-link"], ["activate-link", "secondary"]] as const) assert.ok(order(before) < order(after), `${before} precedes ${after}`);
});

test("Copy ID copies the exact full identifier and degrades where no clipboard exists", async () => {
  const absent = await browser();
  try {
    absent.get("username").value = "no-clipboard"; await absent.submit(); await absent.submit();
    assert.match(absent.get("step-progress").textContent, /No agent request or handoff is open/);
    assert.equal(absent.get("copy-note").hidden, true, "an empty advisory line reserves no space");
    absent.get("copy-user-id").onclick!(); await until(() => !!absent.get("copy-note").textContent);
    assert.match(absent.get("copy-note").textContent, /did not allow copying/);
    assert.equal(absent.get("copy-note").hidden, false);
    assert.deepEqual(absent.copied, []);
  } finally { absent.restore(); }
  // The strip shows a readable head and tail; Copy ID still copies the exact full value and
  // the full value stays inspectable beside it, so no truncation can be compared by mistake.
  const long = "n1725zcjtab32x7n4z97twcdns8kemrf";
  const present = await browser("", { clipboard: true, userId: long });
  try {
    present.get("username").value = "with-clipboard"; await present.submit(); await present.submit();
    assert.equal(present.get("user-id-full").textContent, long);
    assert.equal(present.get("user-id").textContent, "n1725zcj…8kemrf");
    present.get("copy-user-id").onclick!(); await until(() => present.copied.length === 1);
    assert.deepEqual(present.copied, [long]);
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
    assert.match(f.get("step-progress").textContent, /decide it in step 3 below/);
    assert.equal(f.get("oauth-badge").textContent, "Awaiting your decision");
    assert.match(content(f.get("oauth-summary")), /Project link readiness\s+Project link needs activation/);
    f.get("oauth-approve").onclick!(); await until(() => !f.get("return-client").hidden);
    // The decision replaces the pending buttons in place rather than adding a second row.
    assert.equal(f.get("oauth-approve").hidden, true); assert.equal(f.get("oauth-deny").hidden, true);
    assert.equal(f.get("oauth-badge").textContent, "Approved — return to client");
    // The summary no longer leaves the pre-decision server status on screen.
    assert.match(content(f.get("oauth-summary")), /Request status approved — click Return to requesting client below/);
    assert.doesNotMatch(content(f.get("oauth-summary")), /Request status pending/);
    const note = f.get("oauth-note").textContent;
    assert.match(note, /\(1\) Choose Return to requesting client below now/);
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
    assert.match(note, /Choose Copy ID above to compare this exact Application user ID/);
    assert.match(note, /an OAuth grant stays bound to the user who approved it/);
    assert.match(content(f.get("oauth-summary")), /No selectable project link/);
    assert.match(f.get("step-progress").textContent, /No selectable project link is listed for Application user ID public-user/);
    assert.equal(f.get("step-3-state").textContent, "Awaiting your decision");
    assert.equal(f.get("step-2-state").textContent, "No selectable link");
    f.get("oauth-deny").onclick!(); await until(() => !f.get("return-client").hidden);
    assert.match(f.get("oauth-note").textContent, /receives that denial, completes its local callback and exits back to your shell prompt/);
    assert.equal(f.get("oauth-badge").textContent, "Denied — return to client");
  } finally { f.restore(); }
});

test("the pending handoff note names the exact next click for each link availability", async () => {
  const f = await browser("?handoff=" + "d".repeat(64));
  try {
    f.get("username").value = "pending-link"; await f.submit(); await f.submit();
    assert.match(f.get("handoff-note").textContent, /not active yet. Choose Activate this project link under 2. Project links/);
    control(f.get("links"), "Activate this project link")!.onclick!(); await until(() => f.link.active && !f.get("refresh").disabled);
    assert.match(f.get("handoff-note").textContent, /Choose your Authorized project below, choose Review exact connection, then choose Authorize this exact project connection/);
    f.get("review").onclick!(); await until(() => !f.get("complete").hidden);
    assert.match(f.get("handoff-note").textContent, /Compare the project, backend, agent access source and absolute deadline, then choose Authorize this exact project connection/);
    assert.equal(f.get("handoff-badge").textContent, "Exact binding reviewed — ready to authorize");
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
    for (const id of ["review", "project-choice", "project-label", "project-row", "cancel", "cancel-zone", "complete", "binding-summary", "binding-scopes", "binding-details"]) assert.equal(f.get(id).hidden, true, id);
    assert.equal(f.get("handoff-badge").textContent, "Unavailable");
    // The confirmed disconnect still reports its own outcome, and nothing claims uncertainty.
    assert.match(f.get("status").textContent, /revoked tombstone/);
    assert.doesNotMatch(f.get("status").textContent, /Outcome uncertain/);
    // A later refresh keeps every other section rendered rather than aborting on the refusal.
    const before = f.calls.length;
    f.get("refresh").onclick!();
    await until(() => f.calls.slice(before).some(call => call.path === "connect:connectionPage") && /no longer active for Coord/.test(f.get("handoff-note").textContent));
    await until(() => !f.get("refresh").disabled);
    assert.equal(cards(f.get("links")).length, 1, "a refused handoff read never clears the other sections");
    assert.match(f.get("link-note").textContent, /Activate the exact pending generation|choose an active link below/);
    assert.doesNotMatch(f.get("status").textContent, /Outcome uncertain/);
  } finally { f.restore(); }
});

// A concurrent disconnect of an unrelated connection re-reads this tab's handoff. That read
// must not rewrite a binding the human already reviewed back to the pre-review prompt or
// retract the Authorize button it earned.
test("an unrelated disconnect while a reviewed binding is open keeps that review and its Authorize button", async () => {
  const other = { connectionId: "connection-unrelated", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  const active = { linkId: "bindable-link", generation: 4, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 600_000, active: true, selectable: true };
  const f = await browser("?handoff=" + "f".repeat(64), { existing: true, listing: { links: [[active]], connections: [[other]] } });
  try {
    f.get("username").value = "review-then-unrelated-disconnect"; await f.submit(); await f.submit();
    f.get("review").onclick!(); await until(() => !f.get("complete").hidden);
    const note = f.get("handoff-note").textContent, mark = f.get("handoff-badge").textContent;
    control(f.get("connection-list"), "Disconnect this exact connection")!.onclick!();
    await until(() => /revoked tombstone/.test(f.get("status").textContent));
    await until(() => !f.get("refresh").disabled);
    assert.equal(f.get("handoff-note").textContent, note, "an unrelated disconnect never retracts a post-review note");
    assert.equal(f.get("handoff-badge").textContent, mark);
    for (const id of ["complete", "binding-summary", "binding-scopes", "binding-details", "review", "project-choice"]) assert.equal(f.get(id).hidden, false, id);
    f.get("complete").onclick!(); await until(() => f.get("handoff-note").textContent.includes("awaiting the host"));
    assert.deepEqual(f.calls.find(call => call.path === "connect:complete")?.args, { handoffId: "f".repeat(64), linkId: "bindable-link", generation: 4, digest: "d".repeat(64) });
  } finally { f.restore(); }
});

// Guidance in steps 3 and 4 is derived from the link rows rendered so far, so a later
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
    assert.match(f.get("step-progress").textContent, /No selectable project link is listed/);
    // Both selectors are open at once: step 3 renders above step 4, and the listings stay
    // collapsed below both of them.
    assert.equal(f.get("oauth").hidden, false); assert.equal(f.get("handoff").hidden, false);
    assert.equal(f.get("links-panel").hidden, true); assert.equal(f.get("secondary-toggle").hidden, false);
    f.get("secondary-toggle").onclick!();
    await until(() => !f.get("links-panel").hidden);
    control(f.get("links"), "Show more project links")!.onclick!();
    await until(() => f.get("project-choice").children.length === 1 && !f.get("refresh").disabled);
    // Every surface is rewritten, and the now-false unread-pages sentence is gone everywhere.
    assert.match(f.get("handoff-note").textContent, /Choose your Authorized project below, choose Review exact connection, then choose Authorize this exact project connection/);
    assert.doesNotMatch(f.get("handoff-note").textContent, /More project link pages are unread|nothing to authorize here yet/);
    assert.match(f.get("step-progress").textContent, /An active project link is listed for this account/);
    assert.doesNotMatch(f.get("step-progress").textContent, /More project link pages are unread/);
    assert.equal(f.get("step-2-state").textContent, "Active link ready");
    assert.match(f.get("oauth-note").textContent, /only authenticates the requesting host client/);
    assert.doesNotMatch(f.get("oauth-note").textContent, /Warning/);
    assert.match(content(f.get("oauth-summary")), /Active project link ready/);
    assert.equal(f.get("review").hidden, false); assert.equal(f.get("project-choice").hidden, false); assert.equal(f.get("project-label").hidden, false);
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
    f.get("secondary-toggle").onclick!(); await until(() => !f.get("links-panel").hidden);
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
    for (const id of ["review", "project-choice", "project-label", "project-row", "complete", "binding-summary", "binding-scopes", "binding-details"]) assert.equal(f.get(id).hidden, true, id);
    assert.equal(f.get("cancel").hidden, false, "cancelling the pending attempt never depended on a link");
    // In drawer view the badge's ancestors are rendered, so the failure really is on screen
    // without expanding anything, and the drawer summary reports the listing as unavailable
    // rather than as a zero count it never read.
    assert.equal(f.visible("secondary-badge"), true);
    assert.match(f.get("secondary-badge").textContent, /Project link listing failed to read/);
    assert.match(f.get("secondary-summary").textContent, /Project links \(unavailable\) and existing connections \(1\)/);
    // Recovery re-reads page one and restores exactly what that page supports.
    f.setFailPage(null);
    control(f.get("links"), "Reload project links")!.onclick!();
    await until(() => f.get("project-choice").children.length === 1 && !f.get("refresh").disabled);
    assert.match(f.get("handoff-note").textContent, /Choose your Authorized project below/);
    assert.equal(f.get("review").hidden, false);
    assert.equal(f.get("secondary-badge").hidden, true);
  } finally { f.restore(); }
});

test("the step line and rail describe what each selector's own read reported, not what the URL supplied", async () => {
  const absent = await browser("?request=mcp_req_fixture", { existing: true, authRequest: "absent" });
  try {
    absent.get("username").value = "request-absent"; await absent.submit(); await absent.submit();
    assert.match(absent.get("step-progress").textContent, /unavailable or expired, so step 3 cannot be completed here/);
    assert.doesNotMatch(absent.get("step-progress").textContent, /decide it in step 3 below/);
    assert.equal(absent.get("step-3-state").textContent, "Unavailable or expired");
    assert.equal(absent.get("oauth-badge").textContent, "Unavailable or expired");
    assert.equal(absent.get("oauth-approve").hidden, true); assert.equal(absent.get("oauth-deny").hidden, true);
  } finally { absent.restore(); }
  const settled = await browser("?request=mcp_req_fixture", { existing: true, authRequest: "expired" });
  try {
    settled.get("username").value = "request-expired"; await settled.submit(); await settled.submit();
    assert.match(settled.get("step-progress").textContent, /no longer pending — it reports expired — so step 3 cannot be allowed or denied here/);
    assert.doesNotMatch(settled.get("step-progress").textContent, /decide it in step 3 below/);
    assert.equal(settled.get("step-3-state").textContent, "Reported expired");
  } finally { settled.restore(); }
  for (const terminal of ["cancelled", "expired"] as const) {
    const f = await browser("?handoff=" + "3".repeat(64), { existing: true });
    try {
      f.setState(terminal);
      f.get("username").value = "handoff-" + terminal; await f.submit(); await f.submit();
      assert.match(f.get("step-progress").textContent, /The project handoff on this page is no longer available, so step 4 cannot be completed with it/, terminal);
      assert.doesNotMatch(f.get("step-progress").textContent, /complete it in step 4 below/, terminal);
      assert.equal(f.get("step-4-state").textContent, "Unavailable", terminal);
    } finally { f.restore(); }
  }
  // A still-usable handoff is described by its own state rather than lumped in as open.
  const awaiting = await browser("?handoff=" + "4".repeat(64), { existing: true });
  try {
    awaiting.setState("authorized_awaiting_host");
    awaiting.get("username").value = "handoff-awaiting"; await awaiting.submit(); await awaiting.submit();
    assert.match(awaiting.get("step-progress").textContent, /Step 4 is authorized on this page and is waiting for your host/);
    assert.equal(awaiting.get("step-4-state").textContent, "Awaiting host");
    awaiting.setState("connected"); awaiting.get("refresh").onclick!();
    await until(() => /Step 4 is complete for this handoff/.test(awaiting.get("step-progress").textContent));
    assert.equal(awaiting.get("step-4-state").textContent, "Connected");
  } finally { awaiting.restore(); }
  // A local decision settles the request immediately, without waiting for another read,
  // and its numbered return instructions then survive a later link-page read: once Return
  // to requesting client is rendered, no listing read may replace that note.
  const decided = await browser("?request=mcp_req_fixture", { existing: true, listing: { links: [[activeRow("decided-first")], [activeRow("decided-second")]] } });
  try {
    decided.get("username").value = "request-decided"; await decided.submit(); await decided.submit();
    assert.match(decided.get("step-progress").textContent, /decide it in step 3 below/);
    decided.get("oauth-deny").onclick!(); await until(() => !decided.get("return-client").hidden);
    assert.match(decided.get("step-progress").textContent, /no longer pending — it reports denied/);
    decided.get("secondary-toggle").onclick!(); await until(() => !decided.get("links-panel").hidden);
    control(decided.get("links"), "Show more project links")!.onclick!();
    await until(() => decided.get("project-choice").children.length === 2 && !decided.get("refresh").disabled);
    assert.match(decided.get("oauth-note").textContent, /receives that denial, completes its local callback and exits back to your shell prompt/);
    assert.doesNotMatch(decided.get("step-progress").textContent, /decide it in step 3 below/);
    assert.equal(decided.get("step-3-state").textContent, "Reported denied");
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
    reviewed.get("secondary-toggle").onclick!(); await until(() => !reviewed.get("links-panel").hidden);
    control(reviewed.get("links"), "Show more project links")!.onclick!();
    await until(() => reviewed.get("project-choice").children.length === 2 && !reviewed.get("refresh").disabled);
    // The appended page adds a row and nothing else: the reviewed binding keeps its note,
    // its exact record and its Authorize button.
    assert.equal(reviewed.get("handoff-note").textContent, note, "an appended link page never replaces a post-review note");
    assert.doesNotMatch(reviewed.get("handoff-note").textContent, /Choose your Authorized project below/);
    for (const id of ["complete", "binding-summary", "binding-scopes", "binding-boundary", "binding-details", "review", "project-choice", "project-label"]) assert.equal(reviewed.get(id).hidden, false, id);
    // What survived is still the exact page-one binding, not the row the append introduced.
    reviewed.get("complete").onclick!(); await until(() => reviewed.get("handoff-note").textContent.includes("awaiting the host"));
    assert.deepEqual(reviewed.calls.find(call => call.path === "connect:complete")?.args, { handoffId: handoff("5"), linkId: "reviewed-link", generation: 2, digest: "d".repeat(64) });
  } finally { reviewed.restore(); }
  const authorized = await browser("?handoff=" + handoff("6"), { existing: true, listing: { links: [[activeRow("bound-link")], [activeRow("later-link")]] } });
  try {
    authorized.get("username").value = "authorized-then-page"; await authorized.submit(); await authorized.submit();
    authorized.get("review").onclick!(); await until(() => !authorized.get("complete").hidden);
    authorized.get("complete").onclick!(); await until(() => authorized.get("handoff-note").textContent.includes("awaiting the host"));
    const note = authorized.get("handoff-note").textContent;
    assert.match(note, /Project authorized; awaiting the host/);
    assert.match(authorized.get("step-progress").textContent, /Step 4 is authorized on this page and is waiting for your host/);
    authorized.get("secondary-toggle").onclick!(); await until(() => !authorized.get("links-panel").hidden);
    control(authorized.get("links"), "Show more project links")!.onclick!();
    await until(() => authorized.get("project-choice").children.length === 2 && !authorized.get("refresh").disabled);
    // Nothing here may say the authorization still has to happen, and no control the
    // authorize click retired may come back.
    assert.equal(authorized.get("handoff-note").textContent, note, "an appended link page never retracts a confirmed authorization");
    assert.match(authorized.get("step-progress").textContent, /Step 4 is authorized on this page and is waiting for your host/);
    assert.doesNotMatch(authorized.get("step-progress").textContent, /complete it in step 4 below/);
    assert.equal(authorized.get("handoff-badge").textContent, "Authorized — awaiting host");
    for (const id of ["review", "project-choice", "project-label", "project-row", "complete", "cancel", "cancel-zone"]) assert.equal(authorized.get(id).hidden, true, id);
  } finally { authorized.restore(); }
  // The authoritative status is still quoted verbatim, so the control, format and
  // line/paragraph separator characters in it are escaped in the sentences that quote it,
  // as they already are in record fields and now in every badge.
  const hostile = await browser("?request=mcp_req_fixture", { existing: true, authRequest: "exp\u0000ir\u2028ed" });
  try {
    hostile.get("username").value = "hostile-status"; await hostile.submit(); await hostile.submit();
    assert.match(hostile.get("oauth-note").textContent, /already exp\\u0000ir\\u2028ed, so there is nothing to allow or deny here/);
    assert.match(hostile.get("step-progress").textContent, /it reports exp\\u0000ir\\u2028ed —/);
    assert.equal(hostile.get("oauth-badge").textContent, "Already exp\\u0000ir\\u2028ed");
    assert.equal(hostile.get("step-3-state").textContent, "Reported exp\\u0000ir\\u2028ed");
    for (const id of ["step-progress", "oauth-note", "oauth-summary", "oauth-badge", "step-3-state", "status"]) assert.doesNotMatch(content(hostile.get(id)), /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u, id);
  } finally { hostile.restore(); }
});

test("line and paragraph separators are escaped in sentences and in exact records, which keep real newlines", async () => {
  // U+2028 and U+2029 are not Cc or Cf, and JSON.stringify leaves them literal, so without
  // explicit escaping a hostile label or record value could still break one displayed claim
  // into two lines. Both surfaces are checked: a sentence and a rendered exact record.
  const hostile = { linkId: "sep\u2028link", generation: 7, backendId: "back\u2029end", projectId: "pro\u2028ject", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 600_000, active: false, selectable: true };
  const f = await browser("", { listing: { links: [[hostile]] } });
  try {
    f.get("username").value = "separator-escape"; await f.submit(); await f.submit();
    const card = cards(f.get("links"))[0]!;
    assert.match(content(card), /pro\\u2028ject/);
    assert.match(content(card), /back\\u2029end/);
    assert.doesNotMatch(content(card), /[\p{Zl}\p{Zp}]/u, "no separator survives in a card");
    const exact = descend(card).find(child => child.tag === "pre")!.textContent;
    assert.match(exact, /sep\\u2028link/, "the exact record escapes separators too");
    assert.doesNotMatch(exact, /[\p{Zl}\p{Zp}]/u);
    assert.ok(exact.includes("\n"), "display still renders a record across real newlines");
    // The focus card promoted for this pending generation is escaped by the same rule.
    assert.doesNotMatch(content(f.get("activate-summary")), /[\p{Zl}\p{Zp}]/u);
    assert.match(content(f.get("activate-summary")), /pro\\u2028ject/);
  } finally { f.restore(); }
});

test("with no request or handoff open a usable pending link is promoted to its own focus card", async () => {
  const f = await browser("");
  try {
    f.get("username").value = "pending-focus"; await f.submit(); await f.submit();
    // Nothing else is open, so activation is the one thing this page is asking for.
    assert.equal(f.get("activate-link").hidden, false);
    assert.equal(f.get("oauth").hidden, true); assert.equal(f.get("handoff").hidden, true);
    assert.equal(f.get("step-rail").hidden, false); assert.equal(f.get("step-2-state").textContent, "Needs activation");
    assert.match(content(f.get("activate-summary")), /Project and backend\s+project · backend/);
    assert.match(content(f.get("activate-summary")), /Generation and source\s+generation 1 · agent/);
    assert.match(content(f.get("activate-summary")), /UTC/);
    assert.match(content(f.get("activate-scopes")), /Read this project's status, approved rules/);
    assert.match(f.get("activate-details").textContent, /"linkId": "link"/);
    assert.equal(f.get("activate-exact").open, false);
    // The listings stay one click below it rather than above it.
    assert.equal(f.get("secondary-toggle").hidden, false); assert.equal(f.get("listing-tabs").hidden, true);
    assert.equal(f.get("links-panel").hidden, true); assert.equal(f.get("connections-panel").hidden, true);
    assert.match(f.get("secondary-summary").textContent, /Project links \(1\) and existing connections \(1\)/);
    f.get("activate-link-action").onclick!(); await until(() => f.link.active && !f.get("refresh").disabled);
    assert.deepEqual(f.calls.filter(call => call.path === "oauthAuthority:activateLink").map(call => call.args), [{ linkId: "link", generation: 1 }]);
    // Once activated there is no workflow left, so the page becomes the tabbed management view.
    assert.equal(f.get("activate-link").hidden, true); assert.equal(f.get("step-rail").hidden, true);
    assert.equal(f.get("listing-tabs").hidden, false); assert.equal(f.get("secondary-toggle").hidden, true);
    assert.equal(f.get("connections-panel").hidden, false); assert.equal(f.get("links-panel").hidden, true);
  } finally { f.restore(); }
});

test("with no workflow open the two listings are independent tabs and a failure in one never hides the other", async () => {
  const active = activeRow("tabbed-link");
  const f = await browser("", { listing: { links: [[active]], connections: [[{ connectionId: "tabbed-connection", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false }]] } });
  try {
    f.get("username").value = "tabbed"; await f.submit(); await f.submit();
    assert.equal(f.get("listing-tabs").hidden, false); assert.equal(f.get("secondary-toggle").hidden, true);
    assert.equal(f.get("tab-connections").textContent, "Connections (1)"); assert.equal(f.get("tab-links").textContent, "Project links (1)");
    assert.equal(f.get("tab-connections").className, "tab-btn active"); assert.equal(f.get("tab-links").className, "tab-btn");
    assert.equal(f.get("tab-connections").attributes.get("aria-pressed"), "true"); assert.equal(f.get("tab-links").attributes.get("aria-pressed"), "false");
    assert.equal(f.visible("connections-panel"), true); assert.equal(f.get("links-panel").hidden, true);
    f.get("tab-links").onclick!();
    assert.equal(f.visible("links-panel"), true); assert.equal(f.get("connections-panel").hidden, true);
    assert.equal(f.get("tab-links").className, "tab-btn active");
    // A link listing failure shows its own reload control and never disables the other tab,
    // its records or Disconnect. The failed tab says the listing is unavailable; it must
    // never report an unread listing as an empty one.
    f.setFailPage("links");
    f.get("refresh").onclick!(); await until(() => !!control(f.get("links"), "Reload project links") && !f.get("refresh").disabled);
    assert.equal(cards(f.get("links")).length, 0);
    assert.equal(f.get("tab-links").textContent, "Project links (unavailable)");
    assert.equal(f.get("tab-links").className, "tab-btn active failed");
    assert.match(f.get("secondary-badge").textContent, /Project link listing failed to read/);
    f.get("tab-connections").onclick!();
    assert.equal(f.visible("connections-panel"), true);
    assert.equal(cards(f.get("connection-list")).length, 1, "the other tab is untouched by the failure");
    assert(control(f.get("connection-list"), "Disconnect this exact connection"), "Disconnect stays reachable");
    // Switching away does not launder the failure: the Project links tab still says so.
    assert.equal(f.get("tab-links").textContent, "Project links (unavailable)");
    assert.equal(f.get("tab-links").className, "tab-btn failed");
    f.setFailPage(null);
    f.get("tab-links").onclick!();
    control(f.get("links"), "Reload project links")!.onclick!();
    await until(() => cards(f.get("links")).length === 1);
    assert.equal(f.get("tab-links").textContent, "Project links (1)");
    assert.equal(f.get("tab-links").className, "tab-btn active");
    assert.equal(f.get("secondary-badge").hidden, true);
  } finally { f.restore(); }
});

// The idle tabbed view renders no drawer toggle at all, so #secondary-badge is not on screen
// there however its own hidden flag reads. A link listing that fails while the human is
// reading Connections must therefore report itself on the always-rendered Project links tab,
// and must not pull the active tab away from the Disconnect control they are using.
test("a link listing failure while the Connections tab is active shows on the Project links tab and never steals focus from Disconnect", async () => {
  const f = await browser("", { listing: { links: [[activeRow("quiet-link")]], connections: [[{ connectionId: "kept-connection", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false }]] } });
  try {
    f.get("username").value = "failure-while-reading-connections"; await f.submit(); await f.submit();
    assert.equal(f.get("tab-connections").className, "tab-btn active", "Connections is the tab in use");
    f.setFailPage("links");
    f.get("refresh").onclick!();
    await until(() => f.get("tab-links").textContent === "Project links (unavailable)" && !f.get("refresh").disabled);
    // Reported where it can actually be read, and never as an absence this page never read.
    assert.equal(f.visible("tab-links"), true);
    assert.equal(f.get("tab-links").className, "tab-btn failed");
    assert.doesNotMatch(f.get("tab-links").textContent, /\(0\)/);
    assert.doesNotMatch(f.get("secondary-summary").textContent, /Project links \(0\)/);
    // The drawer badge still carries the text, but it is not rendered in the tabbed view, so
    // it cannot be the only place a failure is announced.
    assert.equal(f.get("secondary-badge").hidden, false, "the drawer badge still holds the failure text");
    assert.equal(f.get("secondary-toggle").hidden, true);
    assert.equal(f.visible("secondary-badge"), false, "and is not on screen while the tabs are showing");
    // Nothing moved the human off Connections, and Disconnect is still rendered and enabled.
    assert.equal(f.get("tab-connections").className, "tab-btn active");
    assert.equal(f.visible("connections-panel"), true);
    assert.equal(f.get("links-panel").hidden, true);
    assert.equal(cards(f.get("connection-list")).length, 1);
    const disconnect = control(f.get("connection-list"), "Disconnect this exact connection");
    assert(disconnect, "Disconnect is still rendered");
    assert.equal(f.visible(disconnect), true, "Disconnect is still on screen");
    assert.equal(disconnect.disabled, false, "Disconnect is still actionable");
    // The failed listing's own reload control is one tab click away and really rendered.
    f.get("tab-links").onclick!();
    const reload = control(f.get("links"), "Reload project links");
    assert(reload && f.visible(reload), "the failed listing offers a visible reload");
    assert.equal(f.get("tab-links").className, "tab-btn active failed");
    // Recovery clears every failure surface at once.
    f.setFailPage(null);
    reload.onclick!();
    await until(() => cards(f.get("links")).length === 1 && !f.get("refresh").disabled);
    assert.equal(f.get("tab-links").textContent, "Project links (1)");
    assert.equal(f.get("tab-links").className, "tab-btn active");
    assert.equal(f.get("secondary-badge").hidden, true);
  } finally { f.restore(); }
});

// The symmetric case: a connection listing failure while Project links is active.
test("a connection listing failure is reported on its own tab without disturbing the project links tab", async () => {
  const f = await browser("", { listing: { links: [[activeRow("intact-link")]] } });
  try {
    f.get("username").value = "connection-listing-failure"; await f.submit(); await f.submit();
    f.get("tab-links").onclick!();
    f.setFailPage("connections");
    f.get("refresh").onclick!();
    await until(() => f.get("tab-connections").textContent === "Connections (unavailable)" && !f.get("refresh").disabled);
    assert.equal(f.get("tab-connections").className, "tab-btn failed");
    assert.equal(f.visible("tab-connections"), true);
    assert.doesNotMatch(f.get("tab-connections").textContent, /\(0\)/);
    assert.equal(f.get("tab-links").className, "tab-btn active", "the healthy tab keeps focus and no failure mark");
    assert.equal(f.get("tab-links").textContent, "Project links (1)");
    assert.equal(cards(f.get("links")).length, 1);
    assert.deepEqual(cards(f.get("links")).map(card => badgeOf(card)[0]), ["Active"], "the healthy listing keeps its exact record and badge");
    f.get("tab-connections").onclick!();
    const reload = control(f.get("connection-list"), "Reload connections");
    assert(reload && f.visible(reload));
  } finally { f.restore(); }
});

test("Cancel pending connection is demoted, separated and warns that it burns this login grant", async () => {
  const f = await browser("?handoff=" + "7".repeat(64), { existing: true, listing: { links: [[activeRow("cancellable-link")]] } });
  try {
    f.get("username").value = "cancel-warning"; await f.submit(); await f.submit();
    // Authorize is the primary action; cancelling sits in its own separated destructive zone.
    assert.ok(connectHtml.includes('<button id="review" type="button" class="btn btn-primary">Review exact connection</button>'));
    assert.ok(connectHtml.includes('<button id="complete" type="button" class="btn btn-primary" hidden>Authorize this exact project connection</button>'));
    assert.ok(connectHtml.includes('<button id="cancel" type="button" class="btn btn-danger-ghost">Cancel pending connection</button>'));
    // The destructive control is the last thing in the card, in its own separated zone,
    // below the primary Authorize action rather than beside it.
    assert.ok(connectHtml.indexOf('id="complete"') < connectHtml.indexOf('id="cancel-zone"'));
    assert.ok(connectHtml.indexOf('id="cancel-zone"') < connectHtml.indexOf('id="cancel"'));
    assert.equal(f.get("cancel-zone").hidden, false);
    // The warning is static markup, so it is present before any read and cannot be dropped.
    const warning = f.get("cancel-warning").textContent || connectHtml;
    assert.match(warning, /permanently closes this host OAuth login grant/);
    assert.match(warning, /the grant is burned, this attempt cannot be revived/);
    assert.match(warning, /fresh host login \(codex mcp login or claude mcp login\) is required to start again/);
    assert.match(warning, /does not disconnect any established connection/);
    f.get("cancel").onclick!(); await until(() => f.get("handoff-note").textContent.includes("cancelled"));
    assert.equal(f.get("cancel-zone").hidden, true);
    assert.equal(f.get("handoff-badge").textContent, "Cancelled");
    assert.equal(f.calls.some(call => call.path === "connect:complete"), false);
  } finally { f.restore(); }
});

test("the Authorized project label is hidden in every state that hides its select", async () => {
  // An orphaned label beside no control reads as a missing dropdown rather than a withdrawn
  // choice, so the label, its row, the select and Review are only ever shown together.
  const paired = (f: { get(id: string): Element }, where: string) => {
    const hidden = f.get("project-choice").hidden;
    for (const id of ["project-row", "project-label", "review"]) assert.equal(f.get(id).hidden, hidden, `${id} tracks the select ${where}`);
  };
  const f = await browser("?handoff=" + "8".repeat(64), { existing: true, listing: { links: [[activeRow("paired-link")]] } });
  try {
    f.get("username").value = "paired-label"; await f.submit(); await f.submit();
    paired(f, "while pending"); assert.equal(f.get("project-choice").hidden, false);
    f.setState("expired"); f.get("refresh").onclick!(); await until(() => f.get("handoff-note").textContent.includes("expired"));
    paired(f, "after a terminal state"); assert.equal(f.get("project-choice").hidden, true);
  } finally { f.restore(); }
  const unread = await browser("?handoff=" + "9".repeat(64), { existing: true, listing: { malformed: "links" } });
  try {
    unread.get("username").value = "paired-unread"; await unread.submit(); await unread.submit();
    paired(unread, "while the link listing is unread"); assert.equal(unread.get("project-choice").hidden, true);
  } finally { unread.restore(); }
  const signedOut = await browser("", { existing: true });
  try {
    signedOut.get("username").value = "paired-signout"; await signedOut.submit(); await signedOut.submit();
    signedOut.get("signout").onclick!(); await until(() => !signedOut.get("login").disabled);
    paired(signedOut, "after sign out");
  } finally { signedOut.restore(); }
});

test("every rendered element ID is reachable from the page script or stylesheet, and the script reaches for no absent element", async () => {
  const ids = [...connectHtml.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]!);
  assert.equal(new Set(ids).size, ids.length, "no duplicate element ID");
  const orphaned = ids.filter(id => !connectJs.includes(`"${id}"`) && !connectJs.includes(`'${id}'`) && !connectCss.includes(`#${id}`));
  assert.deepEqual(orphaned, [], "every rendered ID is used by the script or the stylesheet");
  // The reverse direction: exercise every workflow and assert the script never asked the
  // document for an element this markup does not render.
  const oauth = await browser("?request=mcp_req_fixture&handoff=" + "c".repeat(64), { existing: true, listing: { links: [[activeRow("audited-link")]] } });
  try {
    oauth.get("username").value = "audited"; await oauth.submit(); await oauth.submit();
    oauth.get("oauth-approve").onclick!(); await until(() => !oauth.get("return-client").hidden);
    oauth.get("secondary-toggle").onclick!();
    oauth.get("review").onclick!(); await until(() => !oauth.get("complete").hidden);
    oauth.get("complete").onclick!(); await until(() => oauth.get("handoff-note").textContent.includes("awaiting the host"));
    oauth.get("copy-user-id").onclick!(); await until(() => !!oauth.get("copy-note").textContent);
    oauth.get("tab-links").onclick!(); oauth.get("tab-connections").onclick!();
    oauth.get("signout").onclick!(); await until(() => !oauth.get("login").disabled);
    assert.deepEqual(oauth.missing, [], "no lookup reached for an absent element");
  } finally { oauth.restore(); }
  const pending = await browser("");
  try {
    pending.get("username").value = "audited-pending"; await pending.submit(); await pending.submit();
    pending.get("activate-link-action").onclick!(); await until(() => pending.link.active && !pending.get("refresh").disabled);
    assert.deepEqual(pending.missing, []);
  } finally { pending.restore(); }
});

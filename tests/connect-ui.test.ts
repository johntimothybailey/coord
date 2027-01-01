import test from "node:test";
import assert from "node:assert/strict";
import { httpRouter } from "convex/server";
import { registerConnectRoutes, connectHtml, connectCss, connectFaviconSvg } from "../convex/connectPage.js";
import { connectJs } from "../convex/connectAssets.generated.js";
import { startConnect, creationOptions, requestOptions, credentialResponse, scopeDescription, expiryDescription } from "../web/connect.js";

const site = "https://connect-ui.convex.site", backend = "https://connect-ui.convex.cloud";
// Browser API and RPC fixtures only: no authenticator, signed JWT, live account
// or Convex deployment is qualified by these tests.
class Element {
  textContent = ""; open = false; hidden = false; disabled = false; value = ""; className = ""; type = ""; children: Element[] = [];
  attributes = new Map<string, string>();
  parent?: Element;
  // Only the elements scraped out of connectHtml are in the rendered document to begin with;
  // everything else reaches it by being appended under one of them.
  rooted = false;
  onclick?: () => void; onchange?: () => void; oninput?: () => void; onsubmit?: (event: { preventDefault(): void }) => void;
  constructor(readonly tag: string) {}
  append(child: Element) { child.parent?.detach(child); child.parent = this; this.children.push(child); if (this.tag === "select" && !this.value) this.value = child.value; }
  detach(child: Element) { const index = this.children.indexOf(child); if (index >= 0) this.children.splice(index, 1); }
  remove() { this.parent?.detach(this); this.parent = undefined; }
  // Node.isConnected: true when the root of this node's own tree is in the document. A
  // replaceChildren() on a host therefore disconnects that whole subtree, not just the
  // child it detached, which is exactly what a browser reports and exactly the state a
  // re-rendered record card leaves its outcome line in.
  get isConnected(): boolean { let node: Element = this; while (node.parent) node = node.parent; return node.rooted; }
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
const exact = (card: Element) => descend(card).find(child => child.tag === "pre")!.textContent;
const selector = (card: Element, key: "connectionId" | "linkId") => String((JSON.parse(exact(card)) as Record<string, unknown>)[key]);
const badgeOf = (card: Element) => descend(card).filter(child => child.className.startsWith("badge")).map(child => child.textContent);
const noteOf = (card: Element) => descend(card).find(child => child.className === "record-note")!;
const tokens = { accessToken: "fixture.access.signature", refreshToken: "private-refresh-canary", refreshTokenExpiresAt: Date.now() + 600_000, userId: "public-user" };
type Row = Record<string, unknown>;
type Section = "links" | "connections";
async function browser(query = "", options: { existing?: boolean; nativeNull?: boolean; clipboard?: boolean; authRequest?: string; clientName?: string; userId?: string; review?: (args: Record<string, unknown>) => Promise<unknown>; finish?: () => Promise<unknown>; pilot?: (path: string, args: Row) => unknown; pilotSelection?: () => unknown; restoredHandoff?: string; initialHandoffState?: string; freshGrantRequired?: boolean; storage?: Storage; listing?: { links?: Row[][]; connections?: Row[][]; malformed?: Section } } = {}) {
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const install = (name: string, value: unknown) => { saved.set(name, Object.getOwnPropertyDescriptor(globalThis, name)); Object.defineProperty(globalThis, name, { configurable: true, writable: true, value }); };
  const elements = new Map<string, Element>(), all: Element[] = [], missing: string[] = [];
  for (const match of connectHtml.matchAll(/<(\w+)[^>]*\bid="([^"]+)"([^>]*)>/g)) { const element = new Element(match[1]!); element.hidden = match[3]!.includes("hidden"); element.rooted = true; elements.set(match[2]!, element); all.push(element); }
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
      if (match[3]!.endsWith("/")) continue;
      if (match[1] === "/") { open.pop(); continue; }
      const id = /\bid="([^"]+)"/.exec(match[3]!)?.[1];
      if (id) ancestry.set(id, open.filter((value): value is string => value !== undefined));
      open.push(id);
    }
  }
  const storage = options.storage ?? new Storage(), calls: { path: string; args: Record<string, unknown> }[] = [];
  const history: string[] = [], navigation: string[] = [];
  const userId = options.userId ?? "public-user";
  // Page rows always carry an explicit selectability verdict; links classify on it alone.
  const link = { linkId: "link", generation: 1, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 600_000, active: false, selectable: true };
  const connection = { connectionId: "connection", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  let state = options.initialHandoffState ?? "pending", nativeCalls = 0, failPage: Section | null = null, failStatus = false, failActivate = false, failRequest = false;
  // The native prompt is the only step no fixture can perform, so both of its real-world
  // refusals are armable here: one refusal with an exact DOMException-shaped name (consumed
  // once, so the retry after it reaches the authenticator), and one prompt held open until
  // the page's own AbortController cancels it.
  let nativeFailure: string | null = null, nativeHold = false;
  const copied: string[] = [];
  // Each section is an independent list of pages served by connect:linkPage /
  // connect:connectionPage. identity serves no page and no cursor at all.
  const pageOf = (key: Section, cursor: unknown) => {
    const all = options.listing?.[key] ?? [[key === "links" ? link : connection] as Row[]];
    const index = typeof cursor === "string" && cursor ? Number(cursor) : 0;
    const complete = index >= all.length - 1;
    return { rows: all[index] ?? [], complete, nextCursor: complete ? null : String(index + 1) };
  };
  class FixtureCredential {}
  const credential = Object.assign(new FixtureCredential(), { id: "public-key-id", rawId: new Uint8Array([1, 2]).buffer, response: { clientDataJSON: new Uint8Array([3]).buffer, attestationObject: new Uint8Array([4]).buffer, authenticatorData: new Uint8Array([5]).buffer, signature: new Uint8Array([6]).buffer, userHandle: null, getTransports: () => ["internal"] } });
  install("window", { isSecureContext: true, addEventListener() {}, removeEventListener() {} });
  install("PublicKeyCredential", FixtureCredential);
  // Only an opted-in fixture exposes a Clipboard API, so the absent-clipboard path this
  // page must degrade through is the default here.
  const native = async (request: { signal?: AbortSignal }) => {
    nativeCalls++;
    if (nativeFailure) { const name = nativeFailure; nativeFailure = null; throw Object.assign(new Error(name), { name }); }
    if (nativeHold) return new Promise((_resolve, reject) => { request.signal?.addEventListener("abort", () => reject(Object.assign(new Error("AbortError"), { name: "AbortError" })), { once: true }); });
    return options.nativeNull ? null : credential;
  };
  install("navigator", { credentials: { create: native, get: native }, ...(options.clipboard ? { clipboard: { writeText: async (value: string) => { copied.push(value); } } } : {}) });
  // A lookup for an element this markup does not render is recorded rather than silently
  // returning undefined, so the ID coverage audit can assert the page script never reaches
  // for a control the page does not contain.
  install("document", { getElementById: (id: string) => { const element = elements.get(id); if (!element) missing.push(id); return element; }, querySelectorAll: () => all.filter(element => element.tag === "button"), createElement: (tag: string) => { const element = new Element(tag); all.push(element); return element; } });
  install("sessionStorage", storage); install("history", { replaceState: (_a: unknown, _b: unknown, value: string) => history.push(value) });
  install("location", { origin: site, pathname: "/connect", search: query, assign: (value: string) => navigation.push(value) });
  install("fetch", async (input: string, init?: RequestInit) => {
    if (input === "/connect/config") return Response.json({ siteOrigin: site, backendUrl: backend, ...(options.pilot ? { ownerLinking: true } : {}) });
    assert.ok(String(input).startsWith(backend + "/api/"));
    const payload = JSON.parse(String(init?.body)) as { path: string; args: Record<string, unknown>[] }; const args = payload.args[0]!; calls.push({ path: payload.path, args });
    let value: unknown;
    if (payload.path.startsWith("ownerLinking:") && options.pilot) return Response.json({ status: "success", value: options.pilot(payload.path, args), logLines: [] });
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
      case "oauthAuthority:activateLink": if (failActivate) throw new Error("Synthetic refused activation"); link.active = true; for (const page of options.listing?.links ?? []) for (const row of page) if (row.linkId === args.linkId) row.active = true; value = { active: true }; break;
      // Revocation marks the exact record the caller named, as the backend does, and deletes
      // nothing: a revoked connection stays listed as a tombstone on the next page read.
      case "oauthAuthority:revokeConnection": { if (args.connectionId === connection.connectionId) connection.revoked = true; for (const page of options.listing?.connections ?? []) for (const row of page) if (row.connectionId === args.connectionId) row.revoked = true; value = { revoked: true }; break; }
      // failStatus reproduces the live refusal: currentConnection refuses a revoked row, so
      // connect:status stops returning any state for the handoff bound to it.
      case "connect:status": {
        if (failStatus) throw new Error("Synthetic refused handoff");
        const pilotSelection = state === "pending" ? options.pilotSelection?.() : undefined;
        value = { state, ...(pilotSelection === undefined ? {} : { pilotSelection }),
          ...(state !== "pending" && options.freshGrantRequired ? { freshGrantRequired: true } : {}) };
        break;
      }
      case "connect:review": value = options.review ? await options.review(args) : { state, review: { handoffId: args.handoffId, grantId: "grant", userId, clientId: "client", resource: backend.replace(".cloud", ".site") + "/mcp", grantCreatedAt: Date.now() - 1_000, backendId: "backend", projectId: "project", sourceCredentialId: "agent", linkId: args.linkId, generation: args.generation, scopes: ["coord:read"], absoluteExpiresAt: connection.absoluteExpiresAt }, digest: "d".repeat(64) }; break;
      case "connect:complete": state = "authorized_awaiting_host"; value = { state, projectId: "project", absoluteExpiresAt: connection.absoluteExpiresAt }; break;
      case "connect:cancel": state = "cancelled"; value = { state }; break;
      // authRequest "absent" is the unavailable/expired selector; any other value is the
      // authoritative status this page must report rather than assume.
      case "mcpConsent:getAuthRequest": if (failRequest) throw new Error("Synthetic refused consent read"); value = options.authRequest === "absent" ? null : { kind: "redirect", clientId: "client", clientName: options.clientName ?? "<img src=untrusted> declared client", redirectUri: "http://127.0.0.1:1234/callback", scopes: ["coord:read"], status: options.authRequest ?? "pending" }; break;
      case "mcpConsent:authorize": value = { redirectUrl: "http://127.0.0.1:1234/callback?code=private-code-canary&state=private-state-canary" }; break;
      default: throw new Error("Unexpected fixture RPC " + payload.path);
    }
    return Response.json({ status: "success", value, logLines: [] });
  });
  const get = (id: string) => elements.get(id)!;
  // A real browser dispatches no click at all to a disabled control, and none to one whose
  // section is not rendered, so neither does this. Calling onclick directly is exactly what
  // let a dead or unreachable button pass: every click that models a human reaching for a
  // control goes through here.
  const clickable = (target: Element | string) => {
    const element = typeof target === "string" ? get(target) : target;
    assert.equal(element.disabled, false, `${typeof target === "string" ? target : element.textContent} is disabled, so a browser would deliver no click`);
    assert.equal(visible(element), true, `${typeof target === "string" ? target : element.textContent} is not on screen`);
    return element;
  };
  const click = (target: Element | string) => { clickable(target).onclick!(); };
  // Visible means actually rendered: the element's own hidden flag and every ancestor's,
  // following real parents for dynamically created nodes and connectHtml's nesting for the
  // static ones.
  const visible = (target: Element | string): boolean => {
    let node = typeof target === "string" ? get(target) : target;
    for (;;) { if (node.hidden) return false; if (!node.parent) break; node = node.parent; }
    const id = [...elements].find(([, element]) => element === node)?.[0];
    return (ancestry.get(id ?? "") ?? []).every(ancestor => !get(ancestor).hidden);
  };
  if (options.restoredHandoff) storage.setItem(`coord-connect:${backend}:flow`, JSON.stringify({ handoff: options.restoredHandoff }));
  await startConnect();
  const submit = async () => { get("signin-form").onsubmit!({ preventDefault() {} }); await until(() => !get("login").disabled); };
  // Reaching the signed-in page now costs exactly one click for a username the server reports
  // as existing and two for a brand-new one, so every test that only needs an account signed
  // in says so once here instead of hard-coding a click count it does not care about.
  const signIn = async (username: string) => { get("username").value = username; get("username").oninput!(); await submit(); if (!options.existing) await submit(); };
  return { get, visible, click, clickable, calls, storage, navigation, history, all, missing, link, connection, copied, get nativeCalls() { return nativeCalls; }, setState(value: string) { state = value; }, setFailPage(value: Section | null) { failPage = value; }, setFailStatus(value: boolean) { failStatus = value; }, setFailActivate(value: boolean) { failActivate = value; }, setFailRequest(value: boolean) { failRequest = value; }, failNative(name: string) { nativeFailure = name; }, holdNative(value: boolean) { nativeHold = value; }, submit, signIn, restore() { for (const [name, descriptor] of saved) descriptor ? Object.defineProperty(globalThis, name, descriptor) : Reflect.deleteProperty(globalThis, name); } };
}

test("Connect routes derive public origins, preserve security headers and version fixed assets without changing approval routes", async () => {
  const previous = { site: process.env.CONVEX_SITE_URL, cloud: process.env.CONVEX_CLOUD_URL };
  process.env.CONVEX_SITE_URL = site; process.env.CONVEX_CLOUD_URL = backend;
  try {
    const router = httpRouter(); registerConnectRoutes(router);
    const get = async (path: string, origin = site) => { const route = router.lookup(path, "GET"); assert(route); return (route[0] as unknown as { _handler(ctx: unknown, request: Request): Promise<Response> })._handler({}, new Request(origin + path)); };
    const html = await get("/connect"); assert.equal(html.status, 200); assert.equal(html.headers.get("Cache-Control"), "no-store"); assert.equal(html.headers.get("Referrer-Policy"), "no-referrer"); assert.equal(html.headers.get("X-Frame-Options"), "DENY"); assert.equal(html.headers.get("Cross-Origin-Resource-Policy"), "same-origin"); assert.match(html.headers.get("Permissions-Policy")!, /publickey-credentials-get=\(self\)/); assert.match(html.headers.get("Content-Security-Policy")!, /connect-src 'self' https:\/\/connect-ui.convex.cloud/);
    const markup = await html.text();
    assert.match(markup, /app.js\?v=[a-f0-9]{64}" integrity="sha256-/);
    // Subresource integrity covers stylesheets and scripts only, so the icon link is versioned
    // for cache busting and nothing else: pinning its whole rendered tag is what proves no
    // ignored-and-therefore-misleading integrity claim was attached to it.
    assert.match(/<link rel="icon"[^>]*>/.exec(markup)![0], /^<link rel="icon" type="image\/svg\+xml" href="\/connect\/favicon\.svg\?v=[a-f0-9]{64}">$/);
    // default-src 'none' would block the page's own icon, so exactly one image source is added
    // and it is this origin: no data: URL, no inline allowance and no external host.
    const csp = html.headers.get("Content-Security-Policy")!.split("; ");
    for (const directive of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self'", `connect-src 'self' ${backend}`, "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self'"]) assert.ok(csp.includes(directive), directive);
    assert.doesNotMatch(csp.join("; "), /data:|unsafe-inline|unsafe-eval/);
    // The icon is served by this deployment, from the same origin-checked route table and under
    // the same security headers as every other fixed asset.
    const icon = await get("/connect/favicon.svg");
    assert.equal(icon.status, 200); assert.equal(icon.headers.get("Content-Type"), "image/svg+xml; charset=utf-8");
    assert.equal(icon.headers.get("Cache-Control"), "no-store"); assert.equal(icon.headers.get("X-Content-Type-Options"), "nosniff"); assert.equal(icon.headers.get("Referrer-Policy"), "no-referrer"); assert.equal(icon.headers.get("X-Frame-Options"), "DENY"); assert.equal(icon.headers.get("Cross-Origin-Resource-Policy"), "same-origin");
    assert.equal(await icon.text(), connectFaviconSvg);
    assert.equal((await get("/connect/favicon.svg", "https://foreign.example")).status, 403);
    assert.deepEqual(await (await get("/connect/config")).json(), { siteOrigin: site, backendUrl: backend });
    assert.equal((await get("/connect", "https://foreign.example")).status, 403);
    assert.match(await (await get("/connect/third-party-notices.txt")).text(), /Apache License/); assert.equal(await (await get("/connect/app.js")).text(), connectJs); assert.equal(router.lookup("/approval", "GET"), null);
    delete process.env.CONVEX_CLOUD_URL; assert.equal((await get("/connect")).status, 503);
  } finally { if (previous.site === undefined) delete process.env.CONVEX_SITE_URL; else process.env.CONVEX_SITE_URL = previous.site; if (previous.cloud === undefined) delete process.env.CONVEX_CLOUD_URL; else process.env.CONVEX_CLOUD_URL = previous.cloud; }
});

test("the redesigned page loads nothing external and reaches the DOM only through textContent", () => {
  // A redesign is exactly where a CDN font, icon sprite or markup helper creeps in, so both
  // fixed assets are re-checked for any off-origin reference and any HTML-writing sink.
  for (const [name, source] of [["markup", connectHtml], ["stylesheet", connectCss], ["icon", connectFaviconSvg]] as const) {
    // The inline mark and the icon declare the SVG XML namespace and paint from a same-document
    // gradient reference. A namespace declaration is never resolved and url(#id) names a node in
    // this very document, so both are removed by exact literal and the boundary is re-applied:
    // any real origin, and any url() that could leave the document, still fails here.
    const fetched = source.replaceAll(' xmlns="http://www.w3.org/2000/svg"', "").replace(/url\(#[a-z0-9-]+\)/g, "");
    assert.doesNotMatch(fetched, /https?:\/\//, `${name} loads no external origin`);
    assert.doesNotMatch(fetched, /url\(/, `${name} fetches no external asset`);
  }
  for (const sink of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "new Function"]) assert.equal(connectJs.includes(sink), false, sink);
  assert.doesNotMatch(connectJs, /\beval\s*\(/);
  assert.doesNotMatch(connectHtml, /<script(?! src="\/connect\/app\.js" defer>)/, "the page carries no inline script");
  assert.doesNotMatch(connectHtml, /\son\w+=/, "the page carries no inline event handler attribute");
});

test("the Athena deep-ocean theme is pure first-party CSS with no fetched asset of any kind", () => {
  // The whole aesthetic — ambient mesh glow, 56px grid, frosted glass, gradient hero text,
  // glowing status dots — is built from gradients and shadows, never from a fetched image,
  // font or sprite. The no-url(/no-external-origin assertions above are the hard boundary;
  // these pin the exact mechanism so a future "small tweak" cannot reintroduce a request.
  assert.match(connectCss, /background-color:#040812/);
  for (const glow of ["rgba(6,182,212,.20)", "rgba(14,165,233,.20)", "rgba(59,130,246,.12)"]) assert.ok(connectCss.includes(glow), glow);
  assert.match(connectCss, /background-size:auto,auto,auto,56px 56px,56px 56px/);
  assert.equal((connectCss.match(/radial-gradient\(/g) ?? []).length >= 3, true, "the ambient mesh is three radial gradients");
  // Frosted glass focus card, and the calm slate variant every settled card uses.
  assert.match(connectCss, /\.focus-card\{[^}]*border-radius:22px/);
  assert.match(connectCss, /\.focus-card\{[^}]*background:linear-gradient\(155deg,rgba\(15,23,42,\.78\),rgba\(2,6,23,\.90\)\)/);
  assert.match(connectCss, /\.focus-card\{[^}]*border:1px solid rgba\(34,211,238,\.30\)/);
  assert.match(connectCss, /\.focus-card\{[^}]*backdrop-filter:blur\(24px\) saturate\(150%\)/);
  assert.match(connectCss, /\.focus-card\{[^}]*inset 0 1px 0 rgba\(255,255,255,\.08\)/);
  assert.match(connectCss, /\.focus-card\.calm\{border-color:rgba\(148,163,184,\.20\)/);
  // White-to-cyan gradient hero text and the glowing sky-cyan primary action.
  assert.match(connectCss, /\.hero\{[^}]*background:linear-gradient\(to right,#ffffff 15%,#a5f3fc 65%,#38bdf8 100%\)/);
  assert.match(connectCss, /\.hero\{[^}]*-webkit-background-clip:text/);
  assert.match(connectCss, /\.hero\{[^}]*color:transparent/);
  assert.match(connectCss, /\.btn-primary\{[^}]*background:linear-gradient\(135deg,#0284c7,#0ea5e9\)/);
  assert.match(connectCss, /\.btn-primary\{[^}]*border-color:rgba\(125,211,252,\.45\)/);
  // Every status badge carries its own glowing IoT-style dot, drawn from currentColor.
  assert.match(connectCss, /\.badge::before\{content:"";[^}]*box-shadow:0 0 7px currentColor/);
  for (const tone of [["badge-ok", "#6ee7b7"], ["badge-info", "#67e8f9"], ["badge-warn", "#fcd34d"], ["badge-danger", "#fda4af"], ["badge-muted", "#cbd5e1"]] as const) assert.match(connectCss, new RegExp(`\\.${tone[0]}\\{[^}]*color:${tone[1]}`), tone[0]);
  // A centred 540px stage for the one open decision, widening to 760px for the listings.
  assert.match(connectCss, /#stage\{max-width:540px/);
  assert.match(connectCss, /#stage\.wide\{max-width:760px\}/);
  // Accessibility floor: a visible sky focus ring and a reduced-motion opt-out.
  assert.match(connectCss, /focus-visible[^{]*\{outline:2px solid #38bdf8/);
  assert.match(connectCss, /@media\(prefers-reduced-motion:reduce\)\{\*\{transition:none!important;animation:none!important\}/);
  // Dark-first: the page declares the scheme it is actually drawn for.
  assert.match(connectCss, /color-scheme:dark/);
});

test("native WebAuthn conversion uses only the installed method's wire fields", () => {
  assert.deepEqual([...new Uint8Array(creationOptions({ challenge: "AQI", user: { id: "Aw", name: "u", displayName: "u" }, excludeCredentials: [{ id: "BA", type: "public-key" }] }).challenge as Uint8Array<ArrayBuffer>)], [1, 2]);
  assert.equal(requestOptions({ challenge: "AQI", allowCredentials: [{ id: "Aw", type: "public-key" }] }).allowCredentials?.[0]?.type, "public-key");
  const response = credentialResponse({ id: "id", rawId: new Uint8Array([1]).buffer, response: { clientDataJSON: new Uint8Array([2]).buffer, authenticatorData: new Uint8Array([3]).buffer, signature: new Uint8Array([4]).buffer, userHandle: null } } as unknown as PublicKeyCredential, false);
  assert.deepEqual(response, { id: "id", rawId: "AQ", type: "public-key", clientExtensionResults: {}, response: { clientDataJSON: "Ag", authenticatorData: "Aw", signature: "BA" } });
});

test("browser confirms account creation, activates exact own link, auto-reviews the binding and distinguishes awaiting host from connected", async () => {
  const f = await browser("?handoff=" + "a".repeat(64) + "&code=must-not-store&state=must-not-store");
  try {
    f.get("username").value = "new-user"; await f.submit();
    // The new-account confirmation belongs inside the card holding that decision, not in a
    // banner above it, so the one global status line stays silent and unrendered. It is also
    // a visibly different screen — its own hero and amber badge — so pausing here can never
    // read as the same button pressed twice.
    assert.match(f.get("signin-note").textContent, /username is new/); assert.equal(f.visible("status"), false); assert.equal(f.get("login").textContent, "Create account with passkey"); assert.equal(f.nativeCalls, 0);
    assert.equal(f.get("signin-hero").textContent, "Create a new account");
    assert.equal(f.visible("signin-badge"), true); assert.equal(f.get("signin-badge").textContent, "New username");
    await f.submit(); assert.equal(f.get("user-id-full").textContent, "public-user"); assert.equal(f.nativeCalls, 1); assert.equal(f.get("identity").hidden, false);
    // A completed sign-in leaves step 1 back in its one signed-out shape behind the card.
    assert.equal(f.get("signin-hero").textContent, "Sign in with a passkey"); assert.equal(f.visible("signin-badge"), false); assert.equal(f.get("login").textContent, "Continue with passkey");
    assert.match(content(f.get("links")), /Agent access source agent/); assert.match(content(f.get("links")), /UTC/); assert.match(content(f.get("links")), /Read this project's status, approved rules/);
    assert.equal(cards(f.get("links"))[0]!.children.find(child => child.tag === "details")!.open, false);
    assert.match(content(f.get("connection-list")), /Registered record — current authority is not confirmed/);
    control(f.get("links"), "Activate this project link")!.onclick!(); await until(() => f.link.active && !f.get("refresh").disabled);
    // Step 4 reviews itself: no separate Review click exists, and Authorize appears only once
    // the exact server-derived digest for this exact selection has been populated.
    await until(() => !f.get("complete").hidden); assert.match(f.get("binding").textContent, /"projectId": "project"/);
    const readable = content(f.get("binding-summary"));
    assert.match(readable, /Project and backend\s+project · backend/); assert.match(readable, /Agent access source agent/); assert.match(readable, /UTC/); assert.match(readable, /browser-clock estimate/);
    assert.match(content(f.get("binding-scopes")), /Read this project's status, approved rules/);
    assert.equal(f.get("binding-details").hidden, false); assert.equal(f.get("binding-details").open, false);
    for (const field of ["grantId", "userId", "resource", "generation", "digest"]) assert.match(f.get("binding").textContent, new RegExp(field));
    assert.match(f.get("binding-boundary").textContent || connectHtml, /no human approval authority/);
    // One active link needs no dropdown at all, and the hero plus one meta strip carry it.
    assert.equal(f.visible("project-row"), false); assert.equal(f.visible("project-choice"), false);
    assert.equal(f.get("handoff-hero").textContent, "Connect project");
    assert.match(f.get("handoff-meta").textContent, /Backend backend · Agent agent \(gen 1\) · Access ends in about/);
    f.get("complete").onclick!(); await until(() => f.get("handoff-note").textContent.includes("awaiting the host"));
    assert.equal(f.get("handoff-hero").textContent, "Project authorized — awaiting your host");
    assert.equal(f.visible("status"), false, "the card owns this outcome, so no banner repeats it");
    assert.match(f.get("handoff-note").textContent, /return to your interactive host chat session \(Codex or Claude Code\) and ask "Finish connecting Coord again, then show its current project status\."/);
    assert.deepEqual(f.calls.find(call => call.path === "connect:complete")?.args, { handoffId: "a".repeat(64), linkId: "link", generation: 1, digest: "d".repeat(64) });
    // A settled card carries no empty action bar, so there is no stray divider under it.
    assert.equal(f.visible("handoff-actions"), false);
    f.setState("connected"); f.get("refresh").onclick!(); await until(() => f.get("handoff-note").textContent.startsWith("Connected:"));
    assert.equal(f.get("handoff-hero").textContent, "This exact project connection is bound");
    assert.deepEqual(f.history, ["/connect"]); assert(!JSON.stringify([...f.storage.items]).includes("must-not-store"));
    assert(!f.all.some(element => /private-refresh-canary|fixture.access.signature/.test(element.textContent)));
    f.storage.setItem("coord-connect:https://other-backend.convex.cloud:auth:keep", "unrelated-session");
    f.get("signout").onclick!(); await until(() => !f.get("login").disabled); assert.equal(f.storage.length, 1); assert.equal(f.storage.getItem("coord-connect:https://other-backend.convex.cloud:auth:keep"), "unrelated-session"); assert.equal(f.get("identity").hidden, true); assert.equal(f.get("secondary").hidden, true); assert.equal(f.calls.find(call => call.path === "authCore:signOut")?.args.refreshToken, tokens.refreshToken);
  } finally { f.restore(); }
});

test("OAuth labels stay text, denial remains separate and authorization codes never enter DOM/storage", async () => {
  const f = await browser("?request=mcp_req_fixture", { existing: true });
  try {
    await f.signIn("existing");
    assert.match(f.get("oauth-details").textContent, /<img src=untrusted>/);
    // The declared client label is the hero, beside the amber pill that marks it unverified.
    assert.equal(f.get("oauth-hero").textContent, "Allow <img src=untrusted> declared client?");
    assert.equal(f.visible("oauth-unverified"), true); assert.ok(connectHtml.includes('<span id="oauth-unverified" class="badge badge-warn" hidden>Unverified label</span>'));
    assert.match(content(f.get("oauth-summary")), /<img src=untrusted> declared client/);
    assert.match(content(f.get("oauth-summary")), /Unverified label/);
    assert.match(content(f.get("oauth-scopes")), /Read this project's status, approved rules/);
    assert.match(content(f.get("oauth-summary")), /pending/); assert.equal(f.get("oauth-exact").open, false);
    f.get("oauth-deny").onclick!(); await until(() => !f.get("return-client").hidden);
    assert.equal(f.get("oauth-hero").textContent, "Denied — no project was authorized");
    assert.match(f.get("oauth-next").textContent, /denied/); assert.equal(f.visible("status"), false, "the card owns this outcome");
    assert.equal(f.calls.find(call => call.path === "mcpConsent:authorize")?.args.approve, false);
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
    await f.signIn("cancel-attempt");
    f.get("cancel").onclick!(); await until(() => f.get("handoff-note").textContent.includes("cancelled"));
    for (const id of ["review", "complete", "cancel", "cancel-zone", "project-choice", "project-label", "project-row"]) assert.equal(f.get(id).hidden, true, id);
    // This link stays dead, but only this attempt ended, so the card sends the human back to
    // the host for a new one rather than implying a whole new host login is required.
    assert.match(f.get("handoff-note").textContent, /only this attempt ended: ask your host "Finish connecting Coord\." again for a new link/);
    assert.doesNotMatch(f.get("handoff-note").textContent, /mcp login/);
    f.setState("expired"); f.get("refresh").onclick!(); await until(() => f.get("handoff-note").textContent.includes("expired"));
    assert.equal(f.get("review").hidden, true); assert.equal(f.get("complete").hidden, true);
    assert.match(f.get("handoff-note").textContent, /only this attempt ended: ask your host "Finish connecting Coord\." again for a new link/);
    assert.equal(f.calls.some(call => call.path === "connect:complete"), false);
  } finally { f.restore(); }
});


test("a null native passkey result reports cancellation and a retry starts a fresh challenge", async () => {
  const f = await browser("", { nativeNull: true });
  try {
    await f.signIn("native-cancel");
    assert.match(f.get("status").textContent, /Passkey interaction cancelled/);
    assert.equal(f.calls.some(call => call.path.includes(":finishSign")), false); assert.equal(f.storage.length, 0);
    await f.submit(); assert.equal(f.calls.filter(call => call.path === "authSignin:startSignInWithUsernamePasskey").length, 2);
  } finally { f.restore(); }
});

// The double-click regression this change exists to remove: an account that already exists
// has nothing for the human to confirm, so pressing Continue with passkey once had to leave
// the page signed in. Pausing on a second, identically-shaped click taught people that the
// first one does nothing — and that is exactly the habit that makes a real new-account
// confirmation get clicked through.
test("one click signs an existing username in: start, native prompt and finish all run from the same submit", async () => {
  const f = await browser("", { existing: true });
  try {
    f.get("username").value = "existing-one-click"; await f.submit();
    assert.deepEqual(f.calls.map(call => call.path).filter(path => path.startsWith("authSignin:")), ["authSignin:startSignInWithUsernamePasskey", "authSignin:finishSignInWithUsernamePasskey"], "one submit reaches the finish mutation");
    assert.equal(f.calls.find(call => call.path === "authSignin:startSignInWithUsernamePasskey")?.args.username, "existing-one-click");
    assert.equal(f.nativeCalls, 1, "the authenticator opened exactly once");
    assert.equal(f.get("identity").hidden, false); assert.equal(f.get("user-id-full").textContent, "public-user");
    // No second click existed to make, and step 1 is both hidden and back in its one shape.
    assert.equal(f.visible("signin"), false); assert.equal(f.visible("abort"), false);
    assert.equal(f.get("login").textContent, "Continue with passkey");
    assert.equal(f.get("signin-hero").textContent, "Sign in with a passkey"); assert.equal(f.visible("signin-badge"), false);
    assert.equal(f.calls.some(call => call.path === "authSignin:finishSignUpWithUsernamePasskey"), false, "an existing account is never registered");
  } finally { f.restore(); }
});

// The slow-network cost of opening the prompt inside the same click: the browser can refuse
// with NotAllowedError because its user-activation window expired while the challenge was
// being fetched, or because the human dismissed the sheet. Nothing was sent, so this is not
// an uncertain outcome and must not be reported as one — and the retry must not pay for a
// second round trip before the authenticator appears.
test("a refused authenticator prompt starts no session, keeps the fetched challenge and retries it without a second start", async () => {
  const f = await browser("", { existing: true });
  try {
    f.failNative("NotAllowedError");
    f.get("username").value = "slow-activation"; await f.submit();
    assert.equal(f.nativeCalls, 1);
    assert.equal(f.calls.filter(call => call.path === "authSignin:startSignInWithUsernamePasskey").length, 1);
    // No session, no identity, nothing stored, and no claim that something might have landed.
    assert.equal(f.calls.some(call => call.path.includes(":finishSign")), false);
    assert.equal(f.storage.length, 0); assert.equal(f.get("identity").hidden, true); assert.equal(f.visible("signin"), true);
    assert.doesNotMatch(f.get("status").textContent, /uncertain/);
    assert.match(f.get("signin-note").textContent, /No session was started/);
    assert.match(f.get("signin-note").textContent, /Choose Sign in with passkey to try again, or edit the username/);
    assert.equal(f.get("login").textContent, "Sign in with passkey");
    // A refused prompt is not a new account, so the amber confirmation chrome stays away.
    assert.equal(f.visible("signin-badge"), false); assert.equal(f.get("signin-hero").textContent, "Sign in with a passkey");
    assert.equal(f.visible("abort"), false);
    // The retry spends the retained challenge directly: the authenticator opens again with no
    // second authSignin:startSignInWithUsernamePasskey ahead of it.
    await f.submit();
    assert.equal(f.calls.filter(call => call.path === "authSignin:startSignInWithUsernamePasskey").length, 1, "the retained challenge is reused, not refetched");
    assert.equal(f.nativeCalls, 2);
    assert.equal(f.get("user-id-full").textContent, "public-user"); assert.equal(f.get("identity").hidden, false);
    assert.equal(f.get("login").textContent, "Continue with passkey");
    assert.match(f.get("signin-note").textContent, /No project authority is granted by login/);
  } finally { f.restore(); }
});

// A retained challenge belongs to one exact username. Editing the field is the human saying
// it is the wrong one, so the retained ceremony must go with it rather than be spent on a
// name it was never fetched for.
test("editing the username retires a retained challenge and the next submit starts a fresh one", async () => {
  const retry = await browser("", { existing: true });
  try {
    retry.failNative("NotAllowedError");
    retry.get("username").value = "mistyped-existing"; await retry.submit();
    assert.equal(retry.get("login").textContent, "Sign in with passkey");
    retry.get("username").value = "corrected-existing"; retry.get("username").oninput!();
    assert.equal(retry.get("login").textContent, "Continue with passkey");
    assert.equal(retry.get("signin-hero").textContent, "Sign in with a passkey"); assert.equal(retry.visible("signin-badge"), false);
    assert.match(retry.get("signin-note").textContent, /No project authority is granted by login/);
    await retry.submit();
    const starts = retry.calls.filter(call => call.path === "authSignin:startSignInWithUsernamePasskey");
    assert.equal(starts.length, 2, "the edited username gets its own challenge");
    assert.deepEqual(starts.map(call => call.args.username), ["mistyped-existing", "corrected-existing"]);
    assert.equal(retry.calls.find(call => call.path === "authSignin:finishSignInWithUsernamePasskey")?.args.username, undefined);
    assert.equal(retry.get("user-id-full").textContent, "public-user");
  } finally { retry.restore(); }
  const fresh = await browser("");
  try {
    fresh.get("username").value = "mistyped-new"; await fresh.submit();
    assert.equal(fresh.get("signin-hero").textContent, "Create a new account"); assert.equal(fresh.visible("signin-badge"), true);
    fresh.get("username").value = "corrected-new"; fresh.get("username").oninput!();
    assert.equal(fresh.get("signin-hero").textContent, "Sign in with a passkey"); assert.equal(fresh.visible("signin-badge"), false);
    assert.equal(fresh.get("login").textContent, "Continue with passkey");
    // The corrected username is asked about from scratch, and no account is created by the
    // edit itself: the new-username confirmation simply opens again for the new name.
    await fresh.submit();
    assert.deepEqual(fresh.calls.filter(call => call.path === "authSignin:startSignInWithUsernamePasskey").map(call => call.args.username), ["mistyped-new", "corrected-new"]);
    assert.equal(fresh.nativeCalls, 0, "no authenticator was opened for either username");
    assert.equal(fresh.calls.some(call => call.path.includes(":finishSign")), false);
    assert.equal(fresh.get("signin-hero").textContent, "Create a new account"); assert.equal(fresh.get("login").textContent, "Create account with passkey");
  } finally { fresh.restore(); }
});

// A brand-new username is the one case that still pauses, and it must pause as a visibly
// different screen rather than as the same button a second time.
test("a brand-new username pauses on a distinct confirmation screen and creates nothing until a second explicit click", async () => {
  const f = await browser("");
  try {
    f.get("username").value = "typo-candidate"; await f.submit();
    assert.equal(f.get("signin-hero").textContent, "Create a new account");
    assert.equal(f.visible("signin-badge"), true); assert.equal(f.get("signin-badge").textContent, "New username");
    assert.equal(f.get("signin-badge").className, "badge badge-warn");
    assert.equal(f.get("login").textContent, "Create account with passkey");
    assert.match(f.get("signin-note").textContent, /Check for typos before confirming/);
    assert.match(f.get("signin-note").textContent, /no project authority/);
    // Nothing has been created: no authenticator, no registration, no session.
    assert.equal(f.nativeCalls, 0, "navigator.credentials.create was not reached");
    assert.equal(f.calls.some(call => call.path.includes(":finishSign")), false);
    assert.equal(f.storage.length, 0); assert.equal(f.get("identity").hidden, true);
    assert.equal(f.visible("abort"), false);
    // Only the second explicit click registers, and it registers the confirmed username.
    await f.submit();
    assert.equal(f.nativeCalls, 1);
    assert.equal(f.calls.find(call => call.path === "authSignin:finishSignUpWithUsernamePasskey")?.args.username, "typo-candidate");
    assert.equal(f.calls.filter(call => call.path === "authSignin:startSignInWithUsernamePasskey").length, 1);
    assert.equal(f.get("identity").hidden, false);
  } finally { f.restore(); }
});

// Cancel passkey prompt now lands while the prompt opened by the very first click is still on
// screen, so it must still abort that exact native call, retire the challenge and leave step 1
// in its one signed-out shape.
test("Cancel passkey prompt aborts the native call the first click opened and resets step 1", async () => {
  const f = await browser("", { existing: true });
  try {
    f.holdNative(true);
    f.get("username").value = "held-prompt"; f.get("username").oninput!();
    f.get("signin-form").onsubmit!({ preventDefault() {} });
    await until(() => f.nativeCalls === 1);
    // While the authenticator is open, only Cancel passkey prompt and Sign out stay live.
    assert.equal(f.visible("abort"), true); assert.equal(f.get("abort").disabled, false);
    assert.equal(f.get("signout").disabled, false); assert.equal(f.get("login").disabled, true);
    f.get("abort").onclick!();
    await until(() => !f.get("login").disabled);
    assert.match(f.get("status").textContent, /Passkey interaction cancelled locally/);
    assert.equal(f.visible("abort"), false);
    assert.equal(f.get("login").textContent, "Continue with passkey");
    assert.equal(f.get("signin-hero").textContent, "Sign in with a passkey"); assert.equal(f.visible("signin-badge"), false);
    assert.equal(f.calls.some(call => call.path.includes(":finishSign")), false);
    assert.equal(f.storage.length, 0); assert.equal(f.get("identity").hidden, true); assert.equal(f.visible("signin"), true);
    // The aborted challenge is gone, so the next click fetches its own and signs in.
    f.holdNative(false);
    await f.submit();
    assert.equal(f.calls.filter(call => call.path === "authSignin:startSignInWithUsernamePasskey").length, 2);
    assert.equal(f.get("user-id-full").textContent, "public-user");
  } finally { f.restore(); }
});


// Step 4 reviews itself, so the answer for a selection the human has already moved away from
// is in flight exactly when it matters most. Two independent guards (the page epoch and the
// per-review token) must both keep that stale tuple out of the newer selection, and the
// declared link/generation in the returned tuple must match what was asked for.
test("a stale automatic review cannot overwrite or authorize a newer selection", async () => {
  const pending: { args: Record<string, unknown>; resolve: (value: unknown) => void }[] = [];
  const first = activeRow("race-first"), second = { ...activeRow("race-second"), generation: 3 };
  const f = await browser("?handoff=" + "c".repeat(64), { existing: true, listing: { links: [[first, second]] }, review: args => new Promise(resolve => { pending.push({ args, resolve }); }) });
  try {
    // This submit is not awaited: signing in to an existing account is one click, and the
    // automatic review that click starts is deliberately left in flight, which is the only
    // way the superseded answer can be made to land late.
    f.get("username").value = "selection-race"; f.get("signin-form").onsubmit!({ preventDefault() {} });
    await until(() => pending.length === 1);
    // Two selectable links, so the selector really is rendered and the first review is for it.
    assert.equal(f.visible("project-row"), true); assert.equal(f.get("project-choice").children.length, 2);
    assert.equal(pending[0]!.args.linkId, "race-first");
    f.get("project-choice").value = "race-second"; f.get("project-choice").onchange!();
    await until(() => pending.length === 2);
    assert.equal(pending[1]!.args.linkId, "race-second");
    // The superseded answer lands first and must change nothing.
    pending[0]!.resolve({ state: "pending", review: { ...first, linkId: "race-first", generation: 2, projectId: "stale-project", absoluteExpiresAt: Date.now() + 600_000 }, digest: "a".repeat(64) });
    await new Promise(resolve => setTimeout(resolve, 5));
    assert.equal(f.get("complete").hidden, true, "a stale review never enables Authorize");
    assert.equal(f.get("binding-details").hidden, true); assert.equal(f.get("binding-summary").hidden, true); assert.equal(f.get("binding-scopes").hidden, true);
    assert.doesNotMatch(f.get("binding").textContent, /stale-project/);
    assert.match(f.get("handoff-note").textContent, /selection changed/);
    // The current selection's own answer is the only one that may populate the digest.
    pending[1]!.resolve({ state: "pending", review: { linkId: "race-second", generation: 3, projectId: "project", backendId: "backend", sourceCredentialId: "agent", scopes: ["coord:read"], absoluteExpiresAt: Date.now() + 600_000 }, digest: "b".repeat(64) });
    await until(() => !f.get("complete").hidden);
    assert.match(f.get("binding").textContent, /"digest": "b{64}"/);
    f.get("complete").onclick!(); await until(() => f.get("handoff-note").textContent.includes("awaiting the host"));
    assert.deepEqual(f.calls.find(call => call.path === "connect:complete")?.args, { handoffId: "c".repeat(64), linkId: "race-second", generation: 3, digest: "b".repeat(64) });
  } finally { f.restore(); }
});

// A review whose returned tuple names a different link or generation than the selection it
// was asked for is refused outright: Authorize is withheld rather than offered over a
// binding this page never displayed.
test("a review whose tuple names another link withholds Authorize and offers Retry review", async () => {
  const f = await browser("?handoff=" + "c".repeat(64), { existing: true, listing: { links: [[activeRow("asked-link")]] }, review: async () => ({ state: "pending", review: { linkId: "other-link", generation: 9, projectId: "other-project" }, digest: "e".repeat(64) }) });
  try {
    await f.signIn("mismatched-review");
    await until(() => !f.get("review").hidden);
    assert.equal(f.get("complete").hidden, true, "a mismatched tuple never enables Authorize");
    assert.match(f.get("review-error").textContent, /did not match the project link selected here/);
    assert.match(f.get("review-error").textContent, /Authorize this exact project connection stays withheld/);
    assert.ok(connectHtml.includes('<button id="review" type="button" class="btn btn-secondary" hidden>Retry review</button>'));
    assert.equal(f.calls.some(call => call.path === "connect:complete"), false);
  } finally { f.restore(); }
});

// A transient refusal of the automatic review must say so and keep Authorize withheld, never
// silently leave the previous card looking ready.
test("a failed automatic review withholds Authorize, explains itself and recovers through Retry review", async () => {
  let fail = true;
  const f = await browser("?handoff=" + "c".repeat(64), { existing: true, listing: { links: [[activeRow("retry-link")]] }, review: async args => { if (fail) throw new Error("Synthetic review failure"); return { state: "pending", review: { linkId: String(args.linkId), generation: Number(args.generation), projectId: "project", backendId: "backend", sourceCredentialId: "agent", scopes: ["coord:read"], absoluteExpiresAt: Date.now() + 600_000 }, digest: "f".repeat(64) }; } });
  try {
    await f.signIn("review-failure");
    await until(() => !f.get("review").hidden);
    assert.equal(f.get("complete").hidden, true, "a failed review never enables Authorize");
    assert.equal(f.visible("review-error"), true);
    assert.match(f.get("review-error").textContent, /could not be read, so nothing is displayed/);
    assert.match(f.get("review-error").textContent, /No project is bound and nothing was cancelled/);
    assert.equal(f.get("handoff-badge").textContent, "Review unavailable — Authorize withheld");
    // Cancelling the attempt never depended on a review succeeding.
    assert.equal(f.get("cancel").hidden, false);
    fail = false;
    f.get("review").onclick!(); await until(() => !f.get("complete").hidden);
    assert.equal(f.visible("review-error"), false); assert.equal(f.get("review").hidden, true);
    assert.match(f.get("binding").textContent, /"digest": "f{64}"/);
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
    await f.signIn("paged");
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

// Every unselectable link used to read one shared "Unavailable / superseded" badge and one
// shared sentence, so an expired generation, one a newer install revoked and one whose source
// credential died were indistinguishable, while the exact selector still reported
// "active": true on all of them.
test("an unselectable link names its exact recorded reason and keeps the activation record apart from the live verdict", async () => {
  const base = { backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 600_000, active: true, inForce: false, revoked: false, expired: false, selectable: false };
  const rows = [
    { ...base, linkId: "revoked-link", generation: 4, revoked: true, reason: "revoked" },
    { ...base, linkId: "expired-link", generation: 3, expiresAt: Date.now() - 1_000, expired: true, reason: "expired" },
    { ...base, linkId: "unactivated-link", generation: 2, active: false, activationExpiresAt: Date.now() - 1_000, reason: "activation_expired" },
    { ...base, linkId: "sourceless-link", generation: 1, reason: "source_unavailable" },
  ];
  const f = await browser("", { listing: { links: [rows] } });
  try {
    await f.signIn("reasons");
    const listed = cards(f.get("links"));
    assert.deepEqual(listed.map(card => selector(card, "linkId")), rows.map(row => row.linkId));
    // No reason offers an action, a project selector or an Activate focus card; only the
    // badge and the explanation differ.
    for (const card of listed) assert.equal(control(card, "Activate this project link"), undefined);
    assert.deepEqual(f.get("project-choice").children.map(option => option.value), []);
    assert.equal(f.get("activate-link").hidden, true);
    assert.deepEqual(listed.map(card => badgeOf(card)[0]), ["Revoked generation", "Link access expired", "Activation deadline passed", "Agent access source unavailable"]);
    assert.match(noteOf(listed[0]!).textContent, /^Revoked: a newer generation's install replaced it, or it was revoked deliberately/);
    assert.match(noteOf(listed[1]!).textContent, /link access deadline has passed, so its authority has ended and it can never be selected or activated again/);
    assert.match(noteOf(listed[2]!).textContent, /never activated and its activation deadline has passed, so it can no longer be activated/);
    assert.match(noteOf(listed[3]!).textContent, /agent access source credential this generation depends on is no longer available/);
    assert.match(noteOf(listed[3]!).textContent, /must restore that source credential/);
    for (const card of listed) {
      assert.match(noteOf(card).textContent, /no project permission is implied/);
      assert.doesNotMatch(badgeOf(card)[0]!, /Unavailable \/ superseded/);
      assert.doesNotMatch(noteOf(card).textContent, /its current authority is not confirmed here/);
    }
    // The browser-clock qualifier still carries every rendered deadline.
    for (const card of listed) assert.match(content(card), /\(browser-clock estimate\)/);
    // active is a stored activation record; In force now is the live verdict, on the card
    // and in the exact selector alike, so "active": true cannot read as live authority.
    for (const card of listed) assert.match(content(card), /In force now: no/);
    assert.match(content(listed[0]!), /Activation record: activated — a record, not current authority/);
    assert.match(content(listed[2]!), /Activate by /);
    for (const card of listed) assert.equal((JSON.parse(exact(card)) as { inForce: boolean }).inForce, false);
    assert.equal((JSON.parse(exact(listed[0]!)) as { active: boolean }).active, true);
  } finally { f.restore(); }
});

test("a link reason this page does not recognize keeps the original catch-all wording and is never quoted into a sentence", async () => {
  const hostile = { linkId: "odd-link", generation: 1, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 600_000, active: true, inForce: false, revoked: false, expired: false, selectable: false, reason: "mystery\u0000reason\u200bzz" };
  const f = await browser("", { listing: { links: [[hostile]] } });
  try {
    await f.signIn("unknown-reason");
    const card = cards(f.get("links"))[0]!;
    assert.deepEqual(badgeOf(card)[0], "Unavailable / superseded");
    assert.match(noteOf(card).textContent, /its current authority is not confirmed here/);
    assert.match(noteOf(card).textContent, /Ask the deployment owner to inspect this exact generation/);
    // An unrecognized reason selects fixed local wording rather than being interpolated, so
    // no server string reaches the badge or the explanation at all.
    assert.equal(`${badgeOf(card).join(" ")} ${noteOf(card).textContent}`.includes("mystery"), false);
    // Those two render sentences, so neither carries a control or format character; display
    // keeps real newlines below because it renders a record.
    assert.doesNotMatch(`${badgeOf(card).join(" ")} ${noteOf(card).textContent}`, /[\p{Cc}\p{Cf}]/u);
    // The exact record still reports it verbatim, with control and format characters escaped.
    assert(exact(card).includes('"reason": "mystery\\u0000reason\\u200bzz"'), "the exact record escapes the raw reason");
  } finally { f.restore(); }
});

test("a failed listing page clears only its own section and offers a reload that re-reads page one", async () => {
  const first = { connectionId: "connection-one", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  const next = { connectionId: "connection-two", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false };
  const f = await browser("", { listing: { connections: [[first], [next]] } });
  try {
    await f.signIn("failing");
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
    await f.signIn("degraded");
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
    await f.signIn("degraded-connections");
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
    await f.signIn("disconnecting-paged");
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
    await f.signIn("disconnecting-single");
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
    await f.signIn("disconnect-stale");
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
    await f.signIn("expired-unrevoked");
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
    await listed.signIn("none-selectable");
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
    await empty.signIn("no-links");
    assert.equal(cards(empty.get("links")).length, 0);
    assert.match(empty.get("link-note").textContent, /No project link exists/);
  } finally { empty.restore(); }
});

test("the page keeps every numbered Connect step that host chat guidance names and orders the workflow above the listings", () => {
  // Host guidance in convex/connect.ts sends people to "section 2" (convex/connect.ts:136-137)
  // and to "section 4" (convex/connect.ts:147) and names the exact control labels below, so
  // every one of those numbered headings must exist literally in this markup. The decluttered
  // card header carries the number in its own <h2> eyebrow, so a relayed "section 4" still
  // lands on a numbered heading that is actually rendered.
  assert.ok(connectHtml.includes('<h2 class="step-eyebrow">1. Sign in</h2>'));
  assert.ok(connectHtml.includes('<h2 class="step-eyebrow">2. Activate project link</h2>'));
  assert.ok(connectHtml.includes('<h2 class="panel-title">2. Project links</h2>'));
  assert.ok(connectHtml.includes('<h2 class="step-eyebrow">3. Approve client login</h2>'));
  assert.ok(connectHtml.includes('<h2 class="step-eyebrow">4. Bind project</h2>'));
  for (const step of ["Step 1 of 4", "Step 2 of 4", "Step 3 of 4", "Step 4 of 4"]) assert.ok(connectHtml.includes(step), step);
  assert.ok(connectHtml.includes("Activate your new project link"));
  for (const label of ["Activate this project link", "Authorize this exact project connection", "Cancel pending connection", "Authorized project", "Existing project connections"]) assert.ok(connectHtml.includes(label), label);
  // The four-box stepper rail is gone, replaced by a four-dot micro-indicator inside each
  // card header, so nothing above the focus card duplicates what the card already states.
  for (const gone of ['id="step-rail"', 'id="step-1"', 'id="step-4-state"', 'class="step-pill"', 'class="stepper"']) assert.equal(connectHtml.includes(gone), false, gone);
  assert.equal(connectCss.includes(".stepper"), false);
  assert.match(connectHtml, /<span class="d done"><\/span>/);
  // Step 4 reviews itself, so the separate manual Review click is gone; the only review
  // control left is the recovery one, and it ships hidden.
  assert.equal(connectHtml.includes("Review exact connection"), false);
  assert.ok(connectHtml.includes('<button id="review" type="button" class="btn btn-secondary" hidden>Retry review</button>'));
  // Disconnect's exact consequence is stated once, where both the drawer and the tab show it,
  // instead of repeated as a paragraph on every record card.
  assert.match(connectHtml, /Disconnect revokes the selected connection and retains its record as a tombstone; Sign out only ends this browser session/);
  assert.match(connectHtml, /A listed record is never proof of current authority/);
  // The superseded unnumbered and misnumbered headings must not survive anywhere.
  assert.equal(connectHtml.includes("<h2>Agent authorization request</h2>"), false);
  assert.equal(connectHtml.includes("<h2>3. Confirm exact project connection</h2>"), false);
  assert.match(connectHtml, /Each username has its own Application user ID/);
  for (const id of ["step-progress", "copy-user-id", "copy-user-id-inline", "copy-note", "oauth-note", "oauth-next", "identity", "secondary-toggle", "listing-tabs", "review-error", "handoff-meta"]) assert.match(connectHtml, new RegExp(`id="${id}"`), id);
  // Return to requesting client stays an explicit button click, never an automatic redirect.
  assert.match(connectHtml, /<button id="return-client" type="button" class="btn btn-primary" hidden>Return to requesting client<\/button>/);
  // The single-line whisper footer replaces the old paragraph, and still names the notices.
  assert.match(connectHtml, /<footer>Private keys stay in your authenticator · Closing sends no approval · <a href="\/connect\/third-party-notices\.txt">Third-party notices<\/a><\/footer>/);
  // That footer already states the closing-page boundary, and it sits directly below the
  // sign-in card, so step 1's own whisper must not repeat it: the whisper keeps only the
  // claim the footer does not make, which is that login passkeys are a separate credential.
  assert.ok(connectHtml.includes('<p class="boundary-whisper">Login passkeys are separate from rule-approval passkeys</p>'));
  assert.equal(connectHtml.includes("Closing this page sends no approval or cancellation"), false, "the closing-page line is stated once, in the footer");
  assert.equal((connectHtml.match(/Closing/g) ?? []).length, 1, "exactly one closing-page claim is rendered");
  // Step 1's two shapes are built from its own hero and one amber badge in its card header,
  // so the brand-new-username confirmation is a visibly different screen rather than the
  // same button offered twice. The badge ships hidden: the default state is plain sign-in.
  assert.ok(connectHtml.includes('<p id="signin-hero" class="hero">Sign in with a passkey</p>'));
  assert.ok(connectHtml.includes('<span id="signin-badge" class="badge badge-warn" hidden>New username</span>'));
  // Workflow first: the account strip, the one status line and the idle step line precede the
  // focus cards, and both listings come last so an open approval is never pushed below the fold.
  const order = (id: string) => { const index = connectHtml.indexOf(`id="${id}"`); assert.notEqual(index, -1, id); return index; };
  for (const [before, after] of [["identity", "status"], ["status", "step-progress"], ["step-progress", "signin"], ["signin", "activate-link"], ["activate-link", "oauth"], ["oauth", "handoff"], ["handoff", "secondary"]] as const) assert.ok(order(before) < order(after), `${before} precedes ${after}`);
});

test("the Account popover is the only identity chrome and holds the exact ID with Copy ID, Refresh and Sign out", () => {
  // Four top-bar buttons and a boxed two-row masthead are replaced by one native <details>
  // pill. Everything the old strip exposed still exists, inside that one popover.
  assert.match(connectHtml, /<details id="identity" hidden><summary>/);
  assert.doesNotMatch(connectHtml, /<details id="identity"[^>]*\bopen\b/);
  const popover = connectHtml.slice(connectHtml.indexOf('<details id="identity"'), connectHtml.indexOf("</details>", connectHtml.indexOf('<details id="identity"')));
  for (const inside of ['id="user-id"', 'id="user-id-full"', "Application user ID", '<button id="copy-user-id" type="button" class="menu-pill">Copy ID</button>', '<button id="refresh" type="button" class="menu-pill">Refresh</button>', '<button id="signout" type="button" class="menu-pill">Sign out</button>']) assert.ok(popover.includes(inside), inside);
  // The superseded separate expandable and loose mini buttons are gone.
  assert.equal(connectHtml.includes('id="user-id-exact"'), false);
  assert.equal(connectHtml.includes('class="mini">Copy ID'), false);
  assert.ok(connectHtml.includes('<span class="wordmark">Coord</span>'));
});

test("the masthead renders the inline Tether Nautilus mark beside the wordmark and the page self-hosts its own optical icon", () => {
  // The mark is inline first-party markup, never a fetched image, sprite or CSS background, so
  // it draws under default-src 'none'. It sits beside a wordmark that already reads "Coord", so
  // it is decorative: hidden from assistive technology and taken out of the focus order.
  const brand = connectHtml.slice(connectHtml.indexOf('<div class="brand">'), connectHtml.indexOf('<span id="origin">'));
  assert.match(brand, /<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" class="brand-mark" viewBox="0 0 128 128" width="24" height="24" aria-hidden="true" focusable="false" fill="none">/);
  assert.ok(brand.indexOf("<svg") < brand.indexOf('<span class="wordmark">Coord</span>'), "the mark precedes the wordmark");
  // The gradient ID is namespaced to this mark, so adding a second inline SVG later cannot
  // silently repaint it by colliding on a bare name like "grad".
  assert.match(brand, /<linearGradient id="coord-nautilus-athena-grad"/);
  assert.match(brand, /fill="url\(#coord-nautilus-athena-grad\)"/);
  assert.doesNotMatch(brand, /\sstyle="/, "the mark carries no inline style attribute");
  assert.equal(connectHtml.includes("<style"), false, "the page carries no style element");
  assert.equal(connectHtml.includes("<img"), false, "the mark is markup, not a fetched image");
  // 24px of mark rides the wordmark's centre line rather than sharing its baseline, and it
  // neither shrinks nor picks up the inline-layout descender gap. The <=620px block leaves both
  // rules alone, so the whisper-thin header is identical on a phone.
  assert.match(connectCss, /\.brand\{display:flex;align-items:center;gap:9px;min-width:0\}/);
  assert.match(connectCss, /\.brand-mark\{flex:none;display:block\}/);
  assert.doesNotMatch(connectCss.slice(connectCss.indexOf("@media(max-width:620px)")), /\.brand/, "the mobile block never overrides the brand row");
  // The tab icon is a separate, denser drawing on a dark tile, not the masthead mark reused at
  // 16px, and the tile's paint server is declared before the tile that sits over it.
  assert.match(connectFaviconSvg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 128 128" fill="none">/);
  assert.ok(connectFaviconSvg.indexOf("<defs>") < connectFaviconSvg.indexOf("<rect"), "the paint server is defined before the tile");
  assert.match(connectFaviconSvg, /<rect width="128" height="128" rx="28" fill="#060E1F"\/>/);
  assert.match(connectFaviconSvg, /<linearGradient id="coord-favicon-grad"/);
  // It is a static image and nothing else: no executable content, no styling hook a CSP cannot
  // see, and — the namespace declaration aside — no URL of any kind.
  for (const forbidden of ["<script", "<style", " style=", "<foreignObject", "<use", "http"]) assert.equal(connectFaviconSvg.replace(' xmlns="http://www.w3.org/2000/svg"', "").includes(forbidden), false, forbidden);
});

test("Copy ID copies the exact full identifier and degrades where no clipboard exists", async () => {
  const absent = await browser();
  try {
    await absent.signIn("no-clipboard");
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
    await present.signIn("with-clipboard");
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
    await f.signIn("approving");
    // The card itself states the boundary in one static line; only a real problem adds a
    // warning, and a pending link that still needs activating is exactly that.
    assert.ok(connectHtml.includes("Signs this client into your Coord account. No project is bound yet — you’ll bind a project in step 4."));
    assert.match(f.get("oauth-note").textContent, /Warning: This account's project link is not active yet/);
    // The step line belongs to the idle view only, so it is not rendered above an open card.
    assert.equal(f.visible("step-progress"), false); assert.equal(f.visible("status"), false);
    assert.match(f.get("step-progress").textContent, /decide it in step 3 below/);
    assert.equal(f.visible("oauth-badge"), false, "an open question needs no second badge restating it");
    assert.equal(f.visible("oauth-dots"), true);
    assert.match(content(f.get("oauth-summary")), /Project link readiness\s+Project link needs activation/);
    f.get("oauth-approve").onclick!(); await until(() => !f.get("return-client").hidden);
    // The decision replaces the pending buttons, subtitle and permission list in place rather
    // than adding a second row below them.
    assert.equal(f.get("oauth-approve").hidden, true); assert.equal(f.get("oauth-deny").hidden, true);
    assert.equal(f.visible("oauth-sub"), false); assert.equal(f.visible("oauth-scopes"), false);
    assert.equal(f.visible("oauth-unverified"), false); assert.equal(f.visible("oauth-dots"), false);
    assert.equal(f.get("oauth-hero").textContent, "Approved — return to your requesting client");
    assert.equal(f.get("oauth-badge").textContent, "Approved — return to client");
    assert.equal(f.get("oauth").className, "focus-card calm");
    // The summary no longer leaves the pre-decision server status on screen.
    assert.match(content(f.get("oauth-summary")), /Request status approved — click Return to requesting client below/);
    assert.doesNotMatch(content(f.get("oauth-summary")), /Request status pending/);
    // One next-step box carries the remaining clicks; the pending warning is withdrawn.
    assert.equal(f.visible("oauth-note"), false);
    const note = f.get("oauth-next").textContent;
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
    await f.signIn("other-account");
    const note = f.get("oauth-note").textContent;
    assert.match(note, /Application user ID public-user has no selectable project link/);
    assert.doesNotMatch(note, /another username|another account/);
    assert.match(content(f.get("oauth-summary")), /No selectable project link/);
    assert.match(f.get("step-progress").textContent, /No selectable project link is listed for Application user ID public-user/);
    // First-time setup needs this exact ID in an owner terminal, so Copy ID is also offered
    // inline beside the instruction that asks for it, not only inside the account menu.
    assert.equal(f.get("copy-user-id-inline").hidden, false);
    f.get("oauth-deny").onclick!(); await until(() => !f.get("return-client").hidden);
    assert.match(f.get("oauth-next").textContent, /receives that denial, completes its local callback and exits back to your shell prompt/);
    assert.equal(f.get("oauth-badge").textContent, "Denied — return to client");
    assert.equal(f.get("oauth-hero").textContent, "Denied — no project was authorized");
  } finally { f.restore(); }
});

test("the pending handoff note names the exact next click for each link availability", async () => {
  const f = await browser("?handoff=" + "d".repeat(64));
  try {
    await f.signIn("pending-link");
    assert.match(f.get("handoff-note").textContent, /not active yet. Choose Activate this project link in 2. Activate project link above/);
    assert.equal(f.get("complete").hidden, true, "an inactive link leaves nothing to authorize");
    control(f.get("links"), "Activate this project link")!.onclick!(); await until(() => f.link.active && !f.get("refresh").disabled);
    // Activation makes exactly one link selectable, so step 4 reviews it without a click and
    // names the one remaining action.
    await until(() => !f.get("complete").hidden);
    assert.match(f.get("handoff-note").textContent, /Compare the project, backend, agent access source and absolute deadline, then choose Authorize this exact project connection/);
    assert.equal(f.get("handoff-badge").textContent, "Exact connection reviewed");
    assert.equal(f.visible("review-error"), false); assert.equal(f.get("review").hidden, true);
    assert.deepEqual(f.calls.filter(call => call.path === "connect:review").map(call => call.args), [{ handoffId: "d".repeat(64), linkId: "link", generation: 1 }]);
  } finally { f.restore(); }
  const none = await browser("?handoff=" + "d".repeat(64), { listing: { links: [[]] } });
  try {
    await none.signIn("no-link");
    const note = none.get("handoff-note").textContent;
    assert.match(note, /Application user ID public-user has no selectable project link, so there is nothing to authorize here yet/);
    assert.match(note, /Ask the project owner to arrange access for this exact account/);
    assert.doesNotMatch(note, /another username|fresh host mcp login/);
    assert.equal(none.get("project-choice").children.length, 0);
  } finally { none.restore(); }
});

test("pilot request and later exact activation work in the original handoff tab without granting consent", async () => {
  const handoffId = "b".repeat(64);
  let requested = false, issued = false, f: Awaited<ReturnType<typeof browser>>;
  const initial: Row[] = [];
  f = await browser("?handoff=" + handoffId, {
    existing: true,
    pilotSelection: () => !requested ? undefined : issued ? { state: "selected", link: { ...f.link, revoked: false } } : { state: "waiting" },
    listing: { links: [initial, []] },
    pilot: (path, args) => {
      if (path === "ownerLinking:requestAccess") {
        assert.equal(args.code, "private-entry-code-fixture");
        assert.equal(args.handoffId, handoffId);
        requested = true;
        return { status: "recorded" };
      }
      assert.equal(path, "ownerLinking:dashboard");
      return { own: requested ? [{ state: issued ? "issued" : "pending", requestId: "request", reference: "reference-fixture",
        link: issued ? { ...f.link, revoked: false } : null }] : [], ownIssued: [], owner: null };
    },
  });
  try {
    await f.signIn("teammate");
    assert.match(f.get("handoff-note").textContent, /Use Project access/);
    const panel = f.get("owner-linking-body");
    descend(panel).find(node => node.tag === "input")!.value = "private-entry-code-fixture";
    f.click(control(panel, "Request read-only project access")!);
    await until(() => content(panel).includes("reference-fixture"));
    assert.equal(f.get("complete").hidden, true);
    assert(![...f.storage.items.values()].some(value => value.includes("private-entry-code-fixture")));
    issued = true;
    initial.push(activeRow("unrelated-active"), { ...activeRow("unrelated-pending"), active: false });
    f.click(control(panel, "Refresh project access")!);
    await until(() => f.visible("activate-link-action"));
    assert.equal(f.get("complete").hidden, true);
    assert.match(f.get("activate-details").textContent, /"linkId": "link"/);
    assert.doesNotMatch(f.get("activate-sub").textContent, /terminal/);
    assert.equal(f.calls.filter(call => call.path === "connect:review").length, 0);
    f.click("activate-link-action");
    await until(() => f.visible("complete"));
    assert.equal(f.navigation.length, 0);
    assert.deepEqual(f.calls.filter(call => call.path === "connect:review").map(call => call.args.linkId), ["link"]);
    assert.equal(f.calls.filter(call => call.path === "connect:complete").length, 0);
  } finally { f.restore(); }
});

test("a pilot tab keeps its exact target through failed pagination and reload, without promoting it in another tab", async () => {
  const selected = { ...activeRow("exact-pilot"), revoked: false, pilotIssued: true };
  const dashboard = () => ({ own: [{ state: "issued", link: selected }], ownIssued: [], owner: null });
  const legacy = activeRow("legacy-control");
  const original = "d".repeat(64);
  const unrelated = await browser("?handoff=" + "e".repeat(64), { existing: true, pilot: dashboard, listing: { links: [[legacy, selected]] } });
  try {
    await unrelated.signIn("same-account");
    assert.equal(unrelated.calls.find(call => call.path === "connect:review")?.args.linkId, legacy.linkId);
  } finally { unrelated.restore(); }
  const reloaded = await browser("", { existing: true, restoredHandoff: original, pilot: dashboard,
    pilotSelection: () => ({ state: "selected", link: selected }), listing: { links: [[legacy], []] } });
  try {
    await reloaded.signIn("same-account");
    assert.equal(reloaded.calls.find(call => call.path === "connect:review")?.args.handoffId, original);
    assert.equal(reloaded.calls.find(call => call.path === "connect:review")?.args.linkId, selected.linkId);
    reloaded.click("secondary-toggle");
    reloaded.setFailPage("links");
    reloaded.click(control(reloaded.get("links"), "Show more project links")!);
    await until(() => !!control(reloaded.get("links"), "Reload project links"));
    assert.equal(reloaded.visible("complete"), true);
    assert(reloaded.calls.filter(call => call.path === "connect:review").every(call => call.args.linkId === selected.linkId));
    reloaded.setFailStatus(true);
    reloaded.click("refresh");
    await until(() => reloaded.get("complete").hidden && !reloaded.get("refresh").disabled);
    reloaded.setFailStatus(false);
    reloaded.click("refresh");
    await until(() => reloaded.visible("complete") && !reloaded.get("refresh").disabled);
    assert(reloaded.calls.filter(call => call.path === "connect:review").every(call => call.args.linkId === selected.linkId));
  } finally { reloaded.restore(); }
});

test("a fresh unscoped handoff offers a paged pilot generation only for explicit review and consent", async () => {
  const handoffId = "5".repeat(64);
  const pilot = { ...activeRow("fresh-pilot"), revoked: false, pilotIssued: true };
  const legacy = activeRow("legacy-control");
  const f = await browser("?handoff=" + handoffId, { existing: true, listing: { links: [[legacy], [pilot]] } });
  try {
    await f.signIn("recipient");
    assert.deepEqual(f.calls.filter(call => call.path === "connect:review").map(call => call.args.linkId), [legacy.linkId]);
    f.click("secondary-toggle");
    f.click(control(f.get("links"), "Show more project links")!);
    await until(() => f.visible("project-choice"));
    const picker = f.get("project-choice");
    assert(picker.children.some(option => option.value === pilot.linkId && option.textContent.includes("generation 2")));
    assert.equal(picker.value, legacy.linkId);
    picker.value = pilot.linkId;
    picker.onchange!();
    await until(() => f.visible("complete") && !f.get("complete").disabled);
    assert.equal(f.calls.filter(call => call.path === "connect:review").at(-1)?.args.linkId, pilot.linkId);
    assert.equal(f.calls.some(call => call.path === "connect:complete"), false);
    f.click("complete");
    await until(() => f.get("handoff-note").textContent.includes("awaiting the host"));
    assert.deepEqual(f.calls.filter(call => call.path === "connect:complete").map(call => [call.args.handoffId, call.args.linkId, call.args.generation]),
      [[handoffId, pilot.linkId, pilot.generation]]);
  } finally { f.restore(); }
});

test("a reloaded unscoped handoff does not default to its only active pilot link, and cancel sends no consent", async () => {
  const handoffId = "6".repeat(64);
  const pilot = { ...activeRow("only-pilot"), revoked: false, pilotIssued: true };
  const revoked = { ...activeRow("revoked-pilot"), revoked: true, selectable: false, pilotIssued: true, reason: "revoked" };
  const f = await browser("", { existing: true, restoredHandoff: handoffId, listing: { links: [[pilot, revoked]] } });
  try {
    await f.signIn("recipient");
    const picker = f.get("project-choice");
    assert.equal(f.visible("project-choice"), true);
    assert.equal(picker.value, "");
    assert(!picker.children.some(option => option.value === revoked.linkId));
    assert.equal(f.calls.some(call => call.path === "connect:review"), false);
    assert.equal(f.get("complete").hidden, true);
    picker.value = pilot.linkId;
    picker.onchange!();
    await until(() => f.visible("complete") && !f.get("cancel").disabled);
    f.click("cancel");
    await until(() => f.get("handoff-note").textContent.includes("cancelled"));
    assert.equal(f.get("complete").hidden, true);
    assert.equal(f.calls.some(call => call.path === "connect:complete"), false);
  } finally { f.restore(); }
});

test("legacy activation restores protected receipt comparison even with the pilot UI disabled", async () => {
  const f = await browser("", { existing: true });
  try {
    await f.signIn("legacy-recipient");
    assert.equal(f.visible("activate-link"), true);
    assert.match(f.get("activate-sub").textContent, /Compare it with the receipt in your own protected terminal/);
    assert.match(content(f.get("links")), /compare this exact generation with the owner receipt in your own protected terminal/);
    assert.doesNotMatch(f.get("activate-sub").textContent, /Your project owner issued/);
  } finally { f.restore(); }
});

for (const survivorIsPilot of [false, true]) {
  test(`a missing explicit selection requires reselection with a surviving ${survivorIsPilot ? "pilot" : "legacy"} link and a later page`, async () => {
    const selected = { ...activeRow("selected-pilot"), pilotIssued: true };
    const survivor = { ...activeRow("survivor"), pilotIssued: survivorIsPilot };
    const pages: Row[][] = [[selected, survivor]];
    const f = await browser("?handoff=" + "d".repeat(64), { existing: true, listing: { links: pages } });
    try {
      await f.signIn("recipient");
      const picker = f.get("project-choice");
      picker.value = selected.linkId;
      picker.onchange!();
      await until(() => f.visible("complete") && !f.get("complete").disabled);
      assert.equal(f.calls.filter(call => call.path === "connect:review").at(-1)?.args.linkId, selected.linkId);
      const reviewedCount = f.calls.filter(call => call.path === "connect:review").length;
      pages.splice(0, pages.length, [survivor], [selected]);
      f.click("refresh");
      await until(() => f.get("complete").hidden && !f.get("refresh").disabled);
      assert.equal(picker.value, "");
      assert(f.visible(picker));
      assert.match(f.get("handoff-note").textContent, /Choose the exact project link again/);
      f.click("secondary-toggle");
      f.click(control(f.get("links"), "Show more project links")!);
      await until(() => picker.children.some(option => option.value === selected.linkId) && !f.get("refresh").disabled);
      assert.equal(picker.value, "");
      assert.equal(f.calls.filter(call => call.path === "connect:review").length, reviewedCount);
      assert.equal(f.get("complete").hidden, true);
      picker.value = selected.linkId;
      picker.onchange!();
      await until(() => f.visible("complete") && !f.get("complete").disabled);
      assert.equal(f.calls.filter(call => call.path === "connect:review").at(-1)?.args.linkId, selected.linkId);
      assert.equal(f.calls.some(call => call.path === "connect:complete"), false);
    } finally { f.restore(); }
  });
}

test("an irreversibly unavailable scoped pilot handoff directs the recipient to a fresh login", async () => {
  const f = await browser("?handoff=" + "e".repeat(64), {
    existing: true, listing: { links: [[activeRow("unrelated-legacy")]] },
    pilotSelection: () => ({ state: "unavailable", freshGrantRequired: true }),
    freshGrantRequired: true,
  });
  try {
    await f.signIn("recipient");
    assert.match(f.get("handoff-note").textContent, /run a fresh host login/);
    assert.match(f.get("cancel-warning").textContent, /fresh host login is required/);
    assert.equal(f.visible("project-choice"), false);
    assert.equal(f.visible("complete"), false);
    assert.equal(f.calls.some(call => call.path === "connect:review"), false);
    f.click("cancel");
    await until(() => f.get("cancel").hidden && !f.get("refresh").disabled);
    assert.match(f.get("handoff-note").textContent, /run a fresh host login/);
  } finally { f.restore(); }
});

for (const state of ["cancelled", "expired"]) {
  test(`a restored ${state} handoff uses authoritative fresh-login guidance only for a dead pilot pin`, async () => {
    for (const freshGrantRequired of [true, false]) {
      const f = await browser("", { existing: true, restoredHandoff: "a".repeat(64), initialHandoffState: state, freshGrantRequired,
        listing: { links: [[activeRow("unrelated-legacy")]] } });
      try {
        await f.signIn("recipient");
        const note = f.get("handoff-note").textContent;
        if (freshGrantRequired) {
          assert.match(note, /Ask the project owner to arrange an eligible link.*before you run a fresh host login/);
          assert.match(note, /run a fresh host login/);
          assert.doesNotMatch(note, /while that host login is still live/);
        } else {
          assert.match(note, /while that host login is still live/);
          assert.doesNotMatch(note, /fresh host login/);
        }
        assert.equal(f.visible("complete"), false);
        assert.equal(f.visible("project-choice"), false);
        assert.equal(f.calls.some(call => call.path === "connect:review"), false);
      } finally { f.restore(); }
    }
  });
}

test("a terminal review read replaces pending browser guidance if expiry wins the race", async () => {
  const f = await browser("?handoff=" + "e".repeat(64), { existing: true, listing: { links: [[activeRow("original")]] },
    review: async () => ({ state: "expired", freshGrantRequired: true, review: null, digest: null }) });
  try {
    await f.signIn("recipient");
    assert.match(f.get("handoff-note").textContent, /run a fresh host login/);
    assert.equal(f.visible("complete"), false);
    assert.equal(f.visible("cancel"), false);
  } finally { f.restore(); }
});

test("owner review survives a lost prepare response and reload, then reopens an exact receipt after a lost finish", async () => {
  const storage = new Storage(), id = "fixture-exact-intent";
  let pending = false, effects = 0, prepares = 0;
  const pilot = (path: string, args: Row) => {
    const reviewed = { status: "review", intentId: id, digest: "d".repeat(64), review: { action: "issueOwn" } };
    switch (path) {
      case "ownerLinking:dashboard": return { pending: pending ? [{ intentId: id, action: "issueOwn", proofStarted: false }] : [],
        owner: { pilotId: "pilot", canIssue: true, requests: [], links: [] } };
      case "ownerLinking:prepare": prepares++; pending = true; throw new Error("Fixture lost prepare response");
      case "ownerLinking:review": assert.equal(args.intentId, id); return reviewed;
      case "ownerLinking:beginProof":
        assert.equal(args.intentId, id);
        return { challenge: "AQI", rpId: "connect-ui.convex.site", allowCredentials: [], userVerification: "required" };
      case "ownerLinking:finish":
        assert.equal(args.intentId, id);
        assert(pending);
        pending = false; effects++;
        throw new Error("Fixture lost commit response");
      case "ownerLinking:receipt":
        assert.equal(args.intentId, id);
        return { status: effects ? "committed" : "pending", action: "issueOwn" };
      default: throw new Error("Unexpected fixture request " + path);
    }
  };
  const initial = await browser("?handoff=" + "c".repeat(64), { existing: true, pilot, storage });
  try {
    await initial.signIn("owner");
    initial.click(control(initial.get("owner-linking-body"), "Connect my agent")!);
    await until(() => !!control(initial.get("owner-linking-body"), "Resume exact review") && !initial.get("refresh").disabled);
    assert.equal(storage.getItem("coord-connect-owner-receipt"), null);
  } finally { initial.restore(); }
  const resumed = await browser("", { existing: true, pilot, storage });
  try {
    const panel = resumed.get("owner-linking-body");
    resumed.click(control(panel, "Resume exact review")!);
    const review = resumed.get("owner-linking-review");
    await until(() => !!control(review, "Confirm this exact change with a passkey"));
    resumed.click(control(review, "Confirm this exact change with a passkey")!);
    await until(() => resumed.get("owner-linking-status").textContent.includes("Approval outcome uncertain") && !resumed.get("refresh").disabled);
    assert.equal(storage.getItem("coord-connect-owner-receipt"), id);
    assert(![...storage.items.values()].some(value => /AQI|clientDataJSON|signature":|"digest"|private-key/.test(value)));
  } finally { resumed.restore(); }
  const committed = await browser("", { existing: true, pilot, storage });
  try {
    committed.click(control(committed.get("owner-linking-body"), "Check exact receipt")!);
    await until(() => committed.get("owner-linking-status").textContent.includes("Recorded change") && !committed.get("refresh").disabled);
    assert.equal(storage.getItem("coord-connect-owner-receipt"), null);
    assert.equal(prepares, 1);
    assert.equal(effects, 1);
    assert.equal(committed.calls.some(call => call.path === "ownerLinking:finish"), false);
  } finally { committed.restore(); }
});

test("a lost owner finish response offers scoped cancellation and allows fresh review after readback", async () => {
  let status = "pending", attempts = 0;
  const f = await browser("?handoff=" + "c".repeat(64), {
    existing: true,
    pilot: path => {
      switch (path) {
        case "ownerLinking:dashboard": return { own: [], ownIssued: [], owner: { pilotId: "pilot", canIssue: true, requests: [], links: [] } };
        case "ownerLinking:prepare": return { status: "review", intentId: "intent-" + ++attempts, digest: "d".repeat(64), review: { action: "issueOwn" } };
        case "ownerLinking:beginProof": return { challenge: "AQI", rpId: "connect-ui.convex.site", allowCredentials: [], userVerification: "required" };
        case "ownerLinking:finish": throw new Error("Fixture lost response");
        case "ownerLinking:receipt": return { status };
        case "ownerLinking:cancel": status = "cancelled"; return { status };
        default: throw new Error("Unexpected fixture request");
      }
    },
  });
  try {
    await f.signIn("owner");
    const body = f.get("owner-linking-body"), review = f.get("owner-linking-review");
    f.click(control(body, "Connect my agent")!);
    await until(() => !!control(review, "Confirm this exact change with a passkey"));
    f.click(control(review, "Confirm this exact change with a passkey")!);
    await until(() => !!control(body, "Check exact receipt"));
    f.click(control(body, "Check exact receipt")!);
    const previousCancel = control(body, "Cancel unfinished review");
    await until(() => f.get("owner-linking-status").textContent.includes("still pending") && control(body, "Cancel unfinished review") !== previousCancel);
    f.click(control(body, "Cancel unfinished review")!);
    await until(() => f.get("owner-linking-status").textContent.includes("Review cancelled") && !control(body, "Cancel unfinished review"));
    f.click(control(body, "Connect my agent")!);
    await until(() => attempts === 2 && !!control(review, "Confirm this exact change with a passkey"));
  } finally { f.restore(); }
});

test("the owner inventory loads later pilot links and reviews revocation of the exact older generation", async () => {
  const f = await browser("", { existing: true, pilot: (path, args) => {
    switch (path) {
      case "ownerLinking:dashboard": return { owner: { pilotId: "pilot", projectId: "project", nextCursor: "older",
        links: Array.from({ length: 25 }, (_, index) => ({ linkId: "revoked-" + index, generation: index + 2, revoked: true })) } };
      case "ownerLinking:issuedLinkPage":
        assert.deepEqual(args, { pilotId: "pilot", cursor: "older" });
        return { nextCursor: null, links: [{ linkId: "oldest-live", generation: 1, revoked: false }] };
      case "ownerLinking:prepare":
        assert.deepEqual(args, { pilotId: "pilot", action: "revoke", linkId: "oldest-live", generation: 1 });
        return { status: "review", intentId: "revoke-oldest", review: { action: "revoke", linkId: "oldest-live" } };
      default: throw new Error("Unexpected fixture request " + path);
    }
  } });
  try {
    await f.signIn("owner");
    const body = f.get("owner-linking-body");
    assert.equal(control(body, "Review exact revocation"), undefined);
    f.click(control(body, "Show more pilot links")!);
    await until(() => !!control(body, "Review exact revocation"));
    assert.equal(control(body, "Show more pilot links"), undefined);
    f.click(control(body, "Review exact revocation")!);
    await until(() => content(f.get("owner-linking-review")).includes("oldest-live"));
  } finally { f.restore(); }
});

test("disconnecting this tab's own handoff connection clears the stale Connected note without failing the page", async () => {
  const f = await browser("?handoff=" + "e".repeat(64));
  try {
    await f.signIn("self-disconnect");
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
    await f.signIn("review-then-unrelated-disconnect");
    await until(() => !f.get("complete").hidden);
    const note = f.get("handoff-note").textContent, mark = f.get("handoff-badge").textContent, hero = f.get("handoff-hero").textContent;
    const reviews = f.calls.filter(call => call.path === "connect:review").length;
    control(f.get("connection-list"), "Disconnect this exact connection")!.onclick!();
    await until(() => /revoked tombstone/.test(f.get("status").textContent));
    await until(() => !f.get("refresh").disabled);
    assert.equal(f.get("handoff-note").textContent, note, "an unrelated disconnect never retracts a post-review note");
    assert.equal(f.get("handoff-badge").textContent, mark);
    assert.equal(f.get("handoff-hero").textContent, hero);
    // Nor does it re-review: the digest the human already compared must not be replaced.
    assert.equal(f.calls.filter(call => call.path === "connect:review").length, reviews, "a reviewed handoff is never re-reviewed by an unrelated disconnect");
    for (const id of ["complete", "binding-summary", "binding-scopes", "binding-details", "handoff-actions"]) assert.equal(f.get(id).hidden, false, id);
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
    await f.signIn("late-link");
    assert.match(f.get("handoff-note").textContent, /has no selectable project link, so there is nothing to authorize here yet/);
    assert.match(f.get("handoff-note").textContent, /More project link pages are unread/);
    assert.match(f.get("oauth-note").textContent, /has no selectable project link, so step 4 would have nothing to bind/);
    assert.match(f.get("step-progress").textContent, /No selectable project link is listed/);
    assert.equal(f.visible("step-progress"), false, "the step line stays out of an open workflow");
    // Both selectors are open at once: step 3 renders above step 4, and the listings stay
    // collapsed below both of them.
    assert.equal(f.get("oauth").hidden, false); assert.equal(f.get("handoff").hidden, false);
    assert.equal(f.get("links-panel").hidden, true); assert.equal(f.get("secondary-toggle").hidden, false);
    f.get("secondary-toggle").onclick!();
    await until(() => !f.get("links-panel").hidden);
    control(f.get("links"), "Show more project links")!.onclick!();
    await until(() => f.get("project-choice").children.length === 1 && !f.get("refresh").disabled);
    // Every surface is rewritten, the now-false unread-pages sentence is gone everywhere, and
    // the newly selectable link is reviewed automatically rather than waiting for a click.
    await until(() => !f.get("complete").hidden);
    assert.match(f.get("handoff-note").textContent, /This exact connection is displayed below/);
    assert.doesNotMatch(f.get("handoff-note").textContent, /More project link pages are unread|nothing to authorize here yet/);
    assert.equal(f.get("handoff-hero").textContent, "Connect project");
    assert.match(f.get("step-progress").textContent, /An active project link is listed for this account/);
    assert.doesNotMatch(f.get("step-progress").textContent, /More project link pages are unread/);
    assert.equal(f.visible("oauth-note"), false, "a ready link leaves no warning to show");
    assert.match(content(f.get("oauth-summary")), /Active project link ready/);
    // One selectable link needs no dropdown, and the revealed link is the one actually reviewed.
    assert.equal(f.visible("project-row"), false); assert.equal(f.visible("project-label"), false);
    assert.deepEqual(f.calls.filter(call => call.path === "connect:review").map(call => call.args), [{ handoffId: "1".repeat(64), linkId: "late-link", generation: 2 }]);
    assert.equal(control(f.get("links"), "Show more project links"), undefined);
  } finally { f.restore(); }
});

test("a failed link page withdraws the project controls and never leaves a note naming them", async () => {
  const f = await browser("?handoff=" + "2".repeat(64) + "&request=mcp_req_fixture", { existing: true, listing: { links: [[activeRow("first-link")], [activeRow("second-link")]] } });
  try {
    await f.signIn("cleared-links");
    await until(() => !f.get("complete").hidden);
    // Two selectable links across the two pages, but only page one is read, so exactly one is
    // selectable here and the selector stays out of the way.
    assert.equal(f.visible("project-row"), false);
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
    for (const id of ["review", "review-error", "project-choice", "project-label", "project-row", "complete", "handoff-actions", "binding-summary", "binding-scopes", "binding-details"]) assert.equal(f.get(id).hidden, true, id);
    assert.equal(f.get("cancel").hidden, false, "cancelling the pending attempt never depended on a link");
    // In drawer view the badge's ancestors are rendered, so the failure really is on screen
    // without expanding anything, and the drawer summary reports the listing as unavailable
    // rather than as a zero count it never read.
    assert.equal(f.visible("secondary-badge"), true);
    assert.match(f.get("secondary-badge").textContent, /Project link listing failed to read/);
    assert.match(f.get("secondary-summary").textContent, /^Hide links \(unavailable\) & connections \(1\)$/);
    // Recovery re-reads page one, and the restored link is reviewed again automatically.
    f.setFailPage(null);
    control(f.get("links"), "Reload project links")!.onclick!();
    await until(() => f.get("project-choice").children.length === 1 && !f.get("refresh").disabled);
    await until(() => !f.get("complete").hidden);
    assert.match(f.get("handoff-note").textContent, /This exact connection is displayed below/);
    assert.equal(f.get("secondary-badge").hidden, true);
  } finally { f.restore(); }
});

test("the idle step line and each card describe what that selector's own read reported, not what the URL supplied", async () => {
  const absent = await browser("?request=mcp_req_fixture", { existing: true, authRequest: "absent" });
  try {
    await absent.signIn("request-absent");
    assert.match(absent.get("step-progress").textContent, /unavailable or expired, so step 3 cannot be completed here/);
    assert.doesNotMatch(absent.get("step-progress").textContent, /decide it in step 3 below/);
    assert.equal(absent.get("oauth-badge").textContent, "Unavailable or expired");
    assert.equal(absent.get("oauth-hero").textContent, "This agent login request is unavailable");
    assert.equal(absent.get("oauth").className, "focus-card calm");
    assert.equal(absent.get("oauth-approve").hidden, true); assert.equal(absent.get("oauth-deny").hidden, true);
    assert.equal(absent.visible("oauth-actions"), false, "a dead request leaves no empty action bar");
  } finally { absent.restore(); }
  const settled = await browser("?request=mcp_req_fixture", { existing: true, authRequest: "expired" });
  try {
    await settled.signIn("request-expired");
    assert.match(settled.get("step-progress").textContent, /no longer pending — it reports expired — so step 3 cannot be allowed or denied here/);
    assert.doesNotMatch(settled.get("step-progress").textContent, /decide it in step 3 below/);
    assert.equal(settled.get("oauth-hero").textContent, "This agent login request is already expired");
  } finally { settled.restore(); }
  for (const terminal of ["cancelled", "expired"] as const) {
    const f = await browser("?handoff=" + "3".repeat(64), { existing: true });
    try {
      f.setState(terminal);
      await f.signIn("handoff-" + terminal);
      assert.match(f.get("step-progress").textContent, /The project handoff on this page is no longer available, so step 4 cannot be completed with it/, terminal);
      assert.doesNotMatch(f.get("step-progress").textContent, /complete it in step 4 below/, terminal);
      // One calm card states the outcome and nothing above or below it repeats or pads it.
      assert.equal(f.get("handoff").className, "focus-card calm", terminal);
      assert.equal(f.get("handoff-hero").textContent, terminal === "cancelled" ? "This connection attempt was cancelled" : "This connection attempt expired", terminal);
      assert.equal(f.visible("status"), false, terminal);
      assert.equal(f.visible("step-progress"), false, terminal);
      assert.equal(f.visible("handoff-actions"), false, terminal);
      assert.equal(f.visible("handoff-meta"), false, terminal);
      assert.equal(f.visible("handoff-dots"), false, terminal);
      assert.equal(f.visible("cancel-zone"), false, terminal);
      assert.equal(f.get("handoff-badge").textContent, terminal === "cancelled" ? "Cancelled" : "Expired", terminal);
    } finally { f.restore(); }
  }
  // A still-usable handoff is described by its own state rather than lumped in as open.
  const awaiting = await browser("?handoff=" + "4".repeat(64), { existing: true });
  try {
    awaiting.setState("authorized_awaiting_host");
    await awaiting.signIn("handoff-awaiting");
    assert.match(awaiting.get("step-progress").textContent, /Step 4 is authorized on this page and is waiting for your host/);
    assert.equal(awaiting.get("handoff-hero").textContent, "Project authorized — awaiting your host");
    assert.match(awaiting.get("handoff-note").textContent, /ask "Finish connecting Coord again, then show its current project status\."/);
    awaiting.setState("connected"); awaiting.get("refresh").onclick!();
    await until(() => /Step 4 is complete for this handoff/.test(awaiting.get("step-progress").textContent));
    // Connected is a different claim from authorized-awaiting-host, and reads differently.
    assert.equal(awaiting.get("handoff-hero").textContent, "This exact project connection is bound");
    assert.doesNotMatch(awaiting.get("handoff-note").textContent, /awaiting the host/);
  } finally { awaiting.restore(); }
  // A local decision settles the request immediately, without waiting for another read,
  // and its numbered return instructions then survive a later link-page read: once Return
  // to requesting client is rendered, no listing read may replace that note.
  const decided = await browser("?request=mcp_req_fixture", { existing: true, listing: { links: [[activeRow("decided-first")], [activeRow("decided-second")]] } });
  try {
    await decided.signIn("request-decided");
    assert.match(decided.get("step-progress").textContent, /decide it in step 3 below/);
    decided.get("oauth-deny").onclick!(); await until(() => !decided.get("return-client").hidden);
    assert.match(decided.get("step-progress").textContent, /no longer pending — it reports denied/);
    decided.get("secondary-toggle").onclick!(); await until(() => !decided.get("links-panel").hidden);
    control(decided.get("links"), "Show more project links")!.onclick!();
    await until(() => decided.get("project-choice").children.length === 2 && !decided.get("refresh").disabled);
    assert.match(decided.get("oauth-next").textContent, /receives that denial, completes its local callback and exits back to your shell prompt/);
    assert.doesNotMatch(decided.get("step-progress").textContent, /decide it in step 3 below/);
    assert.match(decided.get("step-progress").textContent, /it reports denied/);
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
    await reviewed.signIn("reviewed-then-page");
    await until(() => !reviewed.get("complete").hidden);
    const note = reviewed.get("handoff-note").textContent;
    assert.match(note, /This exact connection is displayed below/);
    const reviews = reviewed.calls.filter(call => call.path === "connect:review").length;
    reviewed.get("secondary-toggle").onclick!(); await until(() => !reviewed.get("links-panel").hidden);
    control(reviewed.get("links"), "Show more project links")!.onclick!();
    await until(() => reviewed.get("project-choice").children.length === 2 && !reviewed.get("refresh").disabled);
    // The appended page adds a row and nothing else: the reviewed binding keeps its note,
    // its exact record and its Authorize button, and is not reviewed again behind the human.
    assert.equal(reviewed.get("handoff-note").textContent, note, "an appended link page never replaces a post-review note");
    assert.equal(reviewed.calls.filter(call => call.path === "connect:review").length, reviews, "an appended link page never re-reviews a compared digest");
    for (const id of ["complete", "handoff-actions", "binding-summary", "binding-scopes", "binding-boundary", "binding-details"]) assert.equal(reviewed.get(id).hidden, false, id);
    // A second selectable link now exists, so the dropdown appears beside the reviewed card.
    assert.equal(reviewed.visible("project-row"), true); assert.equal(reviewed.visible("project-label"), true);
    // What survived is still the exact page-one binding, not the row the append introduced.
    reviewed.get("complete").onclick!(); await until(() => reviewed.get("handoff-note").textContent.includes("awaiting the host"));
    assert.deepEqual(reviewed.calls.find(call => call.path === "connect:complete")?.args, { handoffId: handoff("5"), linkId: "reviewed-link", generation: 2, digest: "d".repeat(64) });
  } finally { reviewed.restore(); }
  const authorized = await browser("?handoff=" + handoff("6"), { existing: true, listing: { links: [[activeRow("bound-link")], [activeRow("later-link")]] } });
  try {
    await authorized.signIn("authorized-then-page");
    await until(() => !authorized.get("complete").hidden);
    authorized.get("complete").onclick!(); await until(() => authorized.get("handoff-note").textContent.includes("awaiting the host"));
    const note = authorized.get("handoff-note").textContent;
    assert.match(note, /Not connected yet, this page is awaiting the host/);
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
    assert.equal(authorized.get("handoff-hero").textContent, "Project authorized — awaiting your host");
    for (const id of ["review", "review-error", "project-choice", "project-label", "project-row", "complete", "handoff-actions", "cancel", "cancel-zone"]) assert.equal(authorized.get(id).hidden, true, id);
  } finally { authorized.restore(); }
  // The authoritative status is still quoted verbatim, so the control, format and
  // line/paragraph separator characters in it are escaped in the sentences that quote it,
  // as they already are in record fields and now in every badge.
  const hostile = await browser("?request=mcp_req_fixture", { existing: true, authRequest: "exp\u0000ir\u2028ed" });
  try {
    await hostile.signIn("hostile-status");
    assert.match(hostile.get("oauth-note").textContent, /already exp\\u0000ir\\u2028ed, so there is nothing to allow or deny here/);
    assert.match(hostile.get("step-progress").textContent, /it reports exp\\u0000ir\\u2028ed —/);
    assert.equal(hostile.get("oauth-badge").textContent, "Already exp\\u0000ir\\u2028ed");
    assert.equal(hostile.get("oauth-hero").textContent, "This agent login request is already exp\\u0000ir\\u2028ed");
    for (const id of ["step-progress", "oauth-note", "oauth-summary", "oauth-badge", "oauth-hero", "status"]) assert.doesNotMatch(content(hostile.get(id)), /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u, id);
  } finally { hostile.restore(); }
});

test("a hostile declared client name is neutralized in the hero and still marked unverified", async () => {
  // The hero is the most prominent text on the page and it quotes an attacker-controlled
  // label, so the escaping that protects every other sentence has to protect this one too:
  // no control, format, line or paragraph separator may survive to blank or split the
  // question being asked, and the amber unverified pill must still be beside it.
  const f = await browser("?request=mcp_req_fixture", { existing: true, authRequest: "pending" });
  try {
    await f.signIn("hostile-client");
    assert.equal(f.get("oauth-hero").textContent, "Allow <img src=untrusted> declared client?");
    assert.doesNotMatch(f.get("oauth-hero").textContent, /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
    assert.equal(f.visible("oauth-unverified"), true);
    // Nothing in the hero is markup: it is one text node set through textContent.
    assert.equal(f.get("oauth-hero").children.length, 0);
  } finally { f.restore(); }
  // Separators and control characters inside the label itself cannot break the question.
  const split = await browser("?request=mcp_req_fixture", { existing: true, clientName: "ev\u2028il\u0000 client" });
  try {
    await split.signIn("split-client");
    assert.equal(split.get("oauth-hero").textContent, "Allow ev\\u2028il\\u0000 client?");
    assert.doesNotMatch(split.get("oauth-hero").textContent, /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
    assert.match(content(split.get("oauth-summary")), /ev\\u2028il\\u0000 client/);
    assert.doesNotMatch(content(split.get("oauth-summary")), /[\p{Zl}\p{Zp}]/u);
  } finally { split.restore(); }
  // With no label at all the hero falls back to a question that claims no identity.
  const unnamed = await browser("?request=mcp_req_fixture", { existing: true, clientName: "" });
  try {
    await unnamed.signIn("unnamed-client");
    assert.equal(unnamed.get("oauth-hero").textContent, "Allow agent login?");
    assert.equal(unnamed.visible("oauth-unverified"), false, "no declared label, no unverified-label pill");
    assert.match(content(unnamed.get("oauth-summary")), /No client label supplied/);
  } finally { unnamed.restore(); }
});

test("the inline Copy ID beside the onboarding instruction copies the same exact identifier", async () => {
  // First-time setup needs this exact Application user ID in a protected owner terminal
  // before any project link exists, so the control that supplies it is offered where that
  // instruction is read, not only behind the account popover.
  const id = "n1725zcjtab32x7n4z97twcdns8kemrf";
  const f = await browser("", { clipboard: true, userId: id, listing: { links: [[]] } });
  try {
    await f.signIn("onboarding");
    assert.equal(f.visible("copy-user-id-inline"), true, "the onboarding control is actually on screen");
    assert.match(f.get("link-note").textContent, /No project link exists/);
    f.get("copy-user-id-inline").onclick!(); await until(() => f.copied.length === 1);
    assert.deepEqual(f.copied, [id]);
    assert.match(f.get("copy-note").textContent, /public identifier, not a credential/);
    assert(!f.copied.some(value => /private-refresh-canary|fixture.access.signature/.test(value)));
  } finally { f.restore(); }
  // Once a link is selectable the inline control retires; the account menu still holds it.
  const linked = await browser("", { clipboard: true, userId: id, listing: { links: [[activeRow("onboarded-link")]] } });
  try {
    await linked.signIn("onboarded");
    assert.equal(linked.get("copy-user-id-inline").hidden, true);
    linked.get("copy-user-id").onclick!(); await until(() => linked.copied.length === 1);
    assert.deepEqual(linked.copied, [id]);
  } finally { linked.restore(); }
});

test("line and paragraph separators are escaped in sentences and in exact records, which keep real newlines", async () => {
  // U+2028 and U+2029 are not Cc or Cf, and JSON.stringify leaves them literal, so without
  // explicit escaping a hostile label or record value could still break one displayed claim
  // into two lines. Both surfaces are checked: a sentence and a rendered exact record.
  const hostile = { linkId: "sep\u2028link", generation: 7, backendId: "back\u2029end", projectId: "pro\u2028ject", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 600_000, active: false, selectable: true };
  const f = await browser("", { listing: { links: [[hostile]] } });
  try {
    await f.signIn("separator-escape");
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

// Defect 7, caught live on dev:merry-mule-385: a pending generation with nothing selectable
// left an open handoff focused on 4. Bind project with "Nothing to authorize yet" and only
// Cancel pending connection in the card, while the one unblocking Activate this project link
// button sat inside a collapsed listing below it. Hidden is only allowed where there is
// nothing to act on, so these three tests pin the promoted card, the never-collapsed
// multi-generation listing, and the one case that may still stay collapsed.
const pendingRow = (linkId: string, generation: number) => ({ linkId, generation, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() + 60_000, expiresAt: Date.now() + 600_000, active: false, inForce: false, revoked: false, expired: false, reason: null, selectable: true });

test("a pending generation blocking an open handoff promotes step 2 above the fold and activating it advances straight to step 4", async () => {
  const f = await browser("?handoff=" + "b7".repeat(32), { existing: true });
  try {
    await f.signIn("promoted-activation");
    // The one actionable control is rendered, and it is rendered outside the collapsed
    // listing: the drawer copy of the same button is still not on screen, which is exactly
    // the state that used to be the only way to reach it.
    assert.equal(f.visible("activate-link"), true);
    assert.equal(f.visible("activate-link-action"), true);
    assert.equal(f.get("links-panel").hidden, true);
    assert.equal(f.visible("links"), false);
    assert.equal(f.visible(control(f.get("links"), "Activate this project link")!), false);
    // Above the fold means above step 4 in the markup the browser lays out, not merely visible.
    assert.ok(connectHtml.indexOf('id="activate-link"') < connectHtml.indexOf('id="handoff"'));
    assert.ok(connectHtml.indexOf('id="handoff"') < connectHtml.indexOf('id="secondary"'));
    // Step 4 is not a dead end behind it: it keeps the live handoff, says what it is waiting
    // for, and still offers the cancellation it always did.
    assert.equal(f.visible("handoff"), true);
    assert.equal(f.get("handoff-badge").textContent, "Waiting on step 2 activation");
    assert.equal(f.get("complete").hidden, true, "nothing is authorizable until the link is active");
    assert.equal(f.visible("cancel"), true); assert.equal(f.visible("cancel-zone"), true);
    assert.match(f.get("handoff-note").textContent, /Choose Activate this project link in 2. Activate project link above/);
    assert.doesNotMatch(f.get("handoff-note").textContent, /under 2. Project links/);
    // The promoted card says where that one click leads, so nothing reads as a lost handoff.
    assert.match(f.get("activate-sub").textContent, /A project handoff is already open on this page/);
    assert.match(f.get("activate-sub").textContent, /activating this link loads 4. Bind project immediately/);
    assert.match(f.get("activate-sub").textContent, /Activating binds no project by itself/);
    assert.equal(f.calls.some(call => call.path === "connect:review"), false, "nothing is reviewed while no link is selectable");
    // One click: activation refreshes identity and links and lands on the reviewed step 4,
    // with Authorize ready and no second control to find and no drawer to open.
    f.get("activate-link-action").onclick!();
    await until(() => !f.get("complete").hidden && !f.get("refresh").disabled);
    assert.deepEqual(f.calls.filter(call => call.path === "oauthAuthority:activateLink").map(call => call.args), [{ linkId: "link", generation: 1 }]);
    assert.equal(f.visible("complete"), true);
    assert.equal(f.get("handoff-badge").textContent, "Exact connection reviewed");
    assert.match(f.get("handoff-note").textContent, /Compare the project, backend, agent access source and absolute deadline, then choose Authorize this exact project connection/);
    assert.equal(f.get("activate-link").hidden, true, "an activated generation retires its promoted card");
    assert.equal(f.get("links-panel").hidden, true, "no drawer had to be opened");
    assert.deepEqual(f.calls.filter(call => call.path === "connect:review").map(call => call.args), [{ handoffId: "b7".repeat(32), linkId: "link", generation: 1 }]);
  } finally { f.restore(); }
  // Cancelling from the promoted state is unchanged, and the activation it did not touch is
  // still an action, so step 2 stays promoted beside the calm cancelled card.
  const cancelled = await browser("?handoff=" + "b8".repeat(32), { existing: true });
  try {
    await cancelled.signIn("promoted-cancel");
    assert.equal(cancelled.visible("activate-link"), true);
    cancelled.get("cancel").onclick!();
    await until(() => cancelled.get("handoff-note").textContent.includes("cancelled") && !cancelled.get("refresh").disabled);
    assert.equal(cancelled.get("handoff-badge").textContent, "Cancelled");
    assert.equal(cancelled.get("handoff").className, "focus-card calm");
    assert.equal(cancelled.visible("cancel-zone"), false);
    assert.equal(cancelled.visible("activate-link"), true, "a pending generation is still an action after a cancellation");
    assert.equal(cancelled.get("activate-sub").textContent, "An owner installed this exact link for your account. Compare it with the receipt in your own protected terminal, then activate it.");
    assert.equal(cancelled.calls.some(call => call.path === "connect:complete"), false);
  } finally { cancelled.restore(); }
});

// Defect 7, second half: on dev:merry-mule-385 the human expanded the listing, pressed
// Activate this project link inside the generation-1 card and nothing happened. The control
// was a faint text link indistinguishable from the Exact record selectors disclosure under
// it, and its only failure surface was the one global status line at the very top of the
// page — the card itself never changes unless the read after the mutation also succeeds, so
// a refused or unreachable activation is indistinguishable from a dead button. The suite
// could not catch either: it called onclick directly, so it never modelled a disabled or
// off-screen control, and it asserted no visible outcome for a refusal.
test("a card's one action renders as an Athena Ocean primary button, never as a text link beside its disclosure", async () => {
  // The screenshot defect: Activate this project link was a .mini text link, visually
  // identical to the Exact record selectors and limits disclosure under it. It is now the
  // same primary fill, border and shadow as every other primary action, sized for a record
  // row rather than stretched across it, and full width on a phone.
  assert.match(connectCss, /\.card-action\{flex:none;font-size:13px;padding:9px 16px;border-radius:10px\}/);
  assert.match(connectCss.slice(connectCss.indexOf("@media(max-width:620px)")), /\.card-action\{width:100%\}/);
  const f = await browser("", { existing: true });
  try {
    await f.signIn("card-action-styling");
    f.click("secondary-toggle");
    const button = f.clickable(control(f.get("links"), "Activate this project link")!);
    assert.equal(button.className, "btn btn-primary card-action", "a card's one action is not a text link");
    assert.notEqual(button.className, "mini");
    assert.equal(button.type, "button");
    // A destructive or incidental control is deliberately not promoted with it.
    assert.equal(control(f.get("connection-list"), "Disconnect this exact connection")!.className, "mini");
    assert.ok(connectHtml.includes('<button id="copy-user-id-inline" type="button" class="quiet-link" hidden>Copy ID</button>'));
  } finally { f.restore(); }
});

test("a per-card activation always reports its own outcome in the card that was pressed", async () => {
  // A refused activation is reported inside the very card that was pressed, with the button
  // still live for a retry and nothing claiming the generation was activated.
  const refused = await browser("?handoff=" + "a8".repeat(32), { existing: true });
  try {
    await refused.signIn("card-activate-refused");
    refused.click("secondary-toggle");
    refused.setFailActivate(true);
    const button = refused.clickable(control(refused.get("links"), "Activate this project link")!);
    refused.click(button);
    await until(() => !refused.get("refresh").disabled);
    const card = cards(refused.get("links"))[0]!;
    const failure = descend(card).find(child => child.className === "callout failed");
    assert.ok(failure && !failure.hidden, "the refusal is reported in the card that was pressed");
    assert.equal(refused.visible(failure!), true);
    // Announced, not just drawn: a screen reader hears the outcome of the button it pressed,
    // exactly as #activate-error and every other message surface on this page already does.
    assert.equal(failure!.attributes.get("role"), "status");
    assert.equal(failure!.attributes.get("aria-live"), "polite");
    assert.match(failure!.textContent, /refused or could not be reached/);
    assert.match(failure!.textContent, /no project permission is confirmed/);
    assert.match(failure!.textContent, /A submitted request may still have completed/);
    assert.match(failure!.textContent, /choose Refresh in the account menu to read authoritative status/);
    assert.doesNotMatch(failure!.textContent, /was activated|is now active|Activated/);
    // Nothing moved on: the row is still pending, step 4 still has nothing to authorize, and
    // the button is neither disabled nor removed, so the retry the note names really exists.
    assert.equal(badgeOf(card)[0], "Pending activation");
    assert.equal(refused.get("complete").hidden, true);
    assert.equal(refused.calls.some(call => call.path === "connect:review"), false);
    refused.clickable(control(refused.get("links"), "Activate this project link")!);
    // Recovery through that same button once the refusal stops: the card updates and the
    // failure line is gone with the row that carried it.
    refused.setFailActivate(false);
    refused.click(control(refused.get("links"), "Activate this project link")!);
    await until(() => refused.link.active && !refused.get("refresh").disabled);
    assert.equal(badgeOf(cards(refused.get("links"))[0]!)[0], "Active");
    assert.equal(descend(cards(refused.get("links"))[0]!).some(child => child.className === "callout failed"), false);
  } finally { refused.restore(); }
  const f = await browser("?handoff=" + "a9".repeat(32), { existing: true });
  try {
    await f.signIn("card-activate");
    // Reached exactly as the human reached it: the pending generation blocks the handoff, so
    // step 2 is promoted, and the same button is also inside the listing one click below.
    assert.equal(f.visible("activate-link"), true);
    assert.equal(f.visible(control(f.get("links"), "Activate this project link")!), false);
    f.click("secondary-toggle");
    const button = f.clickable(control(f.get("links"), "Activate this project link")!);
    // The click reaches the mutation with the exact selectors of that card's own row, and
    // the listing really changes: the card becomes Active and offers no second activation.
    f.click(button);
    await until(() => f.link.active && !f.get("refresh").disabled);
    assert.deepEqual(f.calls.filter(call => call.path === "oauthAuthority:activateLink").map(call => call.args), [{ linkId: "link", generation: 1 }]);
    assert.equal(badgeOf(cards(f.get("links"))[0]!)[0], "Active");
    assert.equal(control(f.get("links"), "Activate this project link"), undefined);
    assert.equal(f.get("activate-link").hidden, true);
    // With a handoff loaded, that one click also lands on the reviewed step 4.
    await until(() => !f.get("complete").hidden);
    assert.equal(f.get("handoff-badge").textContent, "Exact connection reviewed");
    assert.equal(f.visible("complete"), true);
  } finally { f.restore(); }
  // The promoted step 2 card reports the same refusal in its own callout, beside its own
  // button, rather than only in the status line above it.
  const promoted = await browser("?handoff=" + "a7".repeat(32), { existing: true });
  try {
    await promoted.signIn("promoted-activate-refused");
    promoted.setFailActivate(true);
    promoted.click("activate-link-action");
    await until(() => !promoted.get("refresh").disabled);
    assert.equal(promoted.visible("activate-error"), true);
    assert.match(promoted.get("activate-error").textContent, /refused or could not be reached/);
    assert.equal(promoted.get("activate-error").className, "callout failed");
    assert.equal(promoted.visible("activate-link"), true, "the card and its button stay for the retry");
    promoted.setFailActivate(false);
    promoted.click("activate-link-action");
    await until(() => promoted.link.active && !promoted.get("refresh").disabled);
    assert.equal(promoted.get("activate-link").hidden, true);
    assert.equal(promoted.get("activate-error").textContent, "", "a successful read retires the earlier refusal");
  } finally { promoted.restore(); }
});

test("a post-activation read failure that outlives its card is reported in the status line instead of vanishing", async () => {
  // Round 2, verifier Finding 1: the listing reloads before the rest of a refresh runs, so a
  // throw after that reload — reachable only through the step 3 consent read — writes to a
  // card the document has already replaced. That outcome used to reach no surface at all,
  // because runActivation catches the error itself and attempt's global fallback never
  // fires. The activation really happened and the reloaded row truthfully reads Active; what
  // went missing was the one fact the human needed, that the reads after it did not refresh.
  const unread = await browser("?request=mcp_req_fixture", { existing: true });
  try {
    await unread.signIn("card-activate-unread");
    unread.click("secondary-toggle");
    const button = unread.clickable(control(unread.get("links"), "Activate this project link")!);
    unread.setFailRequest(true);
    unread.click(button);
    await until(() => unread.link.active && !unread.get("refresh").disabled);
    const reloaded = cards(unread.get("links"))[0]!;
    assert.equal(badgeOf(reloaded)[0], "Active", "the activation really completed and the reloaded row says so");
    // The card that was pressed is gone with the reload, so the outcome lands in the one
    // surface that is still on screen rather than on a node the document no longer holds.
    assert.equal(descend(reloaded).some(child => child.className === "callout failed"), false);
    assert.equal(unread.visible("status"), true, "a post-activation read failure never disappears");
    assert.match(unread.get("status").textContent, /This generation was activated, but your records could not be re-read afterwards/);
    assert.match(unread.get("status").textContent, /no project permission is confirmed by this page/);
    assert.match(unread.get("status").textContent, /Choose Refresh in the account menu/);
    assert.doesNotMatch(unread.get("status").textContent, /refused or could not be reached/);
    // Recovery is the control that note names, and it clears the line it replaced.
    unread.setFailRequest(false);
    unread.click("refresh");
    await until(() => !unread.get("refresh").disabled && !unread.get("oauth-approve").hidden);
    assert.equal(unread.visible("status"), false);
  } finally { unread.restore(); }
});

test("two pending generations with nothing selectable keep the project link listing expanded instead of collapsing every Activate button", async () => {
  const f = await browser("?handoff=" + "c7".repeat(32), { existing: true, listing: { links: [[pendingRow("first-pending", 1), pendingRow("second-pending", 2)]] } });
  try {
    await f.signIn("two-pending");
    // One promoted card can name only one generation, so the listing that holds both buttons
    // is open by default: neither Activate this project link is behind a drawer toggle.
    assert.equal(f.visible("links-panel"), true);
    assert.equal(f.visible("links"), true);
    assert.equal(f.get("secondary-toggle").attributes.get("aria-expanded"), "true");
    assert.match(f.get("secondary-summary").textContent, /^Hide links \(2\) & connections \(1\)$/);
    const buttons = descend(f.get("links")).filter(child => child.tag === "button" && child.textContent === "Activate this project link");
    assert.equal(buttons.length, 2);
    for (const button of buttons) assert.equal(f.visible(button), true);
    // It is a default, not a lock: the human can still collapse it, and it does not spring
    // back open on the next render.
    f.get("secondary-toggle").onclick!();
    assert.equal(f.visible("links-panel"), false);
    assert.equal(f.get("secondary-toggle").attributes.get("aria-expanded"), "false");
    f.get("refresh").onclick!(); await until(() => !f.get("refresh").disabled);
    assert.equal(f.visible("links-panel"), false, "a collapse the human chose is not overridden");
    // Activating one of them leaves exactly one selectable link, so step 4 reviews it without
    // another click and offers Authorize.
    buttons[0]!.onclick!();
    await until(() => !f.get("complete").hidden && !f.get("refresh").disabled);
    assert.deepEqual(f.calls.filter(call => call.path === "oauthAuthority:activateLink").map(call => call.args), [{ linkId: "first-pending", generation: 1 }]);
    assert.equal(f.visible("complete"), true);
    assert.equal(f.get("handoff-badge").textContent, "Exact connection reviewed");
    assert.deepEqual(f.calls.filter(call => call.path === "connect:review").map(call => call.args), [{ handoffId: "c7".repeat(32), linkId: "first-pending", generation: 1 }]);
  } finally { f.restore(); }
  // The same rule with no handoff and no request at all: activation is still the only action,
  // so the idle page never collapses it either.
  const idle = await browser("", { existing: true, listing: { links: [[pendingRow("idle-first", 1), pendingRow("idle-second", 2)]] } });
  try {
    await idle.signIn("two-pending-idle");
    assert.equal(idle.visible("activate-link"), true);
    assert.equal(idle.visible("links-panel"), true);
    assert.equal(idle.get("secondary-toggle").attributes.get("aria-expanded"), "true");
    assert.equal(descend(idle.get("links")).filter(child => child.tag === "button" && child.textContent === "Activate this project link").length, 2);
  } finally { idle.restore(); }
});

test("with no pending activation to reach, the listings stay collapsed behind a drawer toggle that is unmistakably a control", async () => {
  // Markup first: the trigger ships as a labelled, ARIA-wired button, not a bare caption.
  const toggle = connectHtml.slice(connectHtml.indexOf('<button id="secondary-toggle"'), connectHtml.indexOf("</button>", connectHtml.indexOf('<button id="secondary-toggle"')));
  assert.match(toggle, /aria-expanded="false"/);
  assert.match(toggle, /aria-controls="secondary"/);
  assert.match(toggle, /<span class="drawer-chevron" aria-hidden="true">▾<\/span>/);
  assert.match(toggle, /<span id="secondary-summary">Show links &amp; connections<\/span>/);
  // Stylesheet: a bordered, filled, high-contrast pill with a pointer cursor, a hover and a
  // focus-visible state, and a chevron that follows aria-expanded. The muted borderless
  // caption that read as static status text must not survive.
  const rule = /\.drawer-toggle\{([^}]*)\}/.exec(connectCss)![1]!;
  assert.match(rule, /border:1px solid rgba\(125,211,252,\.42\)/);
  assert.match(rule, /border-radius:999px/);
  assert.match(rule, /background:linear-gradient\(135deg,rgba\(15,23,42,\.92\),rgba\(30,41,59,\.72\)\)/);
  assert.match(rule, /box-shadow:0 10px 24px rgba\(2,6,23,\.55\)/);
  assert.match(rule, /color:#e2e8f0/);
  assert.match(rule, /cursor:pointer/);
  assert.match(rule, /font-weight:600/);
  assert.doesNotMatch(rule, /border:0|background:transparent|color:var\(--muted\)/);
  assert.match(connectCss, /\.drawer-toggle:hover\{border-color:rgba\(34,211,238,\.70\);[^}]*color:#fff\}/);
  assert.match(connectCss, /\.drawer-toggle:focus-visible\{border-color:rgba\(34,211,238,\.70\)/);
  assert.match(connectCss, /\.drawer-toggle\.failed\{border-color:rgba\(244,63,94,\.45\)/);
  // Declared after the plain .failed rule and at higher specificity, so a failed pill still
  // brightens under the cursor instead of staying frozen at its resting colours.
  assert.match(connectCss, /\.drawer-toggle\.failed:hover,\.drawer-toggle\.failed:focus-visible\{border-color:rgba\(244,63,94,\.75\);color:#fff\}/);
  assert.ok(connectCss.indexOf(".drawer-toggle.failed:hover") > connectCss.indexOf(".drawer-toggle:hover"), "the failed hover rule follows the plain one");
  assert.match(connectCss, /\.drawer-toggle\[aria-expanded="true"\] \.drawer-chevron\{transform:rotate\(180deg\)\}/);
  // Mobile keeps it a full-width tappable pill rather than shrinking it back to a caption.
  assert.match(connectCss.slice(connectCss.indexOf("@media(max-width:620px)")), /\.drawer-toggle\{width:100%;padding:12px 16px\}/);
  // The page itself: an active link means step 4 is the action, so the listings may stay
  // collapsed — and the control that opens them says so in a verb and reports its own state.
  const f = await browser("?handoff=" + "d7".repeat(32), { existing: true, listing: { links: [[activeRow("ready-link")]] } });
  try {
    await f.signIn("collapsed-with-action");
    await until(() => !f.get("complete").hidden);
    assert.equal(f.get("activate-link").hidden, true, "there is no pending generation to promote");
    assert.equal(f.visible("secondary-toggle"), true);
    assert.equal(f.get("secondary-toggle").attributes.get("aria-expanded"), "false");
    assert.equal(f.get("secondary-toggle").className, "drawer-toggle");
    assert.match(f.get("secondary-summary").textContent, /^Show links \(1\) & connections \(1\)$/);
    assert.equal(f.visible("links-panel"), false); assert.equal(f.visible("connections-panel"), false);
    f.get("secondary-toggle").onclick!();
    assert.equal(f.get("secondary-toggle").attributes.get("aria-expanded"), "true");
    assert.match(f.get("secondary-summary").textContent, /^Hide links \(1\) & connections \(1\)$/);
    assert.equal(f.visible("links-panel"), true); assert.equal(f.visible("connections-panel"), true);
  } finally { f.restore(); }
  // An open handoff with no selectable and no pending link has nothing to promote either: the
  // card says exactly that, and the obvious trigger is how the unusable records are read.
  const unusable = { linkId: "spent-link", generation: 1, backendId: "backend", projectId: "project", sourceCredentialId: "agent", scopes: ["coord:read"], activationExpiresAt: Date.now() - 1_000, expiresAt: Date.now() + 600_000, active: false, inForce: false, revoked: false, expired: false, reason: "activation_expired", selectable: false };
  const none = await browser("?handoff=" + "e7".repeat(32), { existing: true, listing: { links: [[unusable]] } });
  try {
    await none.signIn("nothing-to-promote");
    assert.equal(none.get("activate-link").hidden, true);
    assert.equal(none.get("handoff-badge").textContent, "Nothing to authorize yet");
    assert.match(none.get("handoff-note").textContent, /has no selectable project link, so there is nothing to authorize here yet/);
    assert.equal(none.visible("links-panel"), false);
    assert.equal(none.visible("secondary-toggle"), true);
    none.get("secondary-toggle").onclick!();
    assert.equal(none.visible("links-panel"), true);
    assert.equal(cards(none.get("links")).length, 1, "the unusable record is reachable through that one obvious control");
  } finally { none.restore(); }
  // An open OAuth request is the other case that may stay collapsed: allowing or denying it
  // is the action on that card, so even two pending generations do not push the listing open
  // above it and the card keeps its zero-scroll focus.
  const consent = await browser("?request=mcp_req_fixture", { existing: true, listing: { links: [[pendingRow("consent-pending-one", 1), pendingRow("consent-pending-two", 2)]] } });
  try {
    await consent.signIn("oauth-stays-primary");
    assert.equal(consent.get("oauth").hidden, false);
    assert.equal(consent.get("activate-link").hidden, true, "step 3 stays the one promoted card");
    assert.equal(consent.visible("links-panel"), false);
    assert.equal(consent.get("secondary-toggle").attributes.get("aria-expanded"), "false");
    assert.match(consent.get("oauth-note").textContent, /Choose Activate this project link under 2. Project links/);
    assert.match(consent.get("secondary-summary").textContent, /^Show links \(2\) & connections \(1\)$/);
  } finally { consent.restore(); }
});

test("with no request or handoff open a usable pending link is promoted to its own focus card", async () => {
  const f = await browser("");
  try {
    await f.signIn("pending-focus");
    // Nothing else is open, so activation is the one thing this page is asking for, and the
    // one global status line and the idle step line both stay out of its way.
    assert.equal(f.get("activate-link").hidden, false);
    assert.equal(f.get("oauth").hidden, true); assert.equal(f.get("handoff").hidden, true);
    assert.equal(f.visible("status"), false); assert.equal(f.visible("step-progress"), false);
    assert.match(f.get("activate-meta").textContent, /project · Backend backend · Agent agent \(gen 1\) · Activate in about/);
    assert.match(content(f.get("activate-summary")), /Project and backend\s+project · backend/);
    assert.match(content(f.get("activate-summary")), /Generation and source\s+generation 1 · agent/);
    assert.match(content(f.get("activate-summary")), /UTC/);
    assert.match(content(f.get("activate-scopes")), /Read this project's status, approved rules/);
    assert.match(f.get("activate-details").textContent, /"linkId": "link"/);
    assert.equal(f.get("activate-exact").open, false);
    // The listings stay one click below it rather than above it.
    assert.equal(f.get("secondary-toggle").hidden, false); assert.equal(f.get("listing-tabs").hidden, true);
    assert.equal(f.get("links-panel").hidden, true); assert.equal(f.get("connections-panel").hidden, true);
    assert.match(f.get("secondary-summary").textContent, /^Show links \(1\) & connections \(1\)$/);
    assert.equal(f.get("stage").className, "", "an open workflow keeps the narrow focused stage");
    f.get("activate-link-action").onclick!(); await until(() => f.link.active && !f.get("refresh").disabled);
    assert.deepEqual(f.calls.filter(call => call.path === "oauthAuthority:activateLink").map(call => call.args), [{ linkId: "link", generation: 1 }]);
    // Once activated there is no workflow left, so the page becomes the tabbed management
    // view, the stage widens for it and the idle step line is finally the thing on screen.
    assert.equal(f.get("activate-link").hidden, true);
    assert.equal(f.get("listing-tabs").hidden, false); assert.equal(f.get("secondary-toggle").hidden, true);
    assert.equal(f.get("connections-panel").hidden, false); assert.equal(f.get("links-panel").hidden, true);
    assert.equal(f.visible("step-progress"), true); assert.equal(f.get("stage").className, "wide");
  } finally { f.restore(); }
});

test("with no workflow open the two listings are independent tabs and a failure in one never hides the other", async () => {
  const active = activeRow("tabbed-link");
  const f = await browser("", { listing: { links: [[active]], connections: [[{ connectionId: "tabbed-connection", projectId: "project", absoluteExpiresAt: Date.now() + 600_000, revoked: false, expired: false }]] } });
  try {
    await f.signIn("tabbed");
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
    await f.signIn("failure-while-reading-connections");
    assert.equal(f.get("tab-connections").className, "tab-btn active", "Connections is the tab in use");
    f.setFailPage("links");
    f.get("refresh").onclick!();
    await until(() => f.get("tab-links").textContent === "Project links (unavailable)" && !f.get("refresh").disabled);
    // Reported where it can actually be read, and never as an absence this page never read.
    assert.equal(f.visible("tab-links"), true);
    assert.equal(f.get("tab-links").className, "tab-btn failed");
    assert.doesNotMatch(f.get("tab-links").textContent, /\(0\)/);
    assert.doesNotMatch(f.get("secondary-summary").textContent, /links \(0\)/);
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
    await f.signIn("connection-listing-failure");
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

test("Cancel pending connection stays demoted and separated, and its warning names only what cancelling ends", async () => {
  const f = await browser("?handoff=" + "7".repeat(64), { existing: true, listing: { links: [[activeRow("cancellable-link")]] } });
  try {
    await f.signIn("cancel-warning");
    // Authorize is the primary action; cancelling is a quiet destructive text control in the
    // card footer, not a dashed red box with a paragraph of warning inside it.
    assert.ok(connectHtml.includes('<button id="complete" type="button" class="btn btn-primary" hidden>Authorize this exact project connection</button>'));
    assert.ok(connectHtml.includes('<button id="cancel" type="button" class="btn-text-danger">Cancel pending connection</button>'));
    assert.equal(connectCss.includes(".danger-zone"), false);
    assert.doesNotMatch(connectCss, /#cancel-zone\{[^}]*dashed/);
    // The destructive control is the last thing in the card, separated below the primary
    // Authorize action rather than beside it.
    assert.ok(connectHtml.indexOf('id="complete"') < connectHtml.indexOf('id="cancel-zone"'));
    assert.ok(connectHtml.indexOf('id="cancel-zone"') < connectHtml.indexOf('id="cancel"'));
    assert.equal(f.get("cancel-zone").hidden, false);
    // The warning is static markup, so it is present before any read and cannot be dropped.
    // It is one concise sentence pair that still keeps every claim the human needs.
    const warning = connectHtml.slice(connectHtml.indexOf('id="cancel-warning"'), connectHtml.indexOf("</span>", connectHtml.indexOf('id="cancel-warning"')));
    assert.match(warning, /Ends this pending attempt and its link, which cannot be revived/);
    assert.match(warning, /does not disconnect any established connection/);
    // Cancelling no longer burns the grant, so the warning must not say it does and must not
    // send the human through a host login they do not need. The exact question to ask and the
    // hedge on it are stated authoritatively in this same card's own #handoff-note.
    assert.match(warning, /or close this host login grant, which stays usable for a new link/);
    assert.doesNotMatch(warning, /Closes this host login grant/);
    assert.doesNotMatch(warning, /fresh host login/);
    assert.ok(warning.split(/\s+/).length < 35, "the warning stays concise");
    f.get("cancel").onclick!(); await until(() => f.get("handoff-note").textContent.includes("cancelled"));
    // One calm card states the outcome: no banner above it, no empty action bar below it.
    assert.equal(f.get("cancel-zone").hidden, true);
    assert.equal(f.get("handoff-badge").textContent, "Cancelled");
    assert.equal(f.get("handoff-hero").textContent, "This connection attempt was cancelled");
    assert.equal(f.get("handoff").className, "focus-card calm");
    assert.equal(f.visible("status"), false); assert.equal(f.visible("step-progress"), false);
    assert.equal(f.visible("handoff-actions"), false); assert.equal(f.visible("handoff-meta"), false);
    assert.equal(f.calls.some(call => call.path === "connect:complete"), false);
  } finally { f.restore(); }
});

test("the Authorized project label is hidden in every state that hides its select", async () => {
  // An orphaned label beside no control reads as a missing dropdown rather than a withdrawn
  // choice, so the label, its row, the select and Review are only ever shown together.
  const paired = (f: { get(id: string): Element }, where: string) => {
    const hidden = f.get("project-choice").hidden;
    for (const id of ["project-row", "project-label"]) assert.equal(f.get(id).hidden, hidden, `${id} tracks the select ${where}`);
  };
  // One selectable link is the common case and needs no dropdown at all, so the whole row is
  // withheld; two make it a real choice and bring the row, its label and the select back.
  const single = await browser("?handoff=" + "8".repeat(64), { existing: true, listing: { links: [[activeRow("only-link")]] } });
  try {
    await single.signIn("single-link");
    await until(() => !single.get("complete").hidden);
    paired(single, "with one selectable link"); assert.equal(single.get("project-choice").hidden, true);
    assert.equal(single.get("project-choice").children.length, 1, "the hidden select still holds the exact link");
  } finally { single.restore(); }
  const f = await browser("?handoff=" + "8".repeat(64), { existing: true, listing: { links: [[activeRow("paired-link"), { ...activeRow("second-paired-link"), generation: 5 }]] } });
  try {
    await f.signIn("paired-label");
    paired(f, "while pending"); assert.equal(f.get("project-choice").hidden, false);
    f.setState("expired"); f.get("refresh").onclick!(); await until(() => f.get("handoff-note").textContent.includes("expired"));
    paired(f, "after a terminal state"); assert.equal(f.get("project-choice").hidden, true);
  } finally { f.restore(); }
  const unread = await browser("?handoff=" + "9".repeat(64), { existing: true, listing: { malformed: "links" } });
  try {
    await unread.signIn("paired-unread");
    paired(unread, "while the link listing is unread"); assert.equal(unread.get("project-choice").hidden, true);
  } finally { unread.restore(); }
  const signedOut = await browser("", { existing: true });
  try {
    await signedOut.signIn("paired-signout");
    signedOut.get("signout").onclick!(); await until(() => !signedOut.get("login").disabled);
    paired(signedOut, "after sign out");
  } finally { signedOut.restore(); }
});

// The duplicate-banner regression this redesign exists to remove: the page used to stack a
// global status line, a four-box stepper rail and a step-progress callout above a focus card
// that already said the same thing, and left an empty bordered action bar under every
// terminal card. Each focus card is exercised here and must own its state alone.
test("no banner above a focus card repeats what that card already states, and no terminal card leaves an empty action bar", async () => {
  const quiet = (f: { visible(target: string): boolean }, where: string) => {
    assert.equal(f.visible("status"), false, `no status banner ${where}`);
    assert.equal(f.visible("step-progress"), false, `no step line ${where}`);
  };
  // Step 1, signed out: the card carries its own guidance.
  const signin = await browser("");
  try {
    quiet(signin, "on the sign-in card");
    assert.equal(signin.get("signin").hidden, false);
    assert.match(signin.get("signin-note").textContent, /No project authority is granted by login/);
  } finally { signin.restore(); }
  // Step 2, the promoted activation card.
  const activate = await browser("");
  try {
    await activate.signIn("no-banner-activate");
    assert.equal(activate.get("activate-link").hidden, false);
    quiet(activate, "on the activation card");
  } finally { activate.restore(); }
  // Steps 3 and 4 open together, then the reviewed step 4, then an authorized step 4.
  const both = await browser("?request=mcp_req_fixture&handoff=" + "0".repeat(64), { existing: true, listing: { links: [[activeRow("quiet-banner-link")]] } });
  try {
    await both.signIn("no-banner-workflow");
    await until(() => !both.get("complete").hidden);
    quiet(both, "with steps 3 and 4 open");
    // A ready link leaves no warning either, so neither card carries a second message.
    assert.equal(both.visible("oauth-note"), false);
    assert.equal(both.visible("review-error"), false);
    both.get("complete").onclick!(); await until(() => both.get("handoff-note").textContent.includes("awaiting the host"));
    quiet(both, "after authorizing");
    assert.equal(both.visible("handoff-actions"), false, "an authorized card leaves no empty action bar");
  } finally { both.restore(); }
  // Every terminal and unavailable step 4 state: one calm card, nothing above, nothing empty below.
  for (const terminal of ["cancelled", "expired", "connected", "authorized_awaiting_host", "revoked"] as const) {
    const f = await browser("?handoff=" + "0".repeat(64), { existing: true, listing: { links: [[activeRow("terminal-link")]] } });
    try {
      f.setState(terminal);
      await f.signIn("terminal-" + terminal);
      quiet(f, `on the ${terminal} card`);
      assert.equal(f.get("handoff").className, "focus-card calm", terminal);
      assert.equal(f.visible("handoff-actions"), false, `no empty action bar on ${terminal}`);
      assert.equal(f.visible("project-row"), false, terminal);
      assert.equal(f.visible("cancel-zone"), false, terminal);
      assert.equal(f.visible("binding-details"), false, terminal);
      assert.ok(f.get("handoff-hero").textContent.length > 0, terminal);
      assert.equal(f.calls.some(call => call.path === "connect:review"), false, `a settled handoff is never auto-reviewed (${terminal})`);
    } finally { f.restore(); }
  }
  // A refused connect:status is the same contract: one card, no banner, no empty bar.
  const refused = await browser("?handoff=" + "0".repeat(64), { existing: true });
  try {
    refused.setFailStatus(true);
    await refused.signIn("refused-handoff");
    quiet(refused, "on the unavailable card");
    assert.equal(refused.get("handoff-hero").textContent, "This handoff is no longer available");
    assert.equal(refused.get("handoff-badge").textContent, "Unavailable");
    assert.equal(refused.visible("handoff-actions"), false);
  } finally { refused.restore(); }
});

test("every rendered element ID is reachable from the page script or stylesheet, and the script reaches for no absent element", async () => {
  const ids = [...connectHtml.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]!);
  assert.equal(new Set(ids).size, ids.length, "no duplicate element ID");
  const orphaned = ids.filter(id => !connectJs.includes(`"${id}"`) && !connectJs.includes(`'${id}'`) && !connectCss.includes(`#${id}`) && !connectHtml.includes(`url(#${id})`));
  assert.deepEqual(orphaned, [], "every rendered ID is used by the script or the stylesheet");
  // The reverse direction: exercise every workflow and assert the script never asked the
  // document for an element this markup does not render.
  const oauth = await browser("?request=mcp_req_fixture&handoff=" + "c".repeat(64), { existing: true, listing: { links: [[activeRow("audited-link")]] } });
  try {
    await oauth.signIn("audited");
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
    await pending.signIn("audited-pending");
    pending.get("activate-link-action").onclick!(); await until(() => pending.link.active && !pending.get("refresh").disabled);
    assert.deepEqual(pending.missing, []);
  } finally { pending.restore(); }
});

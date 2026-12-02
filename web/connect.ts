import { AuthClient } from "@convex-dev/auth/browser";
import { ConvexHttpClient } from "convex/browser";
import { makeFunctionReference } from "convex/server";
import type { Value } from "convex/values";
import { CONNECT_OFFERED_SCOPES, CONNECT_OFFER_SUMMARY, CONNECT_SCOPE_PURPOSE } from "../src/oauth-scopes.js";

type RecordValue = Record<string, unknown>;
type Link = { linkId: string; generation: number; backendId: string; projectId: string; sourceCredentialId: string; scopes: string[]; activationExpiresAt: number; expiresAt: number; active: boolean };
// Every rendered row comes from a page query and carries an explicit selectability verdict.
type PageLink = Link & { selectable: boolean };
type Connection = { connectionId: string; projectId: string; absoluteExpiresAt: number; revoked: boolean; expired: boolean };
// links/connections stay in identity's bounded result for already-open tabs running
// old JavaScript; this code path deliberately ignores them and renders page one from
// connect:linkPage / connect:connectionPage so it holds real cursors from the start.
type Identity = { userId: string; links: Link[]; linksMore: boolean; connections: Connection[]; connectionsMore: boolean };
type Section = "links" | "connections";
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const object = (value: unknown): RecordValue => { if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid response"); return value as RecordValue; };
const show = (id: string, visible: boolean) => { $(id).hidden = !visible; };
const text = (id: string, value: string) => { $(id).textContent = value; };
// Every server-returned string reaches the DOM through textContent, so none of it can
// execute. Control and format characters are still escaped wherever such a string is read
// as part of a sentence, so a status, label or identifier cannot blank, hide or reorder
// the words around it. display keeps real newlines because it renders a record, not a sentence.
const escapeCharacter = (character: string) => `\\u${character.codePointAt(0)!.toString(16).padStart(4, "0")}`;
const cleanText = (value: string) => value.replace(/[\p{Cc}\p{Cf}]/gu, escapeCharacter);
const display = (value: unknown) => JSON.stringify(value, null, 2).replace(/[\p{Cc}\p{Cf}]/gu, character => character === "\n" ? character : escapeCharacter(character));
export function decode64(value: string): Uint8Array<ArrayBuffer> { return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=")), c => c.charCodeAt(0)); }
const encode64 = (value: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(value))).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
export function creationOptions(value: unknown): PublicKeyCredentialCreationOptions {
  const options = object(value), user = object(options.user);
  const descriptors = (items: unknown) => (items as RecordValue[]).map(item => ({ ...item, id: decode64(String(item.id)) }));
  return { ...options, challenge: decode64(String(options.challenge)), user: { ...user, id: decode64(String(user.id)) }, excludeCredentials: descriptors(options.excludeCredentials ?? []) } as unknown as PublicKeyCredentialCreationOptions;
}
export function requestOptions(value: unknown): PublicKeyCredentialRequestOptions {
  const options = object(value);
  return { ...options, challenge: decode64(String(options.challenge)), allowCredentials: ((options.allowCredentials ?? []) as RecordValue[]).map(item => ({ ...item, id: decode64(String(item.id)) })) } as unknown as PublicKeyCredentialRequestOptions;
}
export function credentialResponse(credential: PublicKeyCredential, register: boolean): RecordValue {
  const base = { id: credential.id, rawId: encode64(credential.rawId), type: "public-key", clientExtensionResults: {} };
  if (register) { const response = credential.response as AuthenticatorAttestationResponse; return { ...base, response: { clientDataJSON: encode64(response.clientDataJSON), attestationObject: encode64(response.attestationObject), ...(response.getTransports ? { transports: response.getTransports() } : {}) } }; }
  const response = credential.response as AuthenticatorAssertionResponse;
  return { ...base, response: { clientDataJSON: encode64(response.clientDataJSON), authenticatorData: encode64(response.authenticatorData), signature: encode64(response.signature), ...(response.userHandle ? { userHandle: encode64(response.userHandle) } : {}) } };
}
// The three permissions Connect offers reuse the one shared human-facing definition.
// The remaining five are still described here so an existing wider record keeps an
// accurate description instead of being relabelled, and each says Connect no longer
// offers it for a new connection.
export function scopeDescription(scope: string): string {
  const notOffered = " Connect does not offer this permission for a new connection.";
  if ((CONNECT_OFFERED_SCOPES as readonly string[]).includes(scope)) return CONNECT_SCOPE_PURPOSE[scope]!;
  const descriptions: Record<string, string> = {
    "coord:run": "Participate in separately admitted, qualified tasks: admit eligible tasks, renew leases, record progress and lessons, propose or replan subtasks, and request finalization or resume.",
    "coord:supervise": "Authorize launches, monitor managed runs and report or confirm stops within machine and supervisor role limits.",
    "coord:artifact": "Prepare checkpoints, upload file scans and request publication for authorized runs.",
    "coord:verify": "Independently verify scans, checkpoints and publications; mark artifacts ready and accept verified publications within verifier role limits.",
    "coord:message": "Send, read, acknowledge and resolve coordination messages for authorized runs.",
  };
  const described = descriptions[scope];
  return described === undefined ? `Unrecognized permission: ${scope}. Review the exact request; no additional authority is implied.` : `${described}${notOffered}`;
}
export function expiryDescription(value: unknown, now = Date.now()): string {
  if (typeof value !== "number" || !Number.isFinite(value) || !Number.isFinite(new Date(value).getTime())) return "Expiry unavailable — refresh authoritative status before continuing.";
  const deadline = new Date(value).toISOString().replace("T", " ").replace("Z", " UTC");
  const minutes = Math.ceil((value - now) / 60_000);
  const unit = (count: number, label: string) => `${count} ${label}${count === 1 ? "" : "s"}`;
  const relative = minutes <= 0 ? "deadline reached by this browser's clock" : minutes >= 60 ? `about ${unit(Math.floor(minutes / 60), "hour")} ${unit(minutes % 60, "minute")} remaining` : `about ${unit(minutes, "minute")} remaining`;
  return `${deadline} · ${relative} (browser-clock estimate)`;
}
function stateMessage(state: string): string {
  const states: Record<string, string> = { pending: "Pending: review and authorize the exact project connection.", authorized_awaiting_host: "Project authorized; awaiting the host. This is not connected yet: return to your interactive host chat session (Codex or Claude Code) and ask \"Finish connecting Coord again, then show its current project status.\" Nothing is connected until that host check actually runs.", connected: "Connected: the host bound this exact project and completed a real status read.", cancelled: "This pending connection was cancelled. It cannot be revived; start a new attempt in chat.", expired: "This attempt expired or its authority is unavailable. Start a new attempt in chat.", revoked: "This connection is revoked. Its next protected operation is refused." };
  return states[state] ?? "Connection state is uncertain. Refresh authoritative status before retrying.";
}
// Revocation and the follow-up listing read are independent outcomes: a confirmed revoke
// whose refresh failed must not claim a page-one restart, and no message may name a
// control this page does not render. Every variant says the record is retained, not deleted.
const revokedBase = "This connection is now revoked: its next protected operation is refused. Its record is retained as a revoked tombstone and was not deleted.";
const revokedNote = `${revokedBase} The connection listing restarted at page one; if that revoked record is not shown there, choose Show more connections to read far enough to see it again.`;
const revokedCompleteNote = `${revokedBase} The connection listing restarted at page one and shows the complete set of records, so the revoked record is listed there.`;
const revokedStaleNote = `${revokedBase} Separately, the connection listing could not be refreshed, so this page is not showing current records: choose Reload connections to read the first page again.`;
// Sections 3 and 4 are where the human is actually acting, so each inline note names the
// exact next click or the exact question to ask in an interactive host chat. None of them
// claims a connection the server has not confirmed. The approved note exists because the
// waiting mcp login command and an interactive host chat session are two separate things:
// typing a chat question into the blocked login command completes neither.
const oauthReturnApproved = 'This request is approved in this browser. Two separate steps remain, in this order: (1) Choose Return to the requesting client below now — the terminal that ran codex mcp login or claude mcp login is still blocked waiting for that local callback, and only this click lets it complete and exit back to your shell prompt. (2) Then, at that shell prompt, start an interactive host chat session (run codex or claude) and ask "Finish connecting Coord." in that chat to receive the step 4 project-consent link. Do not type that question into the waiting mcp login command; it is not a chat prompt. OAuth approval alone binds no project.';
const oauthReturnDenied = "This request is denied, so no project connection was authorized. Choose Return to the requesting client below so the blocked codex mcp login or claude mcp login command receives that denial, completes its local callback and exits back to your shell prompt. Start a fresh host login only if you meant to allow it.";
// A disconnect, expiry or withdrawn authority makes connect:status refuse this handoff. The
// note then says exactly that instead of keeping an earlier state claim.
const handoffUnavailableNote = "This handoff's connection is no longer active for Coord: it may have been disconnected here, expired, or had its authority withdrawn. Nothing here claims it is usable. Read its current record under Existing project connections below, or start a new attempt in your interactive host chat.";
// A failed link listing is unread, not empty: no note derived from it may claim a link is
// absent, name a project selector, or send the human to a second account.
const linkListingUnavailable = "The project link listing could not be read, so no project link is shown or selectable and nothing here claims a link is absent. Choose Reload project links in section 2 to read the first page again.";
const reviewedHandoffNote = "This exact connection is displayed below. Compare the project, backend, agent access source and absolute deadline, then choose Authorize this exact project connection. Nothing is bound until that click.";
export async function startConnect(): Promise<void> {
  const configResponse = await fetch("/connect/config", { cache: "no-store", credentials: "omit" });
  if (!configResponse.ok) throw new Error("Connect origin unavailable");
  const config = object(await configResponse.json());
  if (config.siteOrigin !== location.origin || typeof config.backendUrl !== "string" || new URL(config.backendUrl).protocol !== "https:" || new URL(config.backendUrl).origin !== config.backendUrl) throw new Error("Invalid connection origin");
  text("origin", String(config.siteOrigin));
  const namespace = `coord-connect:${config.backendUrl}:`, query = new URLSearchParams(location.search);
  const flowKey = `${namespace}flow`;
  let flow: { request?: string; handoff?: string } = {};
  if (query.has("request") || query.has("handoff")) {
    const request = query.get("request"), handoff = query.get("handoff");
    if (request && request.length <= 256 && /^[A-Za-z0-9_-]+$/.test(request)) flow.request = request;
    if (handoff && handoff.length <= 256 && /^[A-Za-z0-9_-]+$/.test(handoff)) flow.handoff = handoff;
    sessionStorage.setItem(flowKey, JSON.stringify(flow));
  } else { try { flow = object(JSON.parse(sessionStorage.getItem(flowKey) ?? "{}")); } catch { sessionStorage.removeItem(flowKey); } }
  // Capture only opaque flow selectors; authorization codes/state never enter storage or DOM.
  history.replaceState(null, "", location.pathname);
  const anonymous = new ConvexHttpClient(config.backendUrl, { logger: false }), client = new ConvexHttpClient(config.backendUrl, { logger: false });
  const publicMutation = (name: string, args: Record<string, Value>) => anonymous.mutation(makeFunctionReference<"mutation">(name), args);
  const tokenPrefix = `${namespace}auth:`;
  const tokenStorage = { getItem: (key: string) => sessionStorage.getItem(tokenPrefix + key), setItem: (key: string, value: string) => sessionStorage.setItem(tokenPrefix + key, value), removeItem: (key: string) => sessionStorage.removeItem(tokenPrefix + key) };
  const clearTokens = () => { for (let i = sessionStorage.length - 1; i >= 0; i--) { const key = sessionStorage.key(i); if (key?.startsWith(tokenPrefix)) sessionStorage.removeItem(key); } };
  const revokeSession = async (refreshToken: string) => {
    let cancel = () => {};
    try { await Promise.race([publicMutation("authCore:signOut", { refreshToken }).catch(() => undefined), new Promise<void>(resolve => { const timeout = setTimeout(resolve, 2_000); cancel = () => clearTimeout(timeout); })]); }
    finally { cancel(); }
  };
  const auth = new AuthClient({ mode: "spa", storage: tokenStorage, storageNamespace: "session", authApi: { refreshSession: refreshToken => publicMutation("authCore:refreshSession", { refreshToken }) as ReturnType<import("@convex-dev/auth/browser").SpaAuthApi["refreshSession"]>, signOut: revokeSession } });
  let sessionChange = Promise.resolve();
  let returnClientUrl: string | undefined, signedInUserId = "";
  // The last authoritative OAuth request read, kept only so the local decision can be
  // restated in #oauth-summary without re-reading a request that is no longer pending.
  let oauthRequest: RecordValue | undefined;
  // flow.request/flow.handoff only record that a selector was supplied in the URL. These
  // record what its own authoritative read actually reported, so the step callout never
  // claims an open step for a request or handoff that already resolved as unavailable,
  // expired or cancelled. handoffState is the exact server state, or undefined when the
  // read was refused.
  let requestStep: "absent" | "actionable" | "settled" | "unavailable" = "absent", requestStatus = "";
  let handoffStep: "absent" | "actionable" | "settled" | "unavailable" = "absent";
  let handoffState: string | undefined;
  // Held while refresh is still resolving its selectors, so the listing reads inside it do
  // not write guidance from selector state refresh is about to replace. Every other link
  // page read happens outside a refresh and updates guidance immediately.
  let guidanceHeld = false;
  let linksUnavailable = false;
  let generation = 0, controller: AbortController | undefined;
  let ceremony: { username: string; step: "register" | "authenticate"; options: unknown } | undefined;
  let reviewed: { linkId: string; generation: number; digest: string } | undefined;
  const busy = (value: boolean) => { for (const button of document.querySelectorAll<HTMLButtonElement | HTMLInputElement | HTMLSelectElement>("button,input,select")) button.disabled = value; $("signout").removeAttribute("disabled"); if (controller) $("abort").removeAttribute("disabled"); };
  const attach = async (force = false) => { const token = await auth.fetchAccessToken({ forceRefreshToken: force }); if (!token) throw new Error("Sign in required"); client.setAuth(token); };
  const read = async (name: string, args: Record<string, Value> = {}) => { await attach(); return client.query(makeFunctionReference<"query">(name), args); };
  const mutate = async (name: string, args: Record<string, Value>) => { await attach(); return client.mutation(makeFunctionReference<"mutation">(name), args); };
  const action = async (name: string, args: Record<string, Value>) => { await attach(); return client.action(makeFunctionReference<"action">(name), args); };
  const attempt = async (operation: (epoch: number) => Promise<void>) => {
    const epoch = generation; busy(true);
    try { await operation(epoch); }
    catch { if (epoch === generation) text("status", "Outcome uncertain or request unavailable. No new permission is confirmed here. Refresh status before retrying; a submitted action may already have completed."); }
    finally { if (epoch === generation) busy(false); }
  };
  function item(parent: HTMLElement, details: unknown, fields: [string, string][], scopes: unknown, label?: string, callback?: () => void) {
    const card = document.createElement("div"); card.className = "item";
    const readable = document.createElement("div"); readable.className = "summary"; decisionSummary(readable, fields, scopes); card.append(readable);
    const exact = document.createElement("details"), title = document.createElement("summary"), pre = document.createElement("pre");
    title.textContent = "Exact record selectors and limits"; pre.textContent = display(details); exact.append(title); exact.append(pre); card.append(exact);
    if (label && callback) { const button = document.createElement("button"); button.type = "button"; button.className = "secondary"; button.textContent = label; button.onclick = callback; card.append(button); }
    parent.append(card);
  }
  function decisionSummary(target: string | HTMLElement, fields: [string, string][], scopes: unknown) {
    const parent = typeof target === "string" ? $(target) : target; parent.replaceChildren();
    const list = document.createElement("dl");
    for (const [label, value] of fields) { const term = document.createElement("dt"), detail = document.createElement("dd"); term.textContent = label; detail.textContent = cleanText(value); list.append(term); list.append(detail); }
    parent.append(list);
    if (scopes === undefined) return;
    const heading = document.createElement("h3"); heading.textContent = "Permitted operations";
    const permissions = document.createElement("ul");
    for (const scope of Array.isArray(scopes) ? scopes : []) { const item = document.createElement("li"); item.textContent = cleanText(scopeDescription(String(scope))); permissions.append(item); }
    if (!permissions.children.length) { const item = document.createElement("li"); item.textContent = "No operations are listed. Refresh authoritative status before continuing."; permissions.append(item); }
    parent.append(heading); parent.append(permissions);
  }
  const oauthSummary = (details: RecordValue, status: string) => decisionSummary("oauth-summary", [["Requesting client (unverified label)", typeof details.clientName === "string" ? details.clientName : "No client label supplied"], ["Request status", status], ["Callback destination", typeof details.redirectUri === "string" ? details.redirectUri : "No redirect supplied"]], details.scopes);
  const hideReview = () => { reviewed = undefined; show("binding-summary", false); show("binding-boundary", false); show("binding-details", false); ($("binding-details") as HTMLDetailsElement).open = false; show("complete", false); };
  // Links and connections page independently: one section's failure or volume never
  // disables the other, and Disconnect stays reachable when link listing fails.
  const selectableLinks = new Map<string, Link>();
  const cursors: Record<Section, string | null> = { links: null, connections: null };
  const counts = { links: 0, usable: 0, connections: 0 };
  const footers: Record<Section, HTMLElement> = { links: document.createElement("div"), connections: document.createElement("div") };
  const connectionNote = document.createElement("p");
  for (const key of ["links", "connections"] as const) footers[key].className = "actions";
  connectionNote.hidden = true;
  // Inline guidance reads the link rows actually rendered for this signed-in user. It
  // describes only the pages read so far and says so while a cursor is still open, so an
  // unread page is never reported as an absence and no note implies live authority.
  const availability = () => linksUnavailable ? "unavailable" as const : selectableLinks.size ? "active" as const : counts.usable ? "pending" as const : "none" as const;
  const unreadLinkPages = () => cursors.links ? " More project link pages are unread: choose Show more project links in section 2 to continue reading your exact recorded links." : "";
  // One sentence, two entry points: an owner link plan is recorded against one exact
  // Application user ID, and an OAuth grant stays bound to whoever approves it, so a link
  // installed for another username is reached by signing that account in, never by moving
  // this grant.
  const otherAccount = "If the link was installed for another username or account, start a fresh host mcp login signed in as that account: an OAuth grant stays bound to the user who approved it and cannot be moved to another Application user ID.";
  // A status this page did not expect is still reported verbatim rather than guessed at,
  // so no vocabulary assumption can turn a decided or dead request into an open step.
  const requestSentence = () => requestStep === "actionable" ? "An agent authorization request is open on this page, so continue with step 3 below."
    : requestStep === "settled" ? `The agent authorization request on this page is no longer pending — it reports ${cleanText(requestStatus)} — so step 3 cannot be allowed or denied here.`
    : "The agent authorization request on this page is unavailable or expired, so step 3 cannot be completed here: run a fresh host login to produce a new request.";
  const handoffSentence = () => handoffState === "pending" ? "A project handoff is open on this page, so continue with step 4 below."
    : handoffState === "authorized_awaiting_host" ? "Step 4 is authorized on this page and is waiting for your host, so nothing further happens here until that host check runs."
    : handoffState === "connected" ? "Step 4 is complete for this handoff and a real host status read confirmed it."
    : "The project handoff on this page is no longer available, so step 4 cannot be completed with it: start a new attempt in your interactive host chat.";
  // Each present selector describes its own resolved state, so neither is implied by the
  // other and a decided or dead selector is never reported as an open step.
  const stepProgress = () => {
    const where = availability() === "unavailable" ? linkListingUnavailable : availability() === "active" ? "Section 2 lists an active project link for this account." : availability() === "pending" ? "Section 2 lists a project link that still needs Activate this project link." : `Section 2 lists no selectable project link for Application user ID ${signedInUserId}.`;
    const parts = [...(requestStep === "absent" ? [] : [requestSentence()]), ...(handoffStep === "absent" ? [] : [handoffSentence()])];
    const next = parts.length ? parts.join(" ") : "No agent request or handoff is open on this page: start the connection in your interactive host chat.";
    return `Connect takes four steps: 1 sign in, 2 install and activate a project link, 3 authorize the host's OAuth login, 4 confirm one exact project connection. ${where} ${next}${unreadLinkPages()}`;
  };
  const oauthPendingNote = () => {
    const warning = availability() === "active" ? ""
      : availability() === "unavailable" ? ` Warning: ${linkListingUnavailable}`
      : availability() === "pending" ? " Warning: this account's project link is not active yet. Choose Activate this project link in section 2 above, or step 4 will have no project to bind."
      : ` Warning: Application user ID ${signedInUserId} has no selectable project link, so step 4 would have nothing to bind. ${otherAccount}`;
    return `Allowing this request only authenticates the requesting host client for Application user ID ${signedInUserId}. It connects no project: step 4 below binds one exact project.${warning}${unreadLinkPages()}`;
  };
  const pendingHandoffNote = () => availability() === "active"
    ? `Choose your Authorized project below, choose Review exact connection, then choose Authorize this exact project connection. That click is what binds one exact project to this host grant.${unreadLinkPages()}`
    : availability() === "unavailable"
    ? `No project is selectable here while that listing is unread, so there is nothing to review or authorize yet. ${linkListingUnavailable}`
    : availability() === "pending"
      ? `A project link for this account is not active yet. Choose Activate this project link in section 2 above, then return here and choose Review exact connection followed by Authorize this exact project connection.${unreadLinkPages()}`
      : `Application user ID ${signedInUserId} has no selectable project link, so there is nothing to authorize here yet. Install and activate an owner link plan for this exact ID. ${otherAccount}${unreadLinkPages()}`;
  const handoffNote = (state: string) => state === "pending" ? pendingHandoffNote() : stateMessage(state);
  // Guidance is derived from the link rows rendered so far, and Show more project links,
  // Reload project links and a failed page all move that. Rewriting all three surfaces
  // from one place is what stops a note from outliving the listing it described: a note
  // that named a project selector is withdrawn the moment that selector stops existing,
  // and an unread-pages sentence disappears as soon as the final page is read.
  const refreshGuidance = () => {
    if (guidanceHeld || !signedInUserId) return;
    text("step-progress", stepProgress());
    // Only a request still awaiting this human's decision is rewritten: once Return to the
    // requesting client is rendered, its numbered instructions must survive a later read.
    if (!$("oauth").hidden && requestStep === "actionable" && $("return-client").hidden) text("oauth-note", oauthPendingNote());
    if (!$("handoff").hidden && handoffState === "pending") {
      // Review and the project select exist only while a link is actually selectable, so a
      // cleared or unread listing withdraws them rather than leaving a control that refuses.
      const selectable = selectableLinks.size > 0;
      // An exact binding already reviewed in this tab keeps its own note and its Authorize
      // button: the pre-review prompt must not replace a note that describes a decision the
      // human has already taken. Only an appended page can reach here with reviewed set —
      // a page-one reset and a listing failure both clear it through hideReview first — and
      // an append only adds rows, so the reviewed link is still selectable.
      if (reviewed === undefined) {
        text("handoff-note", pendingHandoffNote());
        if (!selectable) hideReview();
      }
      show("review", selectable); show("project-choice", selectable);
    }
  };
  const host = (key: Section) => $(key === "links" ? "links" : "connection-list");
  // The connections status line is created here so no page markup change is needed.
  const sectionNote = (key: Section, value: string) => { if (key === "links") { text("link-note", value); return; } connectionNote.textContent = value; connectionNote.hidden = !value; };
  const resetSection = (key: Section) => {
    cursors[key] = null; counts[key] = 0; footers[key].replaceChildren(); host(key).replaceChildren();
    if (key === "links") { counts.usable = 0; selectableLinks.clear(); $("project-choice").replaceChildren(); }
    else { sectionNote("connections", ""); host(key).append(connectionNote); }
  };
  const attachFooter = (key: Section) => { host(key).append(footers[key]); };
  const pageButton = (key: Section, label: string, cursor: string | null) => {
    footers[key].replaceChildren();
    const button = document.createElement("button"); button.type = "button"; button.className = "secondary"; button.textContent = label;
    button.onclick = () => { void attempt(async epoch => { await loadPage(key, cursor, epoch); }); };
    footers[key].append(button);
  };
  // A failed page discards its accumulated rows and stored cursor: recovery re-reads
  // page one rather than reusing a cursor whose listing is no longer trusted.
  const sectionFailure = (key: Section) => {
    resetSection(key); if (key === "links") { linksUnavailable = true; hideReview(); }
    sectionNote(key, key === "links" ? "The project link listing is unavailable or incomplete, so no link is shown or selectable here. No project permission is confirmed. Existing connections below are unaffected; choose Reload project links to read the first page again." : "The connection listing is unavailable or incomplete, so no connection record is shown here. This listing failure alone neither performs nor undoes a disconnect, and confirms no permission. Choose Reload connections to read the first page again.");
    pageButton(key, key === "links" ? "Reload project links" : "Reload connections", null); attachFooter(key);
    if (key === "links") refreshGuidance();
  };
  const linkNote = () => sectionNote("links", counts.usable ? "Activate the exact pending generation, or choose an active link below." : cursors.links ? "No selectable project link appears on the pages read so far. Choose Show more project links to continue reading your exact recorded links." : counts.links ? "Your recorded project links are listed, but none is currently selectable. Compare the exact generation with the owner receipt in your own protected terminal; no project permission is confirmed here." : "No project link exists. Ask for a nonsecret link plan, compare this user ID, and run the protected coord connect link command in your own operator terminal. Then Refresh status here.");
  const connectionsNote = () => { if (counts.connections) { sectionNote("connections", ""); return; } sectionNote("connections", cursors.connections ? "No connection record appears on the pages read so far. Choose Show more connections to continue reading your exact recorded connections." : "No connection record exists for this account. A host OAuth grant and exact project consent in this browser create one."); };
  function renderLink(link: PageLink, usable: boolean) {
    counts.links++;
    const fields: [string, string][] = [["Project", link.projectId], ["Backend", link.backendId], ["Agent access source", link.sourceCredentialId], ["Link status", usable ? link.active ? "Active project link" : "Pending activation" : "Not selectable — current authority unavailable"], ["Activation deadline", link.active ? "Already activated" : expiryDescription(link.activationExpiresAt)], ["Link access ends", expiryDescription(link.expiresAt)]];
    if (!usable) fields.push(["Why no action is offered", "This exact record is listed for completeness. Activation and project selection are withheld because its current authority is not confirmed here; no project permission is implied. Ask the deployment owner to inspect this exact generation."]);
    const activate = usable && !link.active;
    item($("links"), link, fields, link.scopes, activate ? "Activate this project link" : undefined, activate ? () => { void attempt(async turn => { await mutate("oauthAuthority:activateLink", { linkId: link.linkId, generation: link.generation }); if (turn === generation) await refresh(turn); }); } : undefined);
    if (usable) counts.usable++;
    if (!usable || !link.active) return;
    selectableLinks.set(link.linkId, link);
    const option = document.createElement("option"); option.value = link.linkId; option.textContent = `${link.projectId} · ${link.backendId} · generation ${link.generation}`; $("project-choice").append(option);
  }
  function renderConnection(connection: Connection) {
    counts.connections++;
    // absoluteExpiresAt is Coord's application cap, not component-grant revocation: the
    // host's OAuth grant and refresh credentials can still exist at the authorization
    // server after Coord stops honouring this record, and revokeConnection deliberately
    // remains available to the same user after expiry. Disconnect is that credential
    // cleanup only; it never extends expiry, revives authority or deletes a tombstone.
    const removable = !connection.revoked;
    const state = connection.revoked ? "Revoked record — it was disconnected and its OAuth grant was removed; Coord refuses it" : connection.expired ? "Coord access expired — this is not the same as the grant being revoked: the application cap has passed, so Coord already refuses this connection, but the host's OAuth grant and refresh credentials may still exist at the authorization server, and Disconnect remains available to remove them" : "Registered record — current authority is not confirmed by this listing";
    // Revoking a connection cannot change links, identity or handoff state, so only the
    // connections section is re-read: that is what keeps the sections independent.
    item($("connection-list"), connection, [["Project", connection.projectId], ["Recorded access deadline", expiryDescription(connection.absoluteExpiresAt)], ["Recorded state", state], ["Verify usable access", "Ask the host to read current project status. This record alone does not establish live authority; its exact selector is available below."]], undefined, removable ? "Disconnect this exact connection" : undefined, removable ? () => { void attempt(async turn => { await mutate("oauthAuthority:revokeConnection", { connectionId: connection.connectionId }); if (turn !== generation) return; const reloaded = await loadPage("connections", null, turn); if (turn !== generation) return; text("status", !reloaded ? revokedStaleNote : cursors.connections ? revokedNote : revokedCompleteNote); await readHandoff(turn); }); } : undefined);
  }
  function appendRows(key: Section, rows: unknown, complete: unknown, cursor: unknown) {
    if (!Array.isArray(rows)) throw new Error("Invalid listing");
    for (const value of rows) {
      const row = object(value);
      if (key === "links") renderLink(row as unknown as PageLink, row.selectable === true);
      else renderConnection(row as unknown as Connection);
    }
    cursors[key] = complete === true || typeof cursor !== "string" || !cursor ? null : cursor;
    if (cursors[key]) pageButton(key, key === "links" ? "Show more project links" : "Show more connections", cursors[key]); else footers[key].replaceChildren();
    if (key === "links") { linksUnavailable = false; linkNote(); } else connectionsNote();
    attachFooter(key);
    if (key === "links") refreshGuidance();
  }
  // Reports whether this page was actually read and rendered. The failure is still
  // absorbed into sectionFailure here, so section independence is unchanged; the verdict
  // only lets a caller avoid describing a listing it did not read. A superseded epoch
  // reports false as well: nothing was rendered for this turn.
  async function loadPage(key: Section, cursor: string | null, epoch: number): Promise<boolean> {
    try {
      const result = object(await read(key === "links" ? "connect:linkPage" : "connect:connectionPage", cursor === null ? {} : { cursor }));
      if (epoch !== generation) return false;
      if (cursor === null) { resetSection(key); if (key === "links") hideReview(); }
      appendRows(key, result[key], result.complete, result.nextCursor);
      return true;
    } catch { if (epoch === generation) sectionFailure(key); return false; }
  }
  // Disconnecting the connection bound to the handoff open in this tab leaves
  // connect:status refusing that revoked row. Reading it again here is what stops the
  // handoff note from keeping an earlier "Connected" claim, and a refusal is reported as an
  // inactive handoff rather than failing the whole refresh or the confirmed disconnect.
  // Returns the authoritative state, or undefined when the read was refused or superseded.
  async function readHandoff(epoch: number): Promise<string | undefined> {
    if (!flow.handoff) { handoffStep = "absent"; handoffState = undefined; return undefined; }
    let status: RecordValue;
    try { status = object(await read("connect:status", { handoffId: flow.handoff })); }
    catch {
      if (epoch !== generation) return undefined;
      handoffStep = "unavailable"; handoffState = undefined;
      show("handoff", true); hideReview(); show("review", false); show("project-choice", false); show("cancel", false);
      text("handoff-note", handoffUnavailableNote); refreshGuidance(); return undefined;
    }
    if (epoch !== generation) return undefined;
    const state = String(status.state);
    handoffState = state;
    handoffStep = state === "pending" ? "actionable" : state === "authorized_awaiting_host" || state === "connected" ? "settled" : "unavailable";
    show("handoff", true); text("handoff-note", handoffNote(state));
    show("review", state === "pending"); show("project-choice", state === "pending"); show("cancel", state === "pending");
    refreshGuidance();
    return state;
  }
  async function refresh(epoch: number, force = false) {
    // identity supplies only the user ID and the fact that these sections exist; each
    // listing then reads its own first page, so both start with a real cursor and
    // either section can fail without hiding the other or Disconnect.
    await attach(force); const current = await read("connect:identity") as Identity;
    if (epoch !== generation) return;
    signedInUserId = cleanText(current.userId); text("user-id", signedInUserId); text("copy-note", ""); show("signin", false); show("account", true); show("projects", true); show("connections", true);
    text("status", "Signed in. Project access requires an exact owner-installed link; login grants no approval authority.");
    // Both selectors are resolved by their own authoritative read before any guidance is
    // written, so the step callout can describe what the server actually reported instead
    // of only what the URL supplied. Guidance is held until then.
    guidanceHeld = true;
    try {
      await loadPage("links", null, epoch);
      await loadPage("connections", null, epoch);
      if (epoch !== generation) return;
      requestStep = "absent";
      if (flow.request) {
        const request = await read("mcpConsent:getAuthRequest", { requestId: flow.request }); if (epoch !== generation) return;
        show("oauth", true); show("return-client", false); oauthRequest = undefined;
        if (!request) { requestStep = "unavailable"; text("oauth-details", "This agent request is unavailable or expired. Start again from the host."); text("oauth-note", "This agent authorization request is unavailable or expired, so nothing here can be allowed or denied. Run a fresh host login (codex mcp login or claude mcp login) to produce a new request."); show("oauth-approve", false); show("oauth-deny", false); }
        else { const details = object(request); oauthRequest = details; oauthSummary(details, String(details.status)); ($("oauth-exact") as HTMLDetailsElement).open = false; text("oauth-details", display(details)); show("oauth-approve", details.status === "pending"); show("oauth-deny", details.status === "pending");
          if (details.status === "pending") { requestStep = "actionable"; text("oauth-note", oauthPendingNote()); }
          else { requestStep = "settled"; requestStatus = String(details.status); const reported = cleanText(requestStatus); text("oauth-note", `This request is already ${reported}, so there is nothing to allow or deny here. OAuth approval alone binds no project: if your host is waiting, start an interactive host chat session and ask "Finish connecting Coord." to reach step 4.`); text("status", `Agent authorization is ${reported}. OAuth approval alone does not establish a project connection.`); }
        }
      }
      if (flow.handoff) { const state = await readHandoff(epoch); if (epoch !== generation) return; text("status", state === undefined ? handoffUnavailableNote : stateMessage(state)); }
      else { handoffStep = "absent"; handoffState = undefined; }
    } finally { guidanceHeld = false; }
    refreshGuidance();
  }
  $("signin-form").onsubmit = event => { event.preventDefault(); void attempt(async epoch => {
    const username = $("username") as HTMLInputElement;
    if (!ceremony || ceremony.username !== username.value) {
      const start = object(await publicMutation("authSignin:startSignInWithUsernamePasskey", { username: username.value })); if (epoch !== generation) return;
      if (start.success !== true || !["register", "authenticate"].includes(String(start.step))) throw new Error("Sign in unavailable");
      ceremony = { username: username.value, step: start.step as "register" | "authenticate", options: start.options };
      text("login", ceremony.step === "register" ? "Create account with passkey" : "Sign in with passkey");
      text("status", ceremony.step === "register" ? "This username is new. Confirm it is correct, then choose Create account with passkey. The new account will have no project authority." : "This username has an account. Choose Sign in with passkey to open your authenticator."); return;
    }
    const selected = ceremony; ceremony = undefined; controller = new AbortController(); show("abort", true); $("abort").removeAttribute("disabled");
    try {
      const credential = selected.step === "register" ? await navigator.credentials.create({ publicKey: creationOptions(selected.options), signal: controller.signal }) : await navigator.credentials.get({ publicKey: requestOptions(selected.options), signal: controller.signal });
      if (epoch !== generation) return;
      if (!credential) { text("status", "Passkey interaction cancelled. No new session or project permission was confirmed; Continue with passkey starts a fresh challenge."); return; }
      const response = credentialResponse(credential as PublicKeyCredential, selected.step === "register");
      const result = object(await publicMutation(selected.step === "register" ? "authSignin:finishSignUpWithUsernamePasskey" : "authSignin:finishSignInWithUsernamePasskey", { response: response as Value, ...(selected.step === "register" ? { username: selected.username } : {}) }));
      if (result.status !== "complete") throw new Error("Verification unavailable");
      const tokens = result.tokens as Parameters<AuthClient["setSession"]>[0];
      if (epoch !== generation) { if ("refreshToken" in tokens) void revokeSession(tokens.refreshToken); return; }
      sessionChange = sessionChange.catch(() => undefined).then(async () => { if (epoch !== generation) { if ("refreshToken" in tokens) await revokeSession(tokens.refreshToken); return; } await auth.setSession(tokens); if (epoch !== generation) await auth.signOut(); });
      await sessionChange; if (epoch !== generation) return; await refresh(epoch);
    } finally { if (epoch === generation) { controller = undefined; show("abort", false); text("login", "Continue with passkey"); } }
  }); };
  $("abort").onclick = () => { generation++; controller?.abort(); controller = undefined; ceremony = undefined; show("abort", false); text("login", "Continue with passkey"); busy(false); text("status", "Passkey interaction cancelled locally. A finish request already sent may have completed; sign in again to inspect your account. No project permission is confirmed."); };
  $("signout").onclick = () => { generation++; controller?.abort(); controller = undefined; ceremony = undefined; reviewed = undefined; flow = {}; returnClientUrl = undefined; signedInUserId = ""; oauthRequest = undefined; requestStep = "absent"; requestStatus = ""; handoffStep = "absent"; handoffState = undefined; linksUnavailable = false; sessionStorage.removeItem(flowKey); client.clearAuth(); for (const id of ["account", "projects", "oauth", "handoff", "connections", "abort"]) show(id, false); text("user-id", ""); resetSection("links"); resetSection("connections"); text("link-note", "Loading your exact project links…"); text("binding", ""); text("oauth-details", ""); text("step-progress", ""); text("copy-note", ""); text("oauth-note", ""); show("signin", true); busy(true); const signOut = auth.signOut(); clearTokens(); sessionChange = sessionChange.catch(() => undefined).then(() => signOut).finally(() => { clearTokens(); busy(false); }); text("status", "Signed out locally. This does not disconnect existing agent grants. Previously submitted actions may have completed; sign in again to inspect authoritative status."); };
  $("refresh").onclick = () => { void attempt(epoch => refresh(epoch, true)); };
  // Copying is local and reads only the displayed public identifier, so it stays outside
  // attempt and never claims a server outcome. A browser or fixture with no Clipboard API
  // is told to copy manually rather than left with a silently dead control.
  $("copy-user-id").onclick = () => { void (async () => {
    const value = $("user-id").textContent;
    if (!value) { text("copy-note", "No Application user ID is displayed yet. Sign in first."); return; }
    try {
      const clipboard = navigator.clipboard as Clipboard | undefined;
      if (typeof clipboard?.writeText !== "function") throw new Error("Clipboard unavailable");
      await clipboard.writeText(value);
      text("copy-note", "Application user ID copied. It is a public identifier, not a credential; never copy session tokens, authorization codes or passkey responses.");
    } catch { text("copy-note", "This browser did not allow copying. Select the Application user ID above and copy it manually."); }
  })(); };
  $("project-choice").onchange = () => { generation++; hideReview(); busy(false); text("handoff-note", "Project selection changed. Review this exact selection again. A request already submitted may have completed; refresh status if uncertain."); };
  $("review").onclick = () => { void attempt(async epoch => {
    const link = selectableLinks.get(($("project-choice") as HTMLSelectElement).value); if (!link || !link.active || !flow.handoff) throw new Error("Active project required");
    const result = object(await read("connect:review", { handoffId: flow.handoff, linkId: link.linkId, generation: link.generation })); if (epoch !== generation) return;
    const state = String(result.state);
    text("handoff-note", handoffNote(state));
    // connect:review is an authoritative read of this handoff, so a state it reports is
    // recorded here too: otherwise a later link-page read keeps describing a handoff that
    // is no longer pending as still awaiting this human's decision.
    if (state !== "pending") handoffState = state;
    if (result.state !== "pending" || typeof result.digest !== "string") { reviewed = undefined; show("complete", false); refreshGuidance(); return; }
    reviewed = { linkId: link.linkId, generation: link.generation, digest: result.digest }; const tuple = object(result.review);
    const offer = result.offer === null || result.offer === undefined ? undefined : object(result.offer);
    const excluded = Array.isArray(offer?.excluded) ? (offer.excluded as unknown[]).map(String) : [];
    const disclosure: [string, string][] = [["What Connect offers", CONNECT_OFFER_SUMMARY]];
    if (excluded.length) disclosure.push(["Requested but not included", `${excluded.join(", ")} — Connect does not offer these, so this connection will not receive them. Authorizing below consents only to the operations listed under Permitted operations.`]);
    decisionSummary("binding-summary", [["Project", String(tuple.projectId)], ["Backend", String(tuple.backendId)], ["Agent access source", String(tuple.sourceCredentialId)], ["Access ends — absolute deadline", expiryDescription(tuple.absoluteExpiresAt)], ...disclosure], tuple.scopes);
    text("binding", display({ ...tuple, digest: result.digest })); show("binding-summary", true); show("binding-boundary", true); show("binding-details", true); ($("binding-details") as HTMLDetailsElement).open = false; show("complete", true); text("handoff-note", reviewedHandoffNote);
  }); };
  // The authorized state is recorded in handoffState, exactly as a fresh connect:status
  // read would record it, so no later link-page read retracts this confirmed outcome or
  // re-renders a control this click retired. The project select is retired with them: it is
  // what a later authoritative read does, and its change handler would otherwise ask for a
  // review that this handoff no longer accepts.
  $("complete").onclick = () => { void attempt(async epoch => { if (!reviewed || !flow.handoff) throw new Error("Exact review required"); const result = object(await mutate("connect:complete", { handoffId: flow.handoff, ...reviewed })); if (epoch !== generation) return; const state = String(result.state); reviewed = undefined; handoffState = state; show("complete", false); show("review", false); show("project-choice", false); show("cancel", false); text("status", stateMessage(state)); text("handoff-note", stateMessage(state)); refreshGuidance(); }); };
  $("cancel").onclick = () => { void attempt(async epoch => { if (!flow.handoff) return; await mutate("connect:cancel", { handoffId: flow.handoff }); if (epoch === generation) await refresh(epoch); }); };
  for (const [id, approve] of [["oauth-approve", true], ["oauth-deny", false]] as const) $(id).onclick = () => { void attempt(async epoch => {
    if (!flow.request) return; const result = object(await action("mcpConsent:authorize", { requestId: flow.request, approve })); if (epoch !== generation) return;
    show("oauth-approve", false); show("oauth-deny", false);
    text("status", approve ? "OAuth request authorized. Return to the host for code exchange, then ask it to finish-connect. Project access is not connected yet." : "Agent request denied. No project connection was authorized.");
    // #oauth-summary still carries the server status read before this decision, and the
    // top-of-page status line is far above the buttons, so the local outcome is restated
    // here. Return to the requesting client is named only once that button is rendered.
    const decision = approve ? "approved" : "denied";
    requestStep = "settled"; requestStatus = decision; text("step-progress", stepProgress());
    if (oauthRequest) oauthSummary(oauthRequest, `${decision} in this browser — the requesting client has not received it yet`);
    text("oauth-note", `This request is ${decision} in this browser. No callback destination is confirmed yet, so nothing here has handed that result back to the requesting host.`);
    if (typeof result.redirectUrl === "string") {
      const url = new URL(result.redirectUrl); if (!["https:", "http:"].includes(url.protocol) || (url.protocol === "http:" && !["127.0.0.1", "localhost", "[::1]"].includes(url.hostname))) throw new Error("Unexpected return URL");
      returnClientUrl = url.href; show("return-client", true);
      if (oauthRequest) oauthSummary(oauthRequest, `${decision} — click Return to the requesting client below`);
      text("oauth-note", approve ? oauthReturnApproved : oauthReturnDenied);
    }
  }); };
  $("return-client").onclick = () => { if (returnClientUrl) location.assign(returnClientUrl); };
  if (!window.isSecureContext || typeof PublicKeyCredential === "undefined") { text("status", "Passkeys require a supported secure browser. Open this exact HTTPS page in a browser that supports your authenticator; no sign-in is available here."); busy(true); return; }
  await auth.init();
  if (auth.getSnapshot().isAuthenticated) await attempt(epoch => refresh(epoch));
  else text("status", "Sign in or create an account with a passkey. No project authority is granted by login.");
  window.addEventListener("pagehide", () => { generation++; controller?.abort(); auth.dispose(); });
}
if (typeof document !== "undefined") void startConnect().catch(() => { text("status", "Connect is unavailable. Use the exact protected link from your trusted deployment and retry; no permission is confirmed."); });

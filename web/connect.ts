import { AuthClient } from "@convex-dev/auth/browser";
import { ConvexHttpClient } from "convex/browser";
import { makeFunctionReference } from "convex/server";
import type { Value } from "convex/values";
import { CONNECT_OFFERED_SCOPES, CONNECT_OFFER_SUMMARY, CONNECT_SCOPE_PURPOSE } from "../src/oauth-scopes.js";
import { ownerLinkingPanel, pilotLink } from "./ownerLinking.js";

type RecordValue = Record<string, unknown>;
// active is a historical activation record, not a statement that the link is live: inForce
// is that live verdict and reason names which recorded fact withdrew it. revoked and expired
// are kept apart here exactly as they already are on connection rows.
type Link = { linkId: string; generation: number; backendId: string; projectId: string; sourceCredentialId: string; scopes: string[]; activationExpiresAt: number; expiresAt: number; active: boolean; inForce: boolean; revoked: boolean; expired: boolean; reason: string | null; pilotIssued?: boolean };
// Every rendered row comes from a page query and carries an explicit selectability verdict.
type PageLink = Link & { selectable: boolean };
type Connection = { connectionId: string; projectId: string; absoluteExpiresAt: number; revoked: boolean; expired: boolean };
// links/connections stay in identity's bounded result for already-open tabs running
// old JavaScript; this code path deliberately ignores them and renders page one from
// connect:linkPage / connect:connectionPage so it holds real cursors from the start.
type Identity = { userId: string; links: Link[]; linksMore: boolean; connections: Connection[]; connectionsMore: boolean };
type Section = "links" | "connections";
type Tone = "info" | "ok" | "warn" | "muted" | "danger";
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const object = (value: unknown): RecordValue => { if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid response"); return value as RecordValue; };
const show = (id: string, visible: boolean) => { $(id).hidden = !visible; };
const text = (id: string, value: string) => { $(id).textContent = value; };
// A compact surface carries no empty boxes: an advisory line is hidden while it has
// nothing authoritative to say instead of reserving blank space above the focus card.
const note = (id: string, value: string) => { $(id).textContent = value; $(id).hidden = !value; };
// The one global status line. It is deliberately not a second copy of whatever the open
// focus card already says: it carries only a transient event no card owns — initial load,
// sign out, a disconnect receipt, an uncertain outcome, an unsupported browser or a locally
// cancelled passkey prompt — and is hidden again the moment a card owns the state.
const announce = (value: string) => note("status", value);
// Every server-returned string reaches the DOM through textContent, so none of it can
// execute. Control, format and line/paragraph separators are still escaped wherever such a
// string is read as part of a sentence, so a status, label or identifier cannot blank, hide
// or reorder the words around it, and U+2028/U+2029 cannot split one claim into two lines.
// display keeps real newlines because it renders a record, not a sentence.
const escapeCharacter = (character: string) => `\\u${character.codePointAt(0)!.toString(16).padStart(4, "0")}`;
const cleanText = (value: string) => value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, escapeCharacter);
const display = (value: unknown) => JSON.stringify(value, null, 2).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, character => character === "\n" ? character : escapeCharacter(character));
// The account pill shows a readable head and tail; the exact full ID stays inspectable in
// the popover behind it and is what Copy ID copies, so no truncation can be mistaken
// for the value compared against an owner link plan.
const truncateId = (value: string) => value.length <= 20 ? value : `${value.slice(0, 8)}…${value.slice(-6)}`;
const signinDefaultNote = "Sign in or create an account with a passkey. No project authority is granted by login.";
// The static step 2 subtitle, restated here because the promoted card appends to it when a
// handoff is already waiting behind the activation.
const activateDefaultSub = "An owner installed this exact link for your account. Compare it with the receipt in your own protected terminal, then activate it.";
const activatePilotSub = "Your project owner issued this exact link for your account. Review the project and generation before activating it.";
const freshGrantNote = "This host login is tied to a pilot generation that cannot be used again. Ask the project owner to arrange an eligible link for the intended project before you run a fresh host login. Ask the host to finish connecting Coord, then review and authorize that exact link in Connect.";
// An activation is taken from a card that can sit far below the fold, so these report what
// actually happened beside the control that was clicked. Neither claims an outcome the
// server confirmed: a request that did not answer here may still have completed.
const activatingNote = "Activating this exact generation…";
const activationRefused = "This activation did not complete here: the request was refused or could not be reached, so nothing on this page shows this generation as activated and no project permission is confirmed. Nothing was cancelled. A submitted request may still have completed, so choose Refresh in the account menu to read authoritative status before choosing Activate this project link again.";
const activationUnread = "This generation was activated, but your records could not be re-read afterwards, so nothing here shows their current state and no project permission is confirmed by this page. Choose Refresh in the account menu to read authoritative status.";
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
// The one-line meta strip carries a deliberately approximate deadline and says so. The
// exact UTC instant stays in the card's own Exact details disclosure, so nothing is hidden:
// this only keeps the scannable line from becoming a second timestamp to compare.
export function briefExpiry(value: unknown, now = Date.now()): string {
  if (typeof value !== "number" || !Number.isFinite(value) || !Number.isFinite(new Date(value).getTime())) return "expiry unavailable";
  const minutes = Math.ceil((value - now) / 60_000);
  if (minutes <= 0) return "deadline reached (browser clock)";
  if (minutes >= 60) return `in about ${Math.round(minutes / 60)}h (browser clock)`;
  return `in about ${minutes}m (browser clock)`;
}
// A link that cannot be selected has exactly one recorded reason, and each reason gets its
// own badge and its own single-sentence explanation, exactly as connection records already
// do. One shared "Unavailable / superseded" line is what let an expired generation, one a
// newer install revoked, and one whose source credential died all read the same. A reason
// this page does not recognize keeps that original catch-all badge and wording rather than
// being guessed at or echoed into a sentence.
const linkUnselectable: Record<string, [string, Tone]> = {
  revoked: ["Revoked generation", "muted"],
  expired: ["Link access expired", "warn"],
  activation_expired: ["Activation deadline passed", "warn"],
  source_unavailable: ["Agent access source unavailable", "danger"],
};
const withheldOwner = "Ask the deployment owner to install and activate a new generation of this project link for your Application user ID.";
const linkWithheld: Record<string, string> = {
  revoked: `Revoked: a newer generation's install replaced it, or it was revoked deliberately, and a revoked generation can never be selected again; no project permission is implied. Its record is retained and was not deleted. ${withheldOwner}`,
  expired: `This generation's link access deadline has passed, so its authority has ended and it can never be selected or activated again; no project permission is implied. ${withheldOwner}`,
  activation_expired: `This generation was never activated and its activation deadline has passed, so it can no longer be activated; no project permission is implied. ${withheldOwner}`,
  source_unavailable: "The agent access source credential this generation depends on is no longer available: it was revoked, lapsed, expired, or no longer matches this link; no project permission is implied. The deployment owner must restore that source credential, then install and activate a new generation of this project link.",
};
// Own-property lookups only: a reason naming an inherited Object member selects the
// catch-all like any other unrecognized value rather than reaching a prototype property.
const describedReason = <T,>(table: Record<string, T>, reason: unknown, fallback: T): T => Object.hasOwn(table, String(reason)) ? table[String(reason)]! : fallback;
const unselectableBadge = (reason: unknown): [string, Tone] => describedReason(linkUnselectable, reason, ["Unavailable / superseded", "muted"]);
const unselectableNote = (reason: unknown) => describedReason(linkWithheld, reason, "Listed for completeness. Activation and project selection are withheld because its current authority is not confirmed here; no project permission is implied. Ask the deployment owner to inspect this exact generation.");
// The crisp next step for a settled handoff. The hero headline above it already names the
// outcome, so none of these repeats it: each is the one thing left to do.
function stateMessage(state: string): string {
  const states: Record<string, string> = { pending: "Review and authorize the exact project connection.", authorized_awaiting_host: "Not connected yet, this page is awaiting the host: return to your interactive host chat session (Codex or Claude Code) and ask \"Finish connecting Coord again, then show its current project status.\" Nothing is connected until that host check runs.", connected: "Connected: the host bound this exact project and completed a real status read.", cancelled: "This attempt was cancelled and its browser link cannot be revived, but only this attempt ended: ask your host \"Finish connecting Coord.\" again for a new link while that host login is still live. No established connection was affected.", expired: "This attempt expired or its authority is unavailable, and its browser link cannot be revived; only this attempt ended: ask your host \"Finish connecting Coord.\" again for a new link while that host login is still live.", revoked: "This connection is revoked. Its next protected operation is refused." };
  return states[state] ?? "Connection state is uncertain. Refresh authoritative status before retrying.";
}
// One calm headline per settled outcome, so a terminal card states what happened instead of
// stacking a banner above the card that repeats it.
function stateHero(state: string): string {
  const heroes: Record<string, string> = { authorized_awaiting_host: "Project authorized — awaiting your host", connected: "This exact project connection is bound", cancelled: "This connection attempt was cancelled", expired: "This connection attempt expired", revoked: "This connection is revoked" };
  return heroes[state] ?? "This connection's state is uncertain";
}
function stateBadge(state: string): [string, Tone] {
  if (state === "pending") return ["Ready to authorize", "info"];
  if (state === "authorized_awaiting_host") return ["Authorized — awaiting host", "ok"];
  if (state === "connected") return ["Connected", "ok"];
  if (state === "cancelled") return ["Cancelled", "muted"];
  if (state === "expired") return ["Expired", "muted"];
  if (state === "revoked") return ["Revoked", "danger"];
  return ["State uncertain", "warn"];
}
// Revocation and the follow-up listing read are independent outcomes: a confirmed revoke
// whose refresh failed must not claim a page-one restart, and no message may name a
// control this page does not render. Every variant says the record is retained, not deleted.
const revokedBase = "This connection is now revoked: its next protected operation is refused. Its record is retained as a revoked tombstone and was not deleted.";
const revokedNote = `${revokedBase} The connection listing restarted at page one; if that revoked record is not shown there, choose Show more connections to read far enough to see it again.`;
const revokedCompleteNote = `${revokedBase} The connection listing restarted at page one and shows the complete set of records, so the revoked record is listed there.`;
const revokedStaleNote = `${revokedBase} Separately, the connection listing could not be refreshed, so this page is not showing current records: choose Reload connections to read the first page again.`;
// Steps 3 and 4 are where the human is actually acting, so each inline note names the
// exact next click or the exact question to ask in an interactive host chat. None of them
// claims a connection the server has not confirmed. The approved note exists because the
// waiting mcp login command and an interactive host chat session are two separate things:
// typing a chat question into the blocked login command completes neither.
const oauthReturnApproved = 'This request is approved in this browser. Two separate steps remain, in this order: (1) Choose Return to requesting client below now — the terminal that ran codex mcp login or claude mcp login is still blocked waiting for that local callback, and only this click lets it complete and exit back to your shell prompt. (2) Then, at that shell prompt, start an interactive host chat session (run codex or claude) and ask "Finish connecting Coord." in that chat to receive the step 4 project-consent link. Do not type that question into the waiting mcp login command; it is not a chat prompt. OAuth approval alone binds no project.';
const oauthReturnDenied = "This request is denied, so no project connection was authorized. Choose Return to requesting client below so the blocked codex mcp login or claude mcp login command receives that denial, completes its local callback and exits back to your shell prompt. Start a fresh host login only if you meant to allow it.";
// A disconnect, expiry or withdrawn authority makes connect:status refuse this handoff. The
// note then says exactly that instead of keeping an earlier state claim.
const handoffUnavailableNote = "This handoff's connection is no longer active for Coord: it may have been disconnected here, expired, or had its authority withdrawn. Nothing here claims it is usable. Read its current record under Existing project connections, or start a new attempt in your interactive host chat.";
// A failed link listing is unread, not empty: no note derived from it may claim a link is
// absent, name a project selector, or send the human to a second account.
const linkListingUnavailable = "The project link listing could not be read, so no project link is shown or selectable and nothing here claims a link is absent. Choose Reload project links under 2. Project links to read the first page again.";
const reviewedHandoffNote = "This exact connection is displayed below. Compare the project, backend, agent access source and absolute deadline, then choose Authorize this exact project connection. Nothing is bound until that click.";
// Step 4 reviews itself, so a review that did not succeed must withdraw the decision rather
// than leave an Authorize button standing over a binding this page never displayed.
const reviewFailedNote = "The exact connection for this selection could not be read, so nothing is displayed and Authorize this exact project connection stays withheld. No project is bound and nothing was cancelled. Choose Retry review.";
const reviewMismatchNote = "The exact connection returned did not match the project link selected here, so nothing is displayed and Authorize this exact project connection stays withheld. No project is bound. Choose Retry review, or refresh authoritative status before retrying.";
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
  // record what its own authoritative read actually reported, so no card and no step line
  // claims an open step for a request or handoff that already resolved as unavailable,
  // expired or cancelled. handoffState is the exact server state, or undefined when the
  // read was refused.
  let requestStep: "absent" | "actionable" | "settled" | "unavailable" = "absent", requestStatus = "";
  let handoffStep: "absent" | "actionable" | "settled" | "unavailable" = "absent";
  let handoffState: string | undefined;
  // Held while refresh is still resolving its selectors, so the listing reads inside it do
  // not write guidance from selector state refresh is about to replace, and so the one
  // automatic step 4 review is driven by the authoritative handoff read rather than fired
  // twice from the link page read that precedes it.
  let guidanceHeld = false;
  let linksUnavailable = false, connectionsUnavailable = false;
  // Which listing the tabbed management view is showing, whether the human has chosen that
  // tab themselves, and whether the collapsed drawer that holds both listings during an
  // active workflow is open. All three are local view state only: none changes what was
  // read or what any note claims.
  let activeTab: Section = "connections", tabChosen = false, drawerOpen = false;
  // The exact pending link row this page would activate, used by the Activate focus card
  // promoted to the top when no request or handoff is open. It is always a row an
  // authoritative page read classified as selectable.
  let pendingActivation: Link | undefined;
  // undefined means a normal handoff, null means a scoped handoff with no
  // usable pilot generation. A generic listing can never decide this state.
  let pilotSelection: Link | null | undefined;
  let freshGrantRequired = false;
  const activationTarget = () => pilotSelection === undefined ? pendingActivation : pilotSelection && !pilotSelection.active ? pilotSelection : undefined;
  let generation = 0, controller: AbortController | undefined;
  let ceremony: { username: string; step: "register" | "authenticate"; options: unknown } | undefined;
  let reviewed: { linkId: string; generation: number; digest: string } | undefined;
  // The exact server-derived tuple behind `reviewed`, kept separately so `reviewed` stays
  // exactly the three fields connect:complete accepts and the one-line meta strip can still
  // show the reviewed absolute deadline.
  let reviewedTuple: RecordValue | undefined;
  // Step 4 reviews itself, so two guards keep a slow answer from an earlier selection out of
  // a newer one: the page-wide epoch, and this per-review token. A response whose token is
  // no longer current is discarded without touching the displayed binding.
  let reviewToken = 0, reviewFailure = false;
  // The client label this request declared, kept so the hero can name it. It is an
  // unverified declaration, which is why the amber pill beside it is not optional.
  let clientLabel = "";
  const busy = (value: boolean) => { for (const button of document.querySelectorAll<HTMLButtonElement | HTMLInputElement | HTMLSelectElement>("button,input,select")) button.disabled = value; $("signout").removeAttribute("disabled"); if (controller) $("abort").removeAttribute("disabled"); };
  const attach = async (force = false) => { const token = await auth.fetchAccessToken({ forceRefreshToken: force }); if (!token) throw new Error("Sign in required"); client.setAuth(token); };
  const read = async (name: string, args: Record<string, Value> = {}) => { await attach(); return client.query(makeFunctionReference<"query">(name), args); };
  const mutate = async (name: string, args: Record<string, Value>) => { await attach(); return client.mutation(makeFunctionReference<"mutation">(name), args); };
  const ownerPanel = config.ownerLinking === true ? ownerLinkingPanel({
    read, mutate: (name, args = {}) => mutate(name, args),
    refresh: () => refresh(generation, true),
    handoff: () => handoffState === "pending" ? flow.handoff : undefined,
    display,
    assertion: async (options, signal) => {
      const result = await navigator.credentials.get({ publicKey: requestOptions(options), signal });
      return result instanceof PublicKeyCredential ? credentialResponse(result, false) as Record<string, Value> : null;
    },
  }) : null;
  const action = async (name: string, args: Record<string, Value>) => { await attach(); return client.action(makeFunctionReference<"action">(name), args); };
  const attempt = async (operation: (epoch: number) => Promise<void>) => {
    const epoch = generation; busy(true);
    try { await operation(epoch); }
    catch { if (epoch === generation) announce("Outcome uncertain or request unavailable. No new permission is confirmed here. Refresh status before retrying; a submitted action may already have completed."); }
    finally { if (epoch === generation) busy(false); }
  };
  const badge = (id: string, label: string, tone: Tone) => { const element = $(id); element.className = `badge badge-${tone}`; element.textContent = cleanText(label); element.hidden = !label; };
  // The exact signed-out shape of step 1. Every exit from a passkey attempt — cancel, sign
  // out, a username edit, a cancelled or failed prompt, and a completed sign-in — returns the
  // card to this one state, so a retained new-account confirmation or retry can never be left
  // on screen beside a username it no longer belongs to.
  const resetSignin = () => { text("signin-hero", "Sign in with a passkey"); badge("signin-badge", "", "warn"); text("login", "Continue with passkey"); text("signin-note", signinDefaultNote); };
  // A compact two-column key/value grid, now living inside each card's one Exact details
  // disclosure. Every value is escaped, and an optional badge beside it carries a verdict
  // the human must not have to infer from prose — "Unverified label" beside a declared
  // client name is the one that matters most.
  type Field = [string, string, { badge?: string; tone?: Tone; mono?: boolean }?];
  function kvGrid(target: string, fields: Field[]) {
    const parent = $(target); parent.replaceChildren();
    for (const [label, value, options] of fields) {
      const cell = document.createElement("div"); cell.className = "kv-item";
      const key = document.createElement("div"); key.className = "kv-label"; key.textContent = label;
      const detail = document.createElement("div"); detail.className = options?.mono ? "kv-value mono" : "kv-value";
      if (value) { const span = document.createElement("span"); span.textContent = cleanText(value); detail.append(span); }
      if (options?.badge) { const mark = document.createElement("span"); mark.className = `badge badge-${options.tone ?? "muted"}`; mark.textContent = cleanText(options.badge); detail.append(mark); }
      cell.append(key); cell.append(detail); parent.append(cell);
    }
  }
  // One scannable line per permission: a check, its plain-English purpose and the raw scope
  // name, from the one shared definition. An empty set is reported, never rendered as
  // nothing, and nothing here is nested in a second box.
  function scopeRows(target: string | HTMLElement, scopes: unknown) {
    const parent = typeof target === "string" ? $(target) : target; parent.replaceChildren();
    for (const scope of Array.isArray(scopes) ? scopes : []) {
      const row = document.createElement("div"); row.className = "perm-item";
      const check = document.createElement("span"); check.className = "perm-check"; check.textContent = "✓";
      const purpose = document.createElement("span"); purpose.className = "perm-desc"; purpose.textContent = cleanText(scopeDescription(String(scope)));
      const code = document.createElement("code"); code.className = "perm-code"; code.textContent = cleanText(String(scope));
      row.append(check); row.append(purpose); row.append(code); parent.append(row);
    }
    if (!parent.children.length) { const empty = document.createElement("p"); empty.className = "scope-empty"; empty.textContent = "No operations are listed. Refresh authoritative status before continuing."; parent.append(empty); }
  }
  // One compact record card: an exact title, a glowing status badge, short metadata, one
  // concise explanation and the exact selectors in an expandable. The explanation is
  // deliberately one sentence per state rather than the same paragraph on every card.
  function recordCard(parent: HTMLElement, options: { title: string; badge: string; tone: Tone; meta: string[]; explanation: string; details: unknown; scopes?: unknown; dim?: boolean; outcome?: HTMLElement; action?: { label: string; run: () => void; primary?: boolean } }) {
    const card = document.createElement("div"); card.className = options.dim ? "record-card dim" : "record-card";
    const top = document.createElement("div"); top.className = "record-top";
    const title = document.createElement("div"); title.className = "record-title";
    const name = document.createElement("code"); name.textContent = cleanText(options.title);
    const mark = document.createElement("span"); mark.className = `badge badge-${options.tone}`; mark.textContent = options.badge;
    title.append(name); title.append(mark); top.append(title);
    // The one action a card asks for is a real primary button, never a text link that reads
    // like the Exact record selectors disclosure beside it. A destructive or incidental
    // action stays the quiet control it was.
    if (options.action) { const button = document.createElement("button"); button.type = "button"; button.className = options.action.primary ? "btn btn-primary card-action" : "mini"; button.textContent = options.action.label; button.onclick = options.action.run; top.append(button); }
    card.append(top);
    // Directly under that button, so an outcome cannot be reported somewhere the human
    // who pressed it is not looking.
    if (options.outcome) { options.outcome.setAttribute("role", "status"); options.outcome.setAttribute("aria-live", "polite"); card.append(options.outcome); }
    const meta = document.createElement("div"); meta.className = "record-meta";
    for (const entry of options.meta) { const span = document.createElement("span"); span.textContent = cleanText(entry); meta.append(span); }
    card.append(meta);
    const explanation = document.createElement("p"); explanation.className = "record-note"; explanation.textContent = options.explanation; card.append(explanation);
    if (options.scopes !== undefined) { const list = document.createElement("div"); list.className = "perm-block"; scopeRows(list, options.scopes); card.append(list); }
    const exact = document.createElement("details"); exact.className = "micro-details";
    const summary = document.createElement("summary"), pre = document.createElement("pre");
    summary.textContent = "Exact record selectors and limits"; pre.textContent = display(options.details);
    exact.append(summary); exact.append(pre); card.append(exact);
    parent.append(card);
  }
  const linkReadiness = (): [string, Tone] => {
    const state = availability();
    return state === "active" ? ["Active project link ready", "ok"] : state === "pending" ? ["Project link needs activation", "warn"] : state === "unavailable" ? ["Project link listing unread", "warn"] : ["No selectable project link", "danger"];
  };
  const oauthSummary = (details: RecordValue, status: string) => {
    const [readiness, tone] = linkReadiness();
    kvGrid("oauth-summary", [
      ["Requesting client", typeof details.clientName === "string" && details.clientName ? details.clientName : "No client label supplied", { badge: "Unverified label", tone: "warn" }],
      ["Request status", status],
      ["Callback destination", typeof details.redirectUri === "string" ? details.redirectUri : "No redirect supplied", { mono: true }],
      ["Application user ID", signedInUserId, { mono: true }],
      ["Project link readiness", "", { badge: readiness, tone }],
    ]);
    scopeRows("oauth-scopes", details.scopes);
  };
  // The readiness badge in the OAuth grid is derived from the link listing too, so it is
  // rewritten with the pending note rather than left asserting a readiness that no longer
  // holds. A decided request keeps the summary its decision wrote.
  const oauthSummaryRefresh = () => { if (oauthRequest && requestStep === "actionable") oauthSummary(oauthRequest, "pending"); };
  // The decision chrome of step 3. While the request is still open the hero asks the one
  // question, the amber pill marks the client label as an unverified declaration and the
  // four-dot indicator shows where this sits; once it is decided or dead the hero states
  // that outcome instead and the card goes calm.
  const oauthChrome = () => {
    const actionable = requestStep === "actionable";
    show("oauth-dots", actionable);
    show("oauth-sub", actionable);
    show("oauth-scopes", actionable);
    show("oauth-unverified", actionable && clientLabel !== "");
    $("oauth").className = actionable ? "focus-card" : "focus-card calm";
    show("oauth-actions", !$("oauth-approve").hidden || !$("oauth-deny").hidden || !$("return-client").hidden);
    text("oauth-boundary", actionable ? `Never approves rules · ${linkReadiness()[0]}` : "Never approves rules");
  };
  const oauthHero = (value: string) => { text("oauth-hero", cleanText(value)); };
  // One selector row, shown only where a choice actually exists: a single active link needs
  // no dropdown at all, so the row, its label and the select appear together only when two
  // or more are selectable on a pending handoff. A hidden row never leaves an orphaned
  // "Authorized project" label standing beside no control.
  const showPicker = (visible: boolean) => { for (const id of ["project-row", "project-label", "project-choice"]) show(id, visible); };
  const handoffActions = () => { show("handoff-actions", !$("complete").hidden || !$("review").hidden); };
  const hideReview = () => { reviewed = undefined; reviewedTuple = undefined; show("binding-summary", false); show("binding-scopes", false); show("binding-details", false); ($("binding-details") as HTMLDetailsElement).open = false; show("complete", false); handoffActions(); };
  // Links and connections page independently: one section's failure or volume never
  // disables the other, and Disconnect stays reachable when link listing fails.
  const selectableLinks = new Map<string, Link>();
  const pilotChoices = new Map<string, Link>();
  let explicitProjectChoice: string | undefined;
  let requireProjectChoice = false;
  const displayedLinkIds = new Set<string>();
  const cursors: Record<Section, string | null> = { links: null, connections: null };
  const counts = { links: 0, usable: 0, pending: 0, connections: 0 };
  const footers: Record<Section, HTMLElement> = { links: document.createElement("div"), connections: document.createElement("div") };
  const connectionNote = document.createElement("p");
  for (const key of ["links", "connections"] as const) footers[key].className = "action-bar";
  connectionNote.className = "note";
  connectionNote.hidden = true;
  // Inline guidance reads the link rows actually rendered for this signed-in user. It
  // describes only the pages read so far and says so while a cursor is still open, so an
  // unread page is never reported as an absence and no note implies live authority.
  const availability = () => {
    if (pilotSelection) return pilotSelection.active ? "active" : "pending";
    if (pilotSelection === null || linksUnavailable) return "unavailable";
    return selectableLinks.size || pilotChoices.size ? "active" : counts.usable ? "pending" : "none";
  };
  const unreadLinkPages = () => cursors.links ? " More project link pages are unread: choose Show more project links under 2. Project links to continue reading your exact recorded links." : "";
  const projectOption = (id: string) => selectableLinks.get(id) ?? pilotChoices.get(id);
  const unscopedChoice = (): Link | undefined => explicitProjectChoice ? projectOption(explicitProjectChoice)
    : requireProjectChoice ? undefined : selectableLinks.values().next().value;
  const chosenLink = () => {
    if (pilotSelection !== undefined) return pilotSelection?.active ? pilotSelection : undefined;
    return unscopedChoice();
  };
  const hasProjectChoices = () => pilotSelection === undefined &&
    (selectableLinks.size >= 2 || pilotChoices.size > 0 || (requireProjectChoice && selectableLinks.size > 0));
  // What the card is describing: a reviewed binding keeps naming its own exact link even if
  // the select has moved on, so a hero can never name a project the displayed digest is not for.
  const displayLink = () => (reviewed ? selectableLinks.get(reviewed.linkId) : undefined) ?? chosenLink();
  // One sentence, two entry points: an owner link plan is recorded against one exact
  // Application user ID, and an OAuth grant stays bound to whoever approves it, so a link
  // installed for another username is reached by signing that account in, never by moving
  // this grant. Copy ID is named because comparing that exact ID is the first check.
  // A status this page did not expect is still reported verbatim rather than guessed at,
  // so no vocabulary assumption can turn a decided or dead request into an open step.
  const requestSentence = () => requestStep === "actionable" ? "An agent authorization request is open on this page: decide it in step 3 below."
    : requestStep === "settled" ? `The agent authorization request on this page is no longer pending — it reports ${cleanText(requestStatus)} — so step 3 cannot be allowed or denied here.`
    : "The agent authorization request on this page is unavailable or expired, so step 3 cannot be completed here: run a fresh host login to produce a new request.";
  const handoffSentence = () => freshGrantRequired ? freshGrantNote
    : handoffState === "pending" ? "A project handoff is open on this page: complete it in step 4 below."
    : handoffState === "authorized_awaiting_host" ? "Step 4 is authorized on this page and is waiting for your host, so nothing further happens here until that host check runs."
    : handoffState === "connected" ? "Step 4 is complete for this handoff and a real host status read confirmed it."
    : "The project handoff on this page is no longer available, so step 4 cannot be completed with it: start a new attempt in your interactive host chat.";
  // The idle management view has no focus card to carry state, so this one line carries what
  // an authoritative read actually reported. Each present selector describes its own
  // resolved state, so neither is implied by the other and a decided or dead selector is
  // never reported as an open step. While a focus card is open this line stays hidden:
  // repeating the card's own message above it is exactly the duplicate banner being removed.
  const stepProgress = () => {
    const where = availability() === "unavailable" ? linkListingUnavailable : availability() === "active" ? "An active project link is listed for this account." : availability() === "pending" ? `A project link for Application user ID ${signedInUserId} still needs Activate this project link.` : `No selectable project link is listed for Application user ID ${signedInUserId}.`;
    const parts = [...(requestStep === "absent" ? [] : [requestSentence()]), ...(handoffStep === "absent" ? [] : [handoffSentence()])];
    const next = parts.length ? parts.join(" ") : "No agent request or handoff is open on this page: start the connection in your interactive host chat.";
    return `${where} ${next}${unreadLinkPages()}`;
  };
  const oauthPendingNote = () => {
    if (availability() === "active") return "";
    const warning = availability() === "unavailable" ? linkListingUnavailable
      : availability() === "pending" ? "This account's project link is not active yet. Choose Activate this project link under 2. Project links, or step 4 will have no project to bind."
      : `Application user ID ${signedInUserId} has no selectable project link, so step 4 would have nothing to bind.`;
    return `Warning: ${warning}${unreadLinkPages()}`;
  };
  const pendingHandoffNote = () => freshGrantRequired ? freshGrantNote
    : pilotSelection === undefined && requireProjectChoice && !chosenLink()
    ? `Choose the exact project link again before reviewing project access.${unreadLinkPages()}`
    : pilotSelection === undefined && hasProjectChoices() && !chosenLink()
    ? "Choose the exact project link to review. A pilot link requires your selection and fresh consent for this host connection."
    : availability() === "active"
    ? `Reading the exact server-derived connection for this project link…${unreadLinkPages()}`
    : availability() === "unavailable"
    ? pilotSelection === null ? "The intended pilot link is not available for this handoff. Wait for the owner or refresh status before reviewing project access."
      : `No project is selectable here while that listing is unread, so there is nothing to review or authorize yet. ${linkListingUnavailable}`
    : availability() === "pending"
      ? `A project link for this account is not active yet. Choose Activate this project link ${promoteActivation() ? "in 2. Activate project link above" : "under 2. Project links"}; this step then reads the exact connection for you automatically, with nothing further to find.${unreadLinkPages()}`
      : `Application user ID ${signedInUserId} has no selectable project link, so there is nothing to authorize here yet. ${ownerPanel ? "Use Project access to request a read-only link in this tab." : "Ask the project owner to arrange access for this exact account."}${unreadLinkPages()}`;
  const handoffNote = (state: string) => state === "pending" ? pendingHandoffNote()
    : freshGrantRequired && (state === "cancelled" || state === "expired") ? freshGrantNote : stateMessage(state);
  // The binding chrome of step 4. One hero names the exact project being connected, one
  // meta strip carries backend, agent source, generation and the approximate deadline, and a
  // settled handoff goes calm with its outcome in the hero and nothing stacked above it.
  const handoffChrome = (state: string | undefined) => {
    const pending = state === "pending";
    $("handoff").className = pending ? "focus-card" : "focus-card calm";
    show("handoff-dots", pending);
    const link = displayLink();
    text("handoff-hero", cleanText(state === undefined ? "This handoff is no longer available" : pending ? link ? `Connect ${link.projectId}` : "Bind one exact project" : stateHero(state)));
    note("handoff-meta", pending && link ? cleanText(`Backend ${link.backendId} · Agent ${link.sourceCredentialId} (gen ${link.generation}) · Access ends ${briefExpiry(reviewedTuple ? reviewedTuple.absoluteExpiresAt : link.expiresAt)}`) : "");
    handoffActions();
  };
  const unread = (key: Section) => key === "links" ? linksUnavailable : connectionsUnavailable;
  // An unread listing is not an empty one. A section whose page read failed reports
  // "unavailable" rather than a count, because "(0)" would assert an absence this page
  // never read, and that is exactly the claim a human would act on.
  const sectionCount = (key: Section) => unread(key) ? "unavailable" : `${counts[key]}${cursors[key] ? "+" : ""}`;
  // Counts and any listing failure stay visible wherever the listings currently live. In the
  // tabbed view the failure is marked on the affected tab button itself, which is always on
  // screen, rather than only inside #secondary-badge: that badge sits inside the drawer
  // toggle and is therefore not rendered at all while the tabs are showing. The active tab is
  // deliberately never switched for a failure, so a link-listing failure cannot pull the
  // human away from Disconnect in the connection listing they are already reading.
  const listingChrome = () => {
    const tabLabel = (key: Section) => `${key === "links" ? "Project links" : "Connections"} (${sectionCount(key)})`;
    const tabClass = (key: Section) => `tab-btn${activeTab === key ? " active" : ""}${unread(key) ? " failed" : ""}`;
    for (const [id, key] of [["tab-links", "links"], ["tab-connections", "connections"]] as const) {
      text(id, tabLabel(key)); $(id).className = tabClass(key);
      $(id).setAttribute("aria-pressed", activeTab === key ? "true" : "false");
    }
    // A verb and the resulting state, so the control reads as the thing it does rather than
    // as a status caption. aria-expanded beside it is set by layout, from the same flag.
    text("secondary-summary", `${drawerOpen ? "Hide" : "Show"} links (${sectionCount("links")}) & connections (${sectionCount("connections")})`);
    const failed = linksUnavailable || connectionsUnavailable;
    $("secondary-toggle").className = failed ? "drawer-toggle failed" : "drawer-toggle";
    note("secondary-badge", !failed ? "" : linksUnavailable && connectionsUnavailable ? "Both listings failed to read" : linksUnavailable ? "Project link listing failed to read" : "Connection listing failed to read");
    // First-time setup needs this exact ID in an owner terminal before any link exists, so
    // Copy ID is offered inline right where that instruction is read, not only in the menu.
    show("copy-user-id-inline", availability() === "none" && !!signedInUserId);
  };
  // Hidden is only ever allowed where there is nothing to act on, and a pending generation is
  // an action. So whenever nothing is selectable, step 2 is promoted into its own focus card —
  // rendered above step 4 in the markup — instead of leaving an open handoff dead-ended on
  // "Nothing to authorize yet" with only Cancel pending connection, and instead of hiding the
  // one unblocking click inside a collapsed listing. An open OAuth request is the exception:
  // allowing or denying it is that page's own action, so step 3 stays primary. With no handoff
  // open at all a pending generation is promoted exactly as it always was.
  const promoteActivation = () => {
    const oauthOpen = !$("oauth").hidden, handoffOpen = !$("handoff").hidden;
    return activationTarget() !== undefined && !oauthOpen && (!!pilotSelection || selectableLinks.size === 0 || !handoffOpen);
  };
  // One promoted card can name only one generation, so two or more pending generations with
  // nothing selectable open the listing that holds every Activate this project link button.
  // An open OAuth request is the same exception as above: deciding it is the action, so its
  // card stays the whole screen. The latch applies that default once per occurrence: the
  // human can still collapse it, and a listing that stops being in that state re-arms it.
  let activationDrawer = false;
  const openActivationDrawer = () => {
    // Held exactly as guidance is: while refresh is still resolving its selectors the OAuth
    // card is not shown yet, and a default taken from that half-read state would open the
    // listing above a request this page is about to render.
    if (guidanceHeld) return;
    const oauthOpen = !$("oauth").hidden;
    const needed = !oauthOpen && selectableLinks.size === 0 && counts.pending >= 2;
    if (needed && !activationDrawer) drawerOpen = true;
    activationDrawer = needed;
  };
  // Workflow-first placement. Whatever the human opened renders as the one centred focus
  // card; the two listings collapse into a quiet drawer below it during a workflow and
  // become tabs when none is open. The stage widens only for those listings. Section
  // visibility for steps 3 and 4 is still owned by their authoritative reads, so this reads
  // it rather than deciding it.
  const layout = () => {
    openActivationDrawer();
    const oauthOpen = !$("oauth").hidden, handoffOpen = !$("handoff").hidden;
    const activateOpen = promoteActivation();
    show("activate-link", activateOpen);
    const workflow = oauthOpen || handoffOpen || activateOpen;
    show("secondary-toggle", workflow);
    show("listing-tabs", !workflow);
    show("links-panel", workflow ? drawerOpen : activeTab === "links");
    show("connections-panel", workflow ? drawerOpen : activeTab === "connections");
    $("secondary-toggle").setAttribute("aria-expanded", drawerOpen ? "true" : "false");
    // The step line belongs to the idle management view only. A focus card already states
    // its own state, so repeating it above the card is the duplicate banner being removed.
    show("step-progress", !workflow && !$("secondary").hidden && !!$("step-progress").textContent);
    $("stage").className = !$("secondary").hidden && (workflow ? drawerOpen : true) ? "wide" : "";
    listingChrome();
  };
  // Both Activate this project link controls — the promoted step 2 card and the per-card
  // button inside 2. Project links — run through here, and each reports its outcome beside
  // the control that was pressed. The one global status line lives at the very top of the
  // page, so a refusal reported only there is invisible to someone reading a card inside the
  // expanded listing, and the card itself only changes when the follow-up read succeeds:
  // together that is what let a refused activation read as a dead button.
  const runActivation = (link: Link, report: (message: string, failed: boolean) => void) => attempt(async turn => {
    report(activatingNote, false);
    try { await mutate("oauthAuthority:activateLink", { linkId: link.linkId, generation: link.generation }); }
    catch { if (turn === generation) report(activationRefused, true); return; }
    if (turn !== generation) return;
    // The activation is recorded; only the read after it can still fail, and that is a
    // different sentence because it must not be read as a refused activation.
    try { await refresh(turn); if (turn === generation) report("", false); } catch { if (turn === generation) report(activationUnread, true); }
  });
  const reportActivation = (message: string, failed: boolean) => { $("activate-error").className = failed ? "callout failed" : "callout"; note("activate-error", message); };
  const renderActivation = () => {
    const link = activationTarget(); if (!link) return;
    // Promoting step 2 above step 4 must not read as having lost the handoff: the card says
    // the handoff is still open and that this one click loads it, reviewed, with nothing else
    // to find. It never claims activation binds anything.
    const instructions = link.pilotIssued === true ? activatePilotSub : activateDefaultSub;
    text("activate-sub", handoffState === "pending" ? `${instructions} A project handoff is already open on this page: activating this link loads 4. Bind project immediately, which reads that exact connection for you and offers Authorize this exact project connection. Activating binds no project by itself.` : instructions);
    note("activate-meta", cleanText(`${link.projectId} · Backend ${link.backendId} · Agent ${link.sourceCredentialId} (gen ${link.generation}) · Activate ${briefExpiry(link.activationExpiresAt)}`));
    kvGrid("activate-summary", [
      ["Project and backend", `${link.projectId} · ${link.backendId}`, { mono: true }],
      ["Generation and source", `generation ${link.generation} · ${link.sourceCredentialId}`, { mono: true }],
      ["Activate by", expiryDescription(link.activationExpiresAt)],
      ["Link access ends", expiryDescription(link.expiresAt)],
    ]);
    scopeRows("activate-scopes", link.scopes);
    text("activate-details", display(link));
    ($("activate-exact") as HTMLDetailsElement).open = false;
    // A read that succeeded replaces whatever an earlier attempt reported here, so a stale
    // refusal cannot outlive the records it described.
    reportActivation("", false);
  };
  // Guidance is derived from the link rows rendered so far, and Show more project links,
  // Reload project links and a failed page all move that. Rewriting every surface from one
  // place is what stops a note from outliving the listing it described: a note that named a
  // project selector is withdrawn the moment that selector stops existing, and an
  // unread-pages sentence disappears as soon as the final page is read.
  const refreshGuidance = () => {
    if (guidanceHeld || !signedInUserId) return;
    text("step-progress", stepProgress());
    renderActivation();
    // Only a request still awaiting this human's decision is rewritten: once Return to
    // requesting client is rendered, its numbered instructions must survive a later read.
    if (!$("oauth").hidden && requestStep === "actionable" && $("return-client").hidden) { note("oauth-note", oauthPendingNote()); oauthSummaryRefresh(); oauthChrome(); }
    if (!$("handoff").hidden && handoffState === "pending") {
      // The selector exists only while two or more links are actually selectable, so a
      // cleared or unread listing withdraws it rather than leaving a control that refuses.
      const selectable = !!chosenLink();
      // An exact binding already reviewed in this tab keeps its own note and its Authorize
      // button: the pre-review prompt must not replace a note that describes a decision the
      // human has already taken. Only an appended page can reach here with reviewed set —
      // a page-one reset and a listing failure both clear it through hideReview first — and
      // an append only adds rows, so the reviewed link is still selectable. A review that
      // failed keeps its own withheld-Authorize note for the same reason.
      if (reviewed === undefined && !reviewFailure) {
        text("handoff-note", pendingHandoffNote());
        // A promoted step 2 is the reason step 4 has nothing yet, so the badge names that
        // waiting state rather than reading as a dead end with only Cancel below it.
        if (selectable) badge("handoff-badge", "Reading the exact connection…", "info"); else badge("handoff-badge", promoteActivation() ? "Waiting on step 2 activation" : "Nothing to authorize yet", "warn");
        if (!selectable) hideReview();
      }
      showPicker(hasProjectChoices());
      handoffChrome("pending");
    }
    layout();
  };
  const host = (key: Section) => $(key === "links" ? "links" : "connection-list");
  const sectionNote = (key: Section, value: string) => { if (key === "links") { note("link-note", value); return; } connectionNote.textContent = value; connectionNote.hidden = !value; };
  const resetSection = (key: Section) => {
    cursors[key] = null; counts[key] = 0; footers[key].replaceChildren(); host(key).replaceChildren();
    if (key === "links") { counts.usable = 0; counts.pending = 0; pendingActivation = undefined; selectableLinks.clear(); pilotChoices.clear(); displayedLinkIds.clear(); $("project-choice").replaceChildren(); }
    else { sectionNote("connections", ""); host(key).append(connectionNote); }
  };
  const attachFooter = (key: Section) => { host(key).append(footers[key]); };
  const pageButton = (key: Section, label: string, cursor: string | null) => {
    footers[key].replaceChildren();
    const button = document.createElement("button"); button.type = "button"; button.className = "btn btn-secondary"; button.textContent = label;
    button.onclick = () => { void attempt(async epoch => { await loadPage(key, cursor, epoch); }); };
    footers[key].append(button);
  };
  // A failed page discards its accumulated rows and stored cursor: recovery re-reads
  // page one rather than reusing a cursor whose listing is no longer trusted. The drawer is
  // opened so the reload control is visible rather than hidden behind a collapsed summary.
  const sectionFailure = (key: Section) => {
    resetSection(key);
    if (key === "links") {
      linksUnavailable = true;
      if (pilotSelection === undefined) {
        if (explicitProjectChoice) { explicitProjectChoice = undefined; requireProjectChoice = true; }
        hideReview(); reviewFailure = false;
      }
    } else connectionsUnavailable = true;
    drawerOpen = true;
    sectionNote(key, key === "links" ? "The project link listing is unavailable or incomplete, so no link is shown or selectable here. No project permission is confirmed. Existing connections are unaffected; choose Reload project links to read the first page again." : "The connection listing is unavailable or incomplete, so no connection record is shown here. This listing failure alone neither performs nor undoes a disconnect, and confirms no permission. Choose Reload connections to read the first page again.");
    pageButton(key, key === "links" ? "Reload project links" : "Reload connections", null); attachFooter(key);
    if (key === "links") { note("review-error", ""); show("review", false); refreshGuidance(); } else layout();
  };
  const linkNote = () => sectionNote("links", counts.usable ? "Activate the exact pending generation, or choose an active link below." : pilotChoices.size ? "Active pilot links can be selected for review in the project handoff." : cursors.links ? "No selectable project link appears on the pages read so far. Choose Show more project links to continue reading your exact recorded links." : counts.links ? "Your recorded project links are listed, but none is currently selectable. Ask the project owner to check the exact generation." : "No project link exists. Ask the project owner to arrange access for this account, then choose Refresh here.");
  const connectionsNote = () => { if (counts.connections) { sectionNote("connections", ""); return; } sectionNote("connections", cursors.connections ? "No connection record appears on the pages read so far. Choose Show more connections to continue reading your exact recorded connections." : "No connection record exists for this account. A host OAuth grant and exact project consent in this browser create one."); };
  function renderLink(link: PageLink, usable: boolean) {
    if (displayedLinkIds.has(link.linkId)) return;
    displayedLinkIds.add(link.linkId);
    counts.links++;
    const activate = usable && !link.active;
    const outcome = document.createElement("p"); outcome.className = "callout"; outcome.hidden = true;
    // The badge and the explanation both come from the server's recorded reason, so an
    // unusable generation says which fact withdrew it rather than sharing one line with
    // every other unusable generation.
    const [label, tone]: [string, Tone] = !usable ? unselectableBadge(link.reason) : link.active ? ["Active", "ok"] : ["Pending activation", "warn"];
    recordCard($("links"), {
      title: `${link.projectId} · generation ${link.generation}`, badge: label, tone, dim: !usable,
      // active only records that this generation was activated once. In force now is the
      // live verdict, so a revoked or expired row whose exact selector still reads
      // "active": true cannot be read here as current authority.
      meta: [`Backend ${link.backendId}`, `Agent access source ${link.sourceCredentialId}`, `In force now: ${link.inForce ? "yes" : "no"}`, link.active ? `Activation record: activated${link.inForce ? "" : " — a record, not current authority"}` : `Activate by ${expiryDescription(link.activationExpiresAt)}`, `Link access ends ${expiryDescription(link.expiresAt)}`],
      explanation: usable ? link.active ? "Active and selectable for an exact project connection; this listing alone is not proof of current authority."
        : link.pilotIssued === true ? "Pending activation. Review this exact generation before activating it."
        : "Pending activation: compare this exact generation with the owner receipt in your own protected terminal, then activate it." : unselectableNote(link.reason),
      details: link, scopes: link.scopes, outcome: activate ? outcome : undefined,
      action: activate ? { label: "Activate this project link", primary: true, run: () => { void runActivation(link, (message, failed) => {
        outcome.className = failed ? "callout failed" : "callout"; outcome.textContent = message; outcome.hidden = !message;
        // The listing reloads before the rest of a refresh runs, so a failure thrown after
        // that reload reaches a card the document has already replaced. The one global
        // status line is where it has to go instead: an outcome that reaches no surface at
        // all is the whole defect this control was fixed for.
        if (message && !outcome.isConnected) announce(message);
      }); } } : undefined,
    });
    // Keep pilot links out of automatic activation and selection in unscoped handoffs.
    if (link.pilotIssued !== true) {
      if (usable) counts.usable++;
      if (activate) counts.pending++;
      if (activate && pendingActivation === undefined) pendingActivation = link;
    }
    if (!usable || !link.active) return;
    const picker = $("project-choice") as HTMLSelectElement;
    (link.pilotIssued === true ? pilotChoices : selectableLinks).set(link.linkId, link);
    const option = document.createElement("option"); option.value = link.linkId;
    option.textContent = `${link.projectId} · ${link.backendId} · generation ${link.generation}${link.pilotIssued === true ? " · pilot" : ""}`;
    picker.append(option);
  }
  function renderConnection(connection: Connection) {
    counts.connections++;
    // absoluteExpiresAt is Coord's application cap, not component-grant revocation: the
    // host's OAuth grant and refresh credentials can still exist at the authorization
    // server after Coord stops honouring this record, and revokeConnection deliberately
    // remains available to the same user after expiry. Disconnect is that credential
    // cleanup only; it never extends expiry, revives authority or deletes a tombstone.
    const removable = !connection.revoked;
    const [label, tone]: [string, Tone] = connection.revoked ? ["Revoked tombstone", "muted"] : connection.expired ? ["Coord access expired", "warn"] : ["Registered", "ok"];
    const explanation = connection.revoked ? "Disconnected: its OAuth grant was removed and Coord refuses it. The record is retained as a revoked tombstone and was not deleted."
      : connection.expired ? "This is not revocation: Coord's application cap has passed, so Coord already refuses this connection, but the host's OAuth grant and refresh credentials may still exist at the authorization server, and Disconnect remains available to remove them."
      : "Registered record — current authority is not confirmed by this listing.";
    // Revoking a connection cannot change links, identity or handoff state, so only the
    // connections section is re-read: that is what keeps the sections independent.
    recordCard($("connection-list"), {
      title: connection.projectId, badge: label, tone, dim: connection.revoked,
      meta: [`Recorded access deadline ${expiryDescription(connection.absoluteExpiresAt)}`],
      explanation, details: connection,
      action: removable ? { label: "Disconnect this exact connection", run: () => { void attempt(async turn => { await mutate("oauthAuthority:revokeConnection", { connectionId: connection.connectionId }); if (turn !== generation) return; const reloaded = await loadPage("connections", null, turn); if (turn !== generation) return; announce(!reloaded ? revokedStaleNote : cursors.connections ? revokedNote : revokedCompleteNote); await readHandoff(turn); }); } } : undefined,
    });
  }
  function appendRows(key: Section, rows: unknown, complete: unknown, cursor: unknown) {
    if (!Array.isArray(rows)) throw new Error("Invalid listing");
    for (const value of rows) {
      const row = object(value);
      if (key === "links") renderLink(row as unknown as PageLink, row.selectable === true);
      else renderConnection(row as unknown as Connection);
    }
    if (key === "links") {
      if (explicitProjectChoice && !projectOption(explicitProjectChoice)) {
        explicitProjectChoice = undefined;
        requireProjectChoice = true;
      }
      const picker = $("project-choice") as HTMLSelectElement;
      if ((requireProjectChoice || (!selectableLinks.size && !!pilotChoices.size)) &&
          (selectableLinks.size || pilotChoices.size) && !Array.from(picker.children).some(option => (option as HTMLOptionElement).value === "")) {
        const placeholder = document.createElement("option");
        placeholder.value = ""; placeholder.textContent = "Choose a project link"; picker.append(placeholder);
      }
      picker.value = unscopedChoice()?.linkId ?? "";
    }
    cursors[key] = complete === true || typeof cursor !== "string" || !cursor ? null : cursor;
    if (cursors[key]) pageButton(key, key === "links" ? "Show more project links" : "Show more connections", cursors[key]); else footers[key].replaceChildren();
    if (key === "links") { linksUnavailable = false; linkNote(); } else { connectionsUnavailable = false; connectionsNote(); }
    attachFooter(key);
    if (key === "links") refreshGuidance(); else layout();
  }
  // Step 4 reviews itself: the exact server-derived binding is read as soon as a pending
  // handoff has a selectable link, and again whenever the selection changes, so no human has
  // to find a separate Review button before they can see what they are authorizing.
  // Authorize is offered only for a tuple connect:review actually returned for this exact
  // (linkId, generation), with the server's own digest; a failed, superseded, mismatched or
  // no-longer-pending review withdraws it instead of leaving it standing.
  async function autoReview(epoch: number): Promise<void> {
    const link = chosenLink();
    if (!link || !link.active || !flow.handoff) return;
    const token = ++reviewToken;
    reviewFailure = false; note("review-error", ""); show("review", false); handoffActions();
    const withheld = (message: string) => {
      hideReview(); reviewFailure = true; note("review-error", message); show("review", true); handoffActions();
      badge("handoff-badge", "Review unavailable — Authorize withheld", "warn");
      text("handoff-note", "No exact connection is displayed, so there is nothing to authorize yet.");
      handoffChrome("pending");
    };
    let result: RecordValue;
    try { result = object(await read("connect:review", { handoffId: flow.handoff, linkId: link.linkId, generation: link.generation })); }
    catch { if (epoch !== generation || token !== reviewToken) return; withheld(reviewFailedNote); return; }
    if (epoch !== generation || token !== reviewToken) return;
    const state = String(result.state);
    // connect:review is an authoritative read of this handoff, so a state it reports is
    // recorded here too: otherwise a later link-page read keeps describing a handoff that
    // is no longer pending as still awaiting this human's decision.
    if (state !== "pending") {
      handoffState = state; handoffStep = state === "authorized_awaiting_host" || state === "connected" ? "settled" : "unavailable";
      freshGrantRequired = result.freshGrantRequired === true;
      hideReview(); showPicker(false); show("cancel", false); show("cancel-zone", false);
      text("handoff-note", handoffNote(state));
      const [label, tone] = stateBadge(state); badge("handoff-badge", label, tone);
      handoffChrome(state); refreshGuidance(); return;
    }
    if (typeof result.digest !== "string") { withheld(reviewFailedNote); return; }
    const tuple = object(result.review);
    // The server derives the tuple from the selectors it was given, so a tuple naming a
    // different link or generation than this selection can never be authorized here.
    if (String(tuple.linkId) !== link.linkId || tuple.generation !== link.generation) { withheld(reviewMismatchNote); return; }
    reviewed = { linkId: link.linkId, generation: link.generation, digest: result.digest };
    reviewedTuple = tuple;
    const offer = result.offer === null || result.offer === undefined ? undefined : object(result.offer);
    const excluded = Array.isArray(offer?.excluded) ? (offer.excluded as unknown[]).map(String) : [];
    const disclosure: Field[] = [["What Connect offers", CONNECT_OFFER_SUMMARY]];
    if (excluded.length) disclosure.push(["Requested but not included", `${excluded.join(", ")} — Connect does not offer these, so this connection will not receive them. Authorizing below consents only to the operations listed here as permitted.`, { badge: "Not granted", tone: "warn" }]);
    kvGrid("binding-summary", [
      ["Project and backend", `${String(tuple.projectId)} · ${String(tuple.backendId)}`, { mono: true }],
      ["Agent access source", String(tuple.sourceCredentialId), { mono: true }],
      ["Access ends — absolute deadline", expiryDescription(tuple.absoluteExpiresAt)],
      ["Not granted", "", { badge: "No human approval · no task execution", tone: "muted" }],
      ...disclosure,
    ]);
    scopeRows("binding-scopes", tuple.scopes);
    text("binding", display({ ...tuple, digest: result.digest }));
    show("binding-summary", true); show("binding-scopes", true); show("binding-details", true); ($("binding-details") as HTMLDetailsElement).open = false; show("complete", true);
    badge("handoff-badge", "Exact connection reviewed", "warn");
    text("handoff-note", reviewedHandoffNote);
    handoffChrome("pending"); refreshGuidance();
  }
  // Reports whether this page was actually read and rendered. The failure is still
  // absorbed into sectionFailure here, so section independence is unchanged; the verdict
  // only lets a caller avoid describing a listing it did not read. A superseded epoch
  // reports false as well: nothing was rendered for this turn.
  async function loadPage(key: Section, cursor: string | null, epoch: number): Promise<boolean> {
    try {
      const result = object(await read(key === "links" ? "connect:linkPage" : "connect:connectionPage", cursor === null ? {} : { cursor }));
      if (epoch !== generation) return false;
      if (cursor === null) { resetSection(key); if (key === "links") { hideReview(); reviewFailure = false; } }
      appendRows(key, result[key], result.complete, result.nextCursor);
    } catch { if (epoch === generation) sectionFailure(key); return false; }
    // A link page that newly makes a project selectable is exactly when the open step 4 can
    // review itself. Inside refresh this is deliberately skipped: the authoritative handoff
    // read a few lines later owns that one review.
    if (key === "links" && !guidanceHeld && !$("handoff").hidden && handoffState === "pending" && reviewed === undefined && chosenLink()) await autoReview(epoch);
    return true;
  }
  // Disconnecting the connection bound to the handoff open in this tab leaves
  // connect:status refusing that revoked row. Reading it again here is what stops the
  // handoff card from keeping an earlier "Connected" claim, and a refusal is reported as an
  // inactive handoff rather than failing the whole refresh or the confirmed disconnect.
  // Returns the authoritative state, or undefined when the read was refused or superseded.
  async function readHandoff(epoch: number): Promise<string | undefined> {
    if (!flow.handoff) { handoffStep = "absent"; handoffState = undefined; pilotSelection = undefined; freshGrantRequired = false; return undefined; }
    let status: RecordValue;
    try { status = object(await read("connect:status", { handoffId: flow.handoff })); }
    catch {
      if (epoch !== generation) return undefined;
      pilotSelection = null;
      freshGrantRequired = false;
      handoffStep = "unavailable"; handoffState = undefined;
      show("handoff", true); hideReview(); showPicker(false); show("cancel", false); show("cancel-zone", false);
      reviewFailure = false; note("review-error", ""); show("review", false);
      badge("handoff-badge", "Unavailable", "danger");
      text("handoff-note", handoffUnavailableNote); handoffChrome(undefined); refreshGuidance(); return undefined;
    }
    if (epoch !== generation) return undefined;
    const state = String(status.state);
    const scoped = status.pilotSelection;
    const exact = scoped && typeof scoped === "object" && (scoped as RecordValue).state === "selected" ? (scoped as RecordValue).link : null;
    const nextPilot = scoped === undefined ? undefined : pilotLink(exact) && exact.selectable && !exact.revoked
      ? { ...exact, inForce: exact.active, expired: false, reason: null, pilotIssued: true } : null;
    freshGrantRequired = status.freshGrantRequired === true ||
      (state === "pending" && !!scoped && typeof scoped === "object" && (scoped as RecordValue).freshGrantRequired === true);
    text("cancel-warning", freshGrantRequired ? "Cancelling ends this attempt. A fresh host login is required to choose another link."
      : "Ends this pending attempt and its link, which cannot be revived. It does not disconnect any established connection or close this host login grant, which stays usable for a new link.");
    if (state === "pending" && reviewed && (nextPilot === null || (nextPilot && (!nextPilot.active || nextPilot.linkId !== reviewed.linkId ||
        nextPilot.generation !== reviewed.generation)) || (pilotSelection !== undefined && nextPilot === undefined))) hideReview();
    pilotSelection = nextPilot;
    handoffState = state;
    handoffStep = state === "pending" ? "actionable" : state === "authorized_awaiting_host" || state === "connected" ? "settled" : "unavailable";
    show("handoff", true);
    // An unrelated disconnect elsewhere on the page re-reads this handoff, so a binding this
    // human already reviewed keeps its note, its badge and its Authorize button: only a state
    // change retracts them. Rewriting a reviewed pending handoff back to the pre-review
    // prompt would ask for a decision that was already taken, and re-reviewing it would
    // replace a digest the human has already compared.
    if (state !== "pending" || (reviewed === undefined && !reviewFailure)) {
      text("handoff-note", handoffNote(state));
      const [label, tone] = stateBadge(state); badge("handoff-badge", label, tone);
    }
    if (state !== "pending") { hideReview(); reviewFailure = false; note("review-error", ""); show("review", false); }
    showPicker(state === "pending" && hasProjectChoices());
    show("cancel", state === "pending"); show("cancel-zone", state === "pending");
    handoffChrome(state);
    refreshGuidance();
    if (state === "pending" && reviewed === undefined && !reviewFailure && chosenLink()) await autoReview(epoch);
    return state;
  }
  async function refresh(epoch: number, force = false) {
    // identity supplies only the user ID and the fact that these sections exist; each
    // listing then reads its own first page, so both start with a real cursor and
    // either section can fail without hiding the other or Disconnect.
    await attach(force); const current = await read("connect:identity") as Identity;
    if (epoch !== generation) return;
    signedInUserId = cleanText(current.userId);
    text("user-id", truncateId(signedInUserId)); text("user-id-full", signedInUserId); note("copy-note", "");
    show("signin", false); show("identity", true); show("secondary", true);
    // Signing in is not a transient event worth a banner: the account pill above states it,
    // and from here every state belongs to a focus card or to the idle step line.
    announce("");
    // Both selectors are resolved by their own authoritative read before any guidance is
    // written, so the idle step line and each card describe what the server actually
    // reported instead of only what the URL supplied. Guidance is held until then.
    guidanceHeld = true;
    try {
      await loadPage("links", null, epoch);
      await loadPage("connections", null, epoch);
      if (epoch !== generation) return;
      // Onboarding has no link to read yet, so the idle view opens on the listing that
      // carries that instruction. A tab the human chose themselves is never overridden.
      if (!tabChosen && availability() === "none") activeTab = "links";
      requestStep = "absent";
      if (flow.request) {
        const request = await read("mcpConsent:getAuthRequest", { requestId: flow.request }); if (epoch !== generation) return;
        show("oauth", true); show("return-client", false); show("oauth-next", false); oauthRequest = undefined; clientLabel = "";
        if (!request) { requestStep = "unavailable"; text("oauth-details", "This agent request is unavailable or expired. Start again from the host."); oauthHero("This agent login request is unavailable"); note("oauth-note", "This agent authorization request is unavailable or expired, so nothing here can be allowed or denied. Run a fresh host login (codex mcp login or claude mcp login) to produce a new request."); badge("oauth-badge", "Unavailable or expired", "danger"); kvGrid("oauth-summary", []); scopeRows("oauth-scopes", []); show("oauth-approve", false); show("oauth-deny", false); }
        else { const details = object(request); oauthRequest = details; clientLabel = typeof details.clientName === "string" ? details.clientName : ""; oauthSummary(details, String(details.status)); ($("oauth-exact") as HTMLDetailsElement).open = false; text("oauth-details", display(details)); show("oauth-approve", details.status === "pending"); show("oauth-deny", details.status === "pending");
          if (details.status === "pending") { requestStep = "actionable"; oauthHero(clientLabel ? `Allow ${clientLabel}?` : "Allow agent login?"); note("oauth-note", oauthPendingNote()); badge("oauth-badge", "", "info"); }
          else { requestStep = "settled"; requestStatus = String(details.status); const reported = cleanText(requestStatus); oauthHero(`This agent login request is already ${reported}`); note("oauth-note", `This request is already ${reported}, so there is nothing to allow or deny here. OAuth approval alone binds no project: if your host is waiting, start an interactive host chat session and ask "Finish connecting Coord." to reach step 4.`); badge("oauth-badge", `Already ${reported}`, "muted"); }
        }
        oauthChrome();
      }
      if (flow.handoff) { await readHandoff(epoch); if (epoch !== generation) return; }
      else { handoffStep = "absent"; handoffState = undefined; pilotSelection = undefined; }
      if (ownerPanel) {
        try { await ownerPanel.load(); } catch { /* Existing Connect listings and Disconnect remain independent. */ }
      }
    } finally { guidanceHeld = false; }
    refreshGuidance();
  }
  // Signing in to an account that already exists has nothing for the human to confirm, so the
  // click that fetches the challenge is the click that opens the authenticator: one click, not
  // two. The deliberate second step survives for exactly one case — a username the server
  // reports as brand new — because a typo there would silently create a phantom account with no
  // project authority, and that confirmation screen is given its own hero and amber badge so it
  // can never read as the same button pressed twice.
  $("signin-form").onsubmit = event => { event.preventDefault(); void attempt(async epoch => {
    const username = $("username") as HTMLInputElement;
    // A retained ceremony is spent at most once, and only for the exact username it was
    // fetched for, so a challenge can never be replayed or used for a different account.
    let selected = ceremony?.username === username.value ? ceremony : undefined;
    ceremony = undefined;
    if (!selected) {
      const start = object(await publicMutation("authSignin:startSignInWithUsernamePasskey", { username: username.value })); if (epoch !== generation) return;
      if (start.success !== true || !["register", "authenticate"].includes(String(start.step))) throw new Error("Sign in unavailable");
      const step = start.step as "register" | "authenticate";
      selected = { username: username.value, step, options: start.options };
      if (step === "register") {
        // The confirmation belongs inside the card holding the decision, not in a banner above
        // it, and the card visibly becomes a different screen while it holds that decision.
        ceremony = selected;
        text("signin-hero", "Create a new account"); badge("signin-badge", "New username", "warn");
        text("login", "Create account with passkey");
        text("signin-note", "This username is new. Check for typos before confirming, then choose Create account with passkey. The new account will have no project authority."); return;
      }
    }
    const attempted = selected; controller = new AbortController(); show("abort", true); $("abort").removeAttribute("disabled");
    // Set only by the dismissed-or-never-activated retry below, which is the one exit that
    // deliberately leaves step 1 holding a retained challenge instead of resetting it.
    let retained = false;
    try {
      let credential: Credential | null;
      try {
        credential = attempted.step === "register" ? await navigator.credentials.create({ publicKey: creationOptions(attempted.options), signal: controller.signal }) : await navigator.credentials.get({ publicKey: requestOptions(attempted.options), signal: controller.signal });
      } catch (failure) {
        // NotAllowedError is the browser refusing to open or complete the prompt — a dismissed
        // sheet, or a user-activation window that expired while the challenge was being
        // fetched on a slow network. Nothing was sent, so this is not an uncertain outcome:
        // the challenge for this exact username is kept and the next click opens the prompt
        // straight from it, with no network round trip before the authenticator appears.
        // An abort from Cancel passkey prompt, Sign out or pagehide bumps the epoch first and
        // is deliberately excluded here, so it still resets the card as it always did.
        if (epoch === generation && attempted.step === "authenticate" && (failure as { name?: unknown } | null)?.name === "NotAllowedError") {
          ceremony = attempted; retained = true;
          text("login", "Sign in with passkey");
          text("signin-note", "Your authenticator prompt did not complete (cancelled or browser activation timed out). No session was started. Choose Sign in with passkey to try again, or edit the username.");
          announce(""); return;
        }
        throw failure;
      }
      if (epoch !== generation) return;
      if (!credential) { announce("Passkey interaction cancelled. No new session or project permission was confirmed; Continue with passkey starts a fresh challenge."); return; }
      const response = credentialResponse(credential as PublicKeyCredential, attempted.step === "register");
      const result = object(await publicMutation(attempted.step === "register" ? "authSignin:finishSignUpWithUsernamePasskey" : "authSignin:finishSignInWithUsernamePasskey", { response: response as Value, ...(attempted.step === "register" ? { username: attempted.username } : {}) }));
      if (result.status !== "complete") throw new Error("Verification unavailable");
      const tokens = result.tokens as Parameters<AuthClient["setSession"]>[0];
      if (epoch !== generation) { if ("refreshToken" in tokens) void revokeSession(tokens.refreshToken); return; }
      sessionChange = sessionChange.catch(() => undefined).then(async () => { if (epoch !== generation) { if ("refreshToken" in tokens) await revokeSession(tokens.refreshToken); return; } await auth.setSession(tokens); if (epoch !== generation) await auth.signOut(); });
      await sessionChange; if (epoch !== generation) return; await refresh(epoch);
    } finally { if (epoch === generation) { controller = undefined; show("abort", false); if (!retained) resetSignin(); } }
  }); };
  // Editing the username retires anything fetched for the previous one immediately: a retained
  // new-account confirmation or retry challenge belongs to that exact username, and leaving the
  // card in its changed shape beside a different name would misstate which account is at stake.
  $("username").oninput = () => { if (!ceremony) return; ceremony = undefined; resetSignin(); };
  $("abort").onclick = () => { generation++; controller?.abort(); controller = undefined; ceremony = undefined; show("abort", false); resetSignin(); busy(false); announce("Passkey interaction cancelled locally. A finish request already sent may have completed; sign in again to inspect your account. No project permission is confirmed."); };
  $("signout").onclick = () => { generation++; ownerPanel?.reset(true); controller?.abort(); controller = undefined; ceremony = undefined; reviewed = undefined; reviewedTuple = undefined; reviewFailure = false; reviewToken++; flow = {}; pilotSelection = undefined; explicitProjectChoice = undefined; requireProjectChoice = false; freshGrantRequired = false; returnClientUrl = undefined; signedInUserId = ""; oauthRequest = undefined; clientLabel = ""; requestStep = "absent"; requestStatus = ""; handoffStep = "absent"; handoffState = undefined; linksUnavailable = false; connectionsUnavailable = false; drawerOpen = false; activationDrawer = false; activeTab = "connections"; tabChosen = false; sessionStorage.removeItem(flowKey); client.clearAuth(); for (const id of ["identity", "oauth", "handoff", "activate-link", "secondary", "abort", "review", "complete", "handoff-actions"]) show(id, false); ($("identity") as HTMLDetailsElement).open = false; text("user-id", ""); text("user-id-full", ""); resetSection("links"); resetSection("connections"); note("link-note", "Loading your exact project links…"); text("binding", ""); text("oauth-details", ""); note("review-error", ""); note("activate-error", ""); note("step-progress", ""); note("copy-note", ""); note("oauth-note", ""); show("oauth-next", false); resetSignin(); showPicker(false); show("signin", true); busy(true); const signOut = auth.signOut(); clearTokens(); sessionChange = sessionChange.catch(() => undefined).then(() => signOut).finally(() => { clearTokens(); busy(false); }); announce("Signed out locally. This does not disconnect existing agent grants. Previously submitted actions may have completed; sign in again to inspect authoritative status."); };
  $("refresh").onclick = () => { void attempt(epoch => refresh(epoch, true)); };
  // Copying is local and reads only the displayed public identifier, so it stays outside
  // attempt and never claims a server outcome. It copies the exact full ID rather than the
  // truncated pill. A browser or fixture with no Clipboard API is told to copy manually
  // rather than left with a silently dead control. Both the account menu and the inline
  // onboarding control share one implementation.
  const copyUserId = () => { void (async () => {
    const value = $("user-id-full").textContent;
    if (!value) { note("copy-note", "No Application user ID is displayed yet. Sign in first."); return; }
    try {
      const clipboard = navigator.clipboard as Clipboard | undefined;
      if (typeof clipboard?.writeText !== "function") throw new Error("Clipboard unavailable");
      await clipboard.writeText(value);
      note("copy-note", "Application user ID copied. It is a public identifier, not a credential; never copy session tokens, authorization codes or passkey responses.");
    } catch { note("copy-note", "This browser did not allow copying. Open the account menu above to read the exact Application user ID and copy it manually."); }
  })(); };
  for (const id of ["copy-user-id", "copy-user-id-inline"]) $(id).onclick = copyUserId;
  // Local view state only. Neither control reads, writes or claims any authority; each
  // simply chooses which already-read listing is on screen.
  $("secondary-toggle").onclick = () => { drawerOpen = !drawerOpen; layout(); };
  for (const [id, key] of [["tab-connections", "connections"], ["tab-links", "links"]] as const) $(id).onclick = () => { activeTab = key; tabChosen = true; layout(); };
  // Changing the selection retires the displayed binding immediately and reviews the new one
  // automatically. The epoch bump plus the review token mean the answer for the selection
  // left behind can never land on the selection now chosen.
  $("project-choice").onchange = () => {
    if (handoffState !== "pending" || pilotSelection !== undefined) return;
    const selected = ($("project-choice") as HTMLSelectElement).value;
    explicitProjectChoice = projectOption(selected) ? selected : undefined;
    requireProjectChoice = !explicitProjectChoice;
    generation++; hideReview(); reviewFailure = false; note("review-error", ""); show("review", false); busy(false);
    badge("handoff-badge", "Reading the exact connection…", "info");
    text("handoff-note", "Project selection changed. This exact selection is being read again; a request already submitted may have completed, so refresh status if uncertain.");
    handoffChrome("pending");
    if (explicitProjectChoice) void attempt(epoch => autoReview(epoch));
    else refreshGuidance();
  };
  $("review").onclick = () => { void attempt(epoch => autoReview(epoch)); };
  // The authorized state is recorded in handoffState, exactly as a fresh connect:status
  // read would record it, so no later link-page read retracts this confirmed outcome or
  // re-renders a control this click retired. The project select and the separated cancel
  // control are retired with them: that is what a later authoritative read does, and the
  // select's change handler would otherwise ask for a review this handoff no longer accepts.
  $("complete").onclick = () => { void attempt(async epoch => { if (!reviewed || !flow.handoff) throw new Error("Exact review required"); const result = object(await mutate("connect:complete", { handoffId: flow.handoff, ...reviewed })); if (epoch !== generation) return; const state = String(result.state); reviewed = undefined; reviewedTuple = undefined; handoffState = state; handoffStep = state === "authorized_awaiting_host" || state === "connected" ? "settled" : "unavailable"; show("complete", false); show("review", false); show("binding-scopes", false); show("binding-summary", false); show("binding-details", false); showPicker(false); show("cancel", false); show("cancel-zone", false); const [label, tone] = stateBadge(state); badge("handoff-badge", label, tone); text("handoff-note", stateMessage(state)); handoffChrome(state); refreshGuidance(); }); };
  $("cancel").onclick = () => { void attempt(async epoch => { if (!flow.handoff) return; await mutate("connect:cancel", { handoffId: flow.handoff }); if (epoch === generation) await refresh(epoch); }); };
  for (const [id, approve] of [["oauth-approve", true], ["oauth-deny", false]] as const) $(id).onclick = () => { void attempt(async epoch => {
    if (!flow.request) return; const result = object(await action("mcpConsent:authorize", { requestId: flow.request, approve })); if (epoch !== generation) return;
    show("oauth-approve", false); show("oauth-deny", false);
    // The decision replaces the open question in place: the hero states the outcome, the
    // pending subtitle and the permission list retire, and one next-step box carries the
    // exact remaining clicks. #oauth-summary still holds the server status read before this
    // decision, so the local outcome is restated there too. Return to requesting client is
    // named only once that button is actually rendered.
    const decision = approve ? "approved" : "denied";
    requestStep = "settled"; requestStatus = decision; refreshGuidance();
    oauthHero(approve ? "Approved — return to your requesting client" : "Denied — no project was authorized");
    badge("oauth-badge", `${approve ? "Approved" : "Denied"} in this browser`, approve ? "ok" : "danger");
    if (oauthRequest) oauthSummary(oauthRequest, `${decision} in this browser — the requesting client has not received it yet`);
    note("oauth-note", "");
    note("oauth-next", `This request is ${decision} in this browser. No callback destination is confirmed yet, so nothing here has handed that result back to the requesting host.`);
    oauthChrome();
    if (typeof result.redirectUrl === "string") {
      const url = new URL(result.redirectUrl); if (!["https:", "http:"].includes(url.protocol) || (url.protocol === "http:" && !["127.0.0.1", "localhost", "[::1]"].includes(url.hostname))) throw new Error("Unexpected return URL");
      returnClientUrl = url.href; show("return-client", true);
      badge("oauth-badge", `${approve ? "Approved" : "Denied"} — return to client`, approve ? "ok" : "danger");
      if (oauthRequest) oauthSummary(oauthRequest, `${decision} — click Return to requesting client below`);
      note("oauth-next", approve ? oauthReturnApproved : oauthReturnDenied);
      oauthChrome();
    }
  }); };
  $("return-client").onclick = () => { if (returnClientUrl) location.assign(returnClientUrl); };
  $("activate-link-action").onclick = () => { const link = activationTarget(); if (!link) return; void runActivation(link, reportActivation); };
  if (!window.isSecureContext || typeof PublicKeyCredential === "undefined") { announce("Passkeys require a supported secure browser. Open this exact HTTPS page in a browser that supports your authenticator; no sign-in is available here."); busy(true); return; }
  await auth.init();
  if (auth.getSnapshot().isAuthenticated) await attempt(epoch => refresh(epoch));
  else { announce(""); resetSignin(); }
  window.addEventListener("pagehide", () => { generation++; controller?.abort(); ownerPanel?.reset(); auth.dispose(); });
}
if (typeof document !== "undefined") void startConnect().catch(() => { announce("Connect is unavailable. Use the exact protected link from your trusted deployment and retry; no permission is confirmed."); });

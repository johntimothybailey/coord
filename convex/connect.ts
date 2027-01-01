import { v } from "convex/values";
import { components } from "./_generated/api.js";
import { internalMutation, internalQuery, mutation, query } from "./server.js";
import type { Doc, MutationCtx, QueryCtx } from "./server.js";
import { authenticate, authorizeActor, bounded, canonical, digest, fail, integer } from "./auth.js";
import { bindOAuth, consentForSession, currentConnection, currentGrant, currentLink, linkSourceUnavailable, oauthResource, sessionUser, installIdentityLink, installLinkArgs, validateLineage } from "./oauthAuthority.js";
import type { AuthorityCtx } from "./oauthAuthority.js";
import { CONNECTION_CAP_MS } from "./oauthPolicy.js";
import { CONNECT_BASELINE_SCOPE, CONNECT_OFFER_SUMMARY, CONNECT_SCOPE_PURPOSE, connectConsentSelection, connectExcludedScopes, connectOfferedSubset } from "../src/oauth-scopes.js";
import { pilotGrantRequiresFreshLogin, pilotHandoffSelection } from "./ownerLinking.js";
import { CAPABILITIES, CLIENT_VERSION, PROTOCOL_VERSION } from "../src/protocol.js";

export const HANDOFF_TTL_MS = 10 * 60_000;
// A cancelled or timed-out attempt ends only itself, so one live grant may open successive
// attempts. The cap keeps that bounded: rows are history and are never deleted, so an
// unbounded restart loop would grow one grant's handoff list without limit.
export const MAX_CONNECT_ATTEMPTS = 10;
const selector = { handoffId: v.string() };
const reviewArgs = { ...selector, linkId: v.id("identityLinks"), generation: v.number() };
export async function verifiedAccess(ctx: AuthorityCtx, bearer: string) {
  bounded(bearer, 4096, "OAuth bearer");
  if (!ctx.runQuery) fail("UNAUTHORIZED", "OAuth state unavailable");
  const verified = await ctx.runQuery(components.mcp.tokens.verify, { hash: await digest(bearer), now: Date.now() });
  if (!verified || verified.kind !== "access" || verified.resource !== oauthResource()) fail("UNAUTHORIZED", "Current access bearer required");
  const userId = ctx.db.normalizeId("users", verified.userId);
  const user = userId && await ctx.db.get(userId);
  if (!user || !user.enabled || user.disabledAt !== undefined) fail("UNAUTHORIZED", "Application identity unavailable");
  const grant = await currentGrant(ctx, user._id, verified.grantId);
  if (grant.clientId !== verified.clientId || grant._creationTime + CONNECTION_CAP_MS <= Date.now()) fail("UNAUTHORIZED", "Current OAuth grant unavailable");
  return { user, grant, scopes: grant.scopes.filter(scope => verified.scopes.includes(scope)) };
}
function stateOf(handoff: Doc<"connectHandoffs">) {
  if (handoff.state === "cancelled") return "cancelled" as const;
  if (handoff.state === "completed") return handoff.connectedAt === undefined ? "authorized_awaiting_host" as const : "connected" as const;
  return handoff.expiresAt <= Date.now() || handoff.absoluteExpiresAt <= Date.now() ? "expired" as const : "pending" as const;
}
// Rows written before attempts were numbered carry no attempt and are read as attempt 1, so
// a grant that already holds exactly one terminal row restarts at attempt 2 instead of
// staying terminal forever.
const attemptOf = (handoff: Doc<"connectHandoffs">) => handoff.attempt ?? 1;
// The newest attempt of one grant, chosen by the stored counter rather than by insertion
// order or creation time: the index key is (grantId, attempt) and an unnumbered row sorts
// below every numbered one, so a descending read is deterministic for old and new rows alike.
function latestAttempt(ctx: QueryCtx | MutationCtx, grantId: string) {
  return ctx.db.query("connectHandoffs").withIndex("by_grant_attempt", q => q.eq("grantId", grantId)).order("desc").first();
}
// Exactly two endings belong to the attempt itself: the human cancelled it, or its own
// ten-minute window passed. Those may be followed by a new attempt on the same live grant,
// which re-runs browser sign-in and exact-project consent in full and inherits nothing from
// the row it follows. No other ending is restartable, but not every one of them names a fresh
// host login: an attempt authorized in the browser is not restartable because it still has to
// bind, and its guidance asks the host again rather than naming any login. The endings that do
// name a fresh host login are the grant's own 24-hour cap, a grant already bound or whose
// connection was withdrawn, and the attempt cap.
function restartable(handoff: Doc<"connectHandoffs">, grantCreatedAt: number) {
  const state = stateOf(handoff);
  if (state !== "cancelled" && state !== "expired") return false;
  if (handoff.absoluteExpiresAt <= Date.now() || grantCreatedAt + CONNECTION_CAP_MS <= Date.now()) return false;
  return attemptOf(handoff) < MAX_CONNECT_ATTEMPTS;
}
async function ownHandoff(ctx: QueryCtx | MutationCtx, id: string) {
  if (!/^[a-f0-9]{64}$/.test(id)) fail("NOT_FOUND", "Connect attempt unavailable");
  const user = await sessionUser(ctx);
  const handoff = await ctx.db.query("connectHandoffs").withIndex("by_stable_id", q => q.eq("id", id)).unique();
  if (!handoff || handoff.userId !== user._id) fail("NOT_FOUND", "Connect attempt unavailable");
  return handoff;
}
async function handoffGrant(ctx: AuthorityCtx, handoff: Doc<"connectHandoffs">) {
  const grant = await currentGrant(ctx, handoff.userId, handoff.grantId);
  if (grant.clientId !== handoff.clientId || grant.resource !== handoff.resource || grant._creationTime !== handoff.grantCreatedAt || handoff.absoluteExpiresAt !== grant._creationTime + CONNECTION_CAP_MS || handoff.absoluteExpiresAt <= Date.now()) fail("UNAUTHORIZED", "Connect grant changed or expired");
  return grant;
}
async function reviewTuple(ctx: QueryCtx | MutationCtx, handoff: Doc<"connectHandoffs">, linkId: Doc<"identityLinks">["_id"], generation: number) {
  const grant = await handoffGrant(ctx, handoff);
  if (handoff.state === "pending") {
    const pilot = await pilotHandoffSelection(ctx, handoff);
    if (pilot && (pilot.state !== "selected" || pilot.link.linkId !== linkId || pilot.link.generation !== generation)) {
      fail("FORBIDDEN", "This handoff requires its intended pilot project link");
    }
  }
  const { link, source, membership } = await currentLink(ctx, await ctx.db.get(linkId));
  if (link.userId !== handoff.userId || link.generation !== generation) fail("FORBIDDEN", "Exact own project link required");
  // Workflow-limited Connect consent: read is the baseline, and proposal or human
  // approval routing is included only when that workflow was actually requested and
  // the owner's link selected it. A permission Connect does not offer is excluded
  // here rather than silently consented, and the exclusion is disclosed below.
  const eligible = handoff.originalScopes.filter(scope => grant.scopes.includes(scope) && link.scopes.includes(scope));
  const scopes = connectOfferedSubset(eligible);
  if (!scopes.includes(CONNECT_BASELINE_SCOPE)) fail("FORBIDDEN", "Connect requires current read scope to verify project access");
  // handoffId is the first digested field, so a reviewed tuple belongs to one exact attempt.
  // When a cancelled or timed-out attempt is followed by another on the same grant, the
  // consent shown for the old one hashes to a different digest and cannot complete the new
  // one, and complete's own selector still refuses the superseded row as terminal.
  const review = { handoffId: handoff.id, grantId: grant._id, userId: handoff.userId, clientId: handoff.clientId, resource: handoff.resource, grantCreatedAt: handoff.grantCreatedAt, backendId: link.backendId, projectId: link.projectId, sourceCredentialId: source.id, linkId: link._id, generation: link.generation, scopes, absoluteExpiresAt: Math.min(handoff.absoluteExpiresAt, link.expiresAt, source.expiresAt, membership.expiresAt) };
  // Disclosure sits outside the digested tuple: the digest still covers exactly the
  // reviewed fields, so an already-issued review binding keeps its existing shape.
  // excluded names the permissions this host's own OAuth grant holds that Connect does
  // not offer, so the human reads what their host asked for and will not receive. A
  // narrower owner link is a separate ceiling and is already visible in the scope list.
  const offer = { summary: CONNECT_OFFER_SUMMARY, granted: scopes.map(scope => ({ scope, purpose: CONNECT_SCOPE_PURPOSE[scope]! })), excluded: connectExcludedScopes(grant.scopes) };
  return { review, digest: await digest(canonical(review)), offer };
}
async function currentRoot(ctx: AuthorityCtx, connection: Doc<"mcpConnections">, scope?: string) {
  if (!connection.rootCredentialId) fail("UNAUTHORIZED", "Connect root is not bound");
  const root = await ctx.db.query("credentials").withIndex("by_stable_id", q => q.eq("id", connection.rootCredentialId!)).unique();
  if (!root || root.role !== "agent" || root.connectionId !== connection._id) fail("UNAUTHORIZED", "Connect root unavailable");
  const identity = { backendId: connection.backendId, projectId: connection.projectId, protocolVersion: PROTOCOL_VERSION, clientVersion: CLIENT_VERSION, capabilities: [...CAPABILITIES], requestId: "connect_status" };
  await authorizeActor(ctx, identity, root, ["agent"]);
  await validateLineage(ctx, root, connection.projectId, scope);
}
const browseArgs = { cursor: v.optional(v.string()), pageSize: v.optional(v.number()) };
function browseSize(pageSize?: number) { const size = pageSize ?? 5; integer(size, 1, 25); return size; }
// A browsed range carries no server time: a cutoff recomputed per page would
// invalidate its cursor. Expiry is classified per row for display only, never
// to extend authority, which stays a fresh check in currentLink/currentConnection.
function ownLinks(ctx: QueryCtx | MutationCtx, userId: Doc<"users">["_id"], cursor: string | undefined, size: number) {
  return ctx.db.query("identityLinks").withIndex("by_user_backend", q => q.eq("userId", userId)).order("desc").paginate({ cursor: cursor ?? null, numItems: size });
}
function ownConnections(ctx: QueryCtx | MutationCtx, userId: Doc<"users">["_id"], cursor: string | undefined, size: number) {
  return ctx.db.query("mcpConnections").withIndex("by_user", q => q.eq("userId", userId)).order("desc").paginate({ cursor: cursor ?? null, numItems: size });
}
// Bounded non-paginated reads over the same stable index ranges, for identity only.
// The 101st row sets a "more" flag; it never refuses, so volume cannot lock a user out.
function ownLinkRows(ctx: QueryCtx | MutationCtx, userId: Doc<"users">["_id"]) {
  return ctx.db.query("identityLinks").withIndex("by_user_backend", q => q.eq("userId", userId)).order("desc").take(101);
}
function ownConnectionRows(ctx: QueryCtx | MutationCtx, userId: Doc<"users">["_id"]) {
  return ctx.db.query("mcpConnections").withIndex("by_user", q => q.eq("userId", userId)).order("desc").take(101);
}
// The one reason vocabulary for why a recorded link cannot be selected, shared by host
// guidance, the browser listing and the owner readback so no surface can describe a
// generation the others cannot. Every member is derived from the same currentLink check the
// gate already performs: this only names which of that check's conditions refused, decides
// nothing and widens nothing. currentLink remains the only authority gate.
//
// revoked covers both a deliberate revocation and the sweep a newer generation's install
// performs in oauthAuthority.installIdentityLink, because both leave the same recorded fact
// and both need the same remedy; the wording names both causes rather than asserting one.
export type LinkReason = "revoked" | "expired" | "activation_expired" | "source_unavailable" | "authority_unavailable";
export type LinkState = { selectable: true; reason: null } | { selectable: false; reason: LinkReason };
async function linkState(ctx: QueryCtx | MutationCtx, link: Doc<"identityLinks">): Promise<LinkState> {
  let eligible = true;
  try { await currentLink(ctx, link, false); } catch { eligible = false; /* stale links confer no selectable authority */ }
  const activationMissed = !link.active && link.activationExpiresAt <= Date.now();
  if (eligible && !activationMissed) return { selectable: true, reason: null };
  // The source credential is only consulted once the cheaper recorded facts have been
  // ruled out, so a selectable row costs exactly the reads it did before.
  const reason: LinkReason = link.revokedAt !== undefined ? "revoked"
    : !Number.isFinite(link.expiresAt) || link.expiresAt <= Date.now() ? "expired"
    : activationMissed ? "activation_expired"
    : await linkSourceUnavailable(ctx, link) ? "source_unavailable"
    : "authority_unavailable";
  return { selectable: false, reason };
}
// active records only that this generation was activated at some point; it is not a claim
// that the link is live now, and reading it as one is what made a revoked, expired row look
// current in the exact selector JSON. inForce is that live verdict, revoked and expired are
// the separate recorded facts connection rows already keep, and reason names which of them
// withdrew selectability. No field here is consulted as authority.
function linkRow(link: Doc<"identityLinks">, state: LinkState) {
  return { linkId: link._id, generation: link.generation, backendId: link.backendId, projectId: link.projectId, sourceCredentialId: link.sourceCredentialId, scopes: link.scopes, activationExpiresAt: link.activationExpiresAt, expiresAt: link.expiresAt, active: link.active, inForce: state.selectable && link.active, revoked: link.revokedAt !== undefined, expired: link.expiresAt <= Date.now(), reason: state.reason };
}
function connectionRow(connection: Doc<"mcpConnections">) {
  return { connectionId: connection._id, projectId: connection.projectId, absoluteExpiresAt: connection.absoluteExpiresAt, revoked: connection.revokedAt !== undefined, expired: connection.absoluteExpiresAt <= Date.now() };
}
// Read-only classification of what this user's own link rows currently permit, for host
// guidance only. It is never consulted as authority: every protected operation still
// rechecks the exact current grant, link, membership, source and cap at fresh server time.
// It reads the same bounded non-failing range identity uses, so listing volume cannot
// refuse it or lock a host out.
//
// The verdict covers exactly the newest 100 rows identity exposes; the 101st row is only
// the "older history exists" sentinel, never a row a verdict is derived from. Beyond that
// bound this cannot see an older active link that connect:linkPage still paginates to and
// that connect.review/connect.complete still accept by exact linkId, so an unread tail is
// reported as unread rather than as an absence. Asserting "no link" there would send
// exactly the multi-account user this guidance exists for to a second account for a link
// they already have.
//
// A link that exists for this exact user but cannot be selected is a lifecycle fact, not an
// absence: reporting it as "no selectable link" told an owner-installed user their link was
// missing or installed under another username, when neither was true. Each such state now
// carries its own verdict, so no_selectable_link keeps its original meaning of a read
// absence - the genuine no-link and different-account case - and keeps its original text.
export type LinkStatus = "active_link_ready" | "pending_link_needs_activation" | "link_revoked" | "link_expired" | "link_activation_expired" | "link_source_unavailable" | "link_authority_unavailable" | "no_selectable_link" | "no_selectable_link_in_recent_history";
const REASON_STATUS: Record<LinkReason, LinkStatus> = { revoked: "link_revoked", expired: "link_expired", activation_expired: "link_activation_expired", source_unavailable: "link_source_unavailable", authority_unavailable: "link_authority_unavailable" };
// The recorded deadline is reported only for the states a deadline actually explains, and
// only as an exact UTC timestamp read from the server's own row. An unrepresentable value
// yields null rather than an invented date, so guidance never names a deadline it lacks.
function isoDeadline(value: number): string | null {
  return Number.isFinite(value) && Number.isFinite(new Date(value).getTime()) ? new Date(value).toISOString() : null;
}
export type LinkReadiness = { linkStatus: LinkStatus; deadline: string | null };
async function linkReadiness(ctx: QueryCtx | MutationCtx, userId: Doc<"users">["_id"]): Promise<LinkReadiness> {
  const rows = await ownLinkRows(ctx, userId);
  let pending = false;
  let newest: { link: Doc<"identityLinks">; reason: LinkReason } | undefined;
  for (const link of rows.slice(0, 100)) {
    const state = await linkState(ctx, link);
    if (state.selectable) {
      if (link.active) return { linkStatus: "active_link_ready", deadline: null };
      pending = true;
      continue;
    }
    // The reported reason is the newest generation's, chosen by generation with the stable
    // link id breaking a tie, so it never depends on index or insertion order and a retried
    // call over unchanged rows returns an identical verdict.
    if (!newest || link.generation > newest.link.generation || (link.generation === newest.link.generation && link.id < newest.link.id)) newest = { link, reason: state.reason };
  }
  if (pending) return { linkStatus: "pending_link_needs_activation", deadline: null };
  // An unread tail still wins: not having read every row is a stronger qualification than
  // any reason derived from the rows that were read.
  if (rows.length > 100) return { linkStatus: "no_selectable_link_in_recent_history", deadline: null };
  if (!newest) return { linkStatus: "no_selectable_link", deadline: null };
  const deadline = newest.reason === "expired" ? isoDeadline(newest.link.expiresAt) : newest.reason === "activation_expired" ? isoDeadline(newest.link.activationExpiresAt) : null;
  return { linkStatus: REASON_STATUS[newest.reason], deadline };
}
const connectPageUrl = () => `${new URL(oauthResource()).origin}/connect`;
const handoffUrl = (id: string) => `${connectPageUrl()}?handoff=${id}`;
const CONNECT_RETRY_PROMPT = '"Finish connecting Coord again, then show its current project status."';
const CONNECT_START_PROMPT = '"Finish connecting Coord."';
const freshHostLogin = `Run a fresh host login (codex mcp login or claude mcp login), let it exit back to your shell prompt, then ask ${CONNECT_START_PROMPT} in an interactive host chat session.`;
function pilotLoginRequired(userId: Doc<"users">["_id"]) {
  return { userId, linkStatus: "pilot_link_permanently_unavailable" as const,
    next: `This host login is bound to Coord Application user ID ${userId} and tied to a pilot generation that cannot be used again. Ask the project owner to arrange an eligible link for the intended project before starting fresh authorization. ${freshHostLogin} Review and authorize that exact link in Connect when prompted.` };
}
const blockedPilotAttempt = (handoff: Doc<"connectHandoffs">) => ({
  state: stateOf(handoff), handoffId: handoff.id, expiresAt: handoff.expiresAt, ...pilotLoginRequired(handoff.userId),
});
// Plain-language, deterministic next step for whichever host is relaying it. Every state
// names the exact Application user ID this grant belongs to, that user's link readiness,
// and one unambiguous human action. A multi-account mismatch is therefore reported at the
// first host call rather than discovered as an empty project list in the browser.
// A link recorded against this exact Application user ID that cannot be selected is a
// lifecycle fact, so naming a second account here is not merely unhelpful, it is wrong: the
// grant and the link already belong to the same person. Each of these states therefore
// names the exact reason, the recorded server deadline where one explains it, the owner
// remedy, and says outright that signing in as another account will not help.
const SAME_ACCOUNT = "This is not an account mismatch: a project link is recorded against this exact Application user ID, so signing in as another account will not produce a selectable one.";
const NEW_GENERATION = "The deployment owner must install and activate a new generation of that project link for this exact Application user ID.";
function unusableLinkGuidance(linkStatus: LinkStatus, deadline: string | null): string | undefined {
  const recorded = deadline === null ? "" : ` of ${deadline}`;
  if (linkStatus === "link_expired") return `That user's newest project link is past its recorded link access deadline${recorded}, so its authority has ended and it can never be selected or activated again. ${NEW_GENERATION} ${SAME_ACCOUNT}`;
  if (linkStatus === "link_activation_expired") return `That user's newest project link was never activated and its recorded activation deadline${recorded} has passed, so that generation can no longer be activated. ${NEW_GENERATION} ${SAME_ACCOUNT}`;
  if (linkStatus === "link_revoked") return `That user's newest project link is recorded as revoked: either a newer generation's install replaced it, or it was revoked deliberately. A revoked generation can never be selected again. ${NEW_GENERATION} ${SAME_ACCOUNT}`;
  if (linkStatus === "link_source_unavailable") return `That user's newest project link is recorded, but the agent access source credential it depends on is no longer available: it was revoked, lapsed, expired, or no longer matches this link. The deployment owner must restore that source credential before any project link can be selected, then install and activate a new generation for this exact Application user ID. ${SAME_ACCOUNT}`;
  if (linkStatus === "link_authority_unavailable") return `That user's newest project link is recorded, but its current authority is unavailable for a reason this check cannot name exactly. Ask the deployment owner to inspect that exact generation. ${NEW_GENERATION} ${SAME_ACCOUNT}`;
  return undefined;
}
function linkGuidance(readiness: LinkReadiness, browseUrl: string) {
  const linkStatus = readiness.linkStatus;
  if (linkStatus === "active_link_ready") return `That user has an active project link ready to select.`;
  if (linkStatus === "pending_link_needs_activation") return `That user has a project link that is not active yet: choose Activate this project link in section 2 of the Connect page first.`;
  if (process.env.COORD_OWNER_LINKING_UI === "1" && (linkStatus === "no_selectable_link" || linkStatus === "no_selectable_link_in_recent_history")) {
    const readiness = linkStatus === "no_selectable_link" ? "This account has no selectable project link." :
      "No selectable project link appeared in the newest 100 records. Use Show more project links to check older records.";
    return `${readiness} If the project owner gave you a private request code, use Project access in the same browser tab. Enter the code only in Connect. The request grants no access.`;
  }
  if (linkStatus === "no_selectable_link_in_recent_history") return `No selectable project link appeared in the newest 100 recorded links for that user, and older links exist that this check did not read. Open ${browseUrl} and choose Show more project links in section 2 to read those older pages: an older active link may still be selectable there. If none is, install and activate an owner link plan for this exact Application user ID, or, if the link was installed for a different username, run a fresh host login signed in as that account.`;
  // Only a read absence reaches the multi-account remedy, which is the one state where a
  // different username is genuinely a candidate explanation.
  return unusableLinkGuidance(linkStatus, readiness.deadline) ?? `That user has no selectable project link. Either install and activate an owner link plan for this exact Application user ID, or, if the link was installed for a different username, run a fresh host login signed in as that account: an OAuth grant stays bound to the user who approved it and cannot be moved to another Application user ID.`;
}
// A pending step carries its browser URL structurally, so no call site can reach the
// pending wording without one and "Open undefined in a browser" cannot be written.
type HostStep = { state: "pending"; url: string } | { state: "cancelled" | "expired"; restartable: boolean } | { state: "not_started" | "authorized_awaiting_host" | "connected" };
function hostNext(step: HostStep, userId: Doc<"users">["_id"], readiness: LinkReadiness): string {
  const account = `This host login is bound to Coord Application user ID ${userId}.`;
  const link = linkGuidance(readiness, step.state === "pending" ? step.url : connectPageUrl());
  // Cancelling or timing out ends this attempt only, so the ordinary remedy is another
  // attempt from this same chat. The fresh-host-login instruction is kept for the endings a
  // new attempt genuinely cannot follow, so it never sends someone to relogin needlessly.
  const again = `Ask ${CONNECT_START_PROMPT} here again to start a new attempt on this same host login and receive a new browser link. Nothing else was disconnected.`;
  if (step.state === "pending") {
    const open = `Open ${step.url} in a browser and sign in as that exact user.`;
    if (readiness.linkStatus !== "active_link_ready" && readiness.linkStatus !== "pending_link_needs_activation") {
      return `${account} ${open} ${link} Project consent becomes available only when a current project link is active.`;
    }
    const when = readiness.linkStatus === "pending_link_needs_activation" ? "After activating the intended link, " : "Then ";
    return `${account} ${link} ${open} ${when}in section 4 review the displayed exact connection and choose Authorize this exact project connection. Come back to this chat and ask ${CONNECT_RETRY_PROMPT} Project access is not connected until that check runs.`;
  }
  if (step.state === "authorized_awaiting_host") return `${account} ${link} Exact project consent is recorded, but this host has not bound it yet: ask ${CONNECT_RETRY_PROMPT} Nothing is connected until that check runs.`;
  // The same per-grant caution coord_finish_connect gives: naming a reconnect beside a
  // restart here sent the human down the one path that discards the binding they just made.
  // A bound grant is exactly the case a fresh login would throw away, which is why the
  // restartable endings below still offer another attempt on this same login: ending one
  // attempt discards nothing, while re-authenticating to refresh a bound grant does.
  if (step.state === "connected") return `${account} ${link} This grant is bound and a real project status read succeeded. If project tools are missing, restart this host's session. Do not re-authenticate or re-run its login to refresh them: Connect state is per grant, so a new login mints a new grant that does not carry this connection and must be authorized in the browser again.`;
  if (step.state === "cancelled") return step.restartable
    ? `${account} ${link} This Connect attempt was cancelled, which ended that attempt only; its old browser link is dead for good. ${again}`
    : `${account} ${link} This Connect attempt was cancelled and cannot be revived. ${freshHostLogin}`;
  if (step.state === "expired") return step.restartable
    ? `${account} ${link} This Connect attempt expired after its ten-minute window, which ended that attempt only; its old browser link is dead for good. ${again}`
    : `${account} ${link} This Connect attempt expired or its authority is unavailable. ${freshHostLogin}`;
  return `${account} ${link} No Connect attempt exists for this grant yet. Ask ${CONNECT_START_PROMPT} in an interactive host chat session to open a protected browser handoff for this exact user.`;
}
// One place builds the discriminated step, so a pending state and its URL cannot drift apart,
// and only an actually ended attempt can carry a restart verdict.
const hostStep = (state: HostStep["state"], url: string, restart = false): HostStep =>
  state === "pending" ? { state, url } : state === "cancelled" || state === "expired" ? { state, restartable: restart } : { state };
// Deliberately does not paginate: a reactive query journal is one opaque value per
// query function, so only one .paginate() per function is safe, and identity already
// reads two tables. A bounded non-failing read also preserves the pre-repair first
// page for already-open tabs on old JavaScript; cursors come from linkPage/connectionPage.
export const identity = query({ args: {}, handler: async ctx => {
  const user = await sessionUser(ctx);
  const links = await ownLinkRows(ctx, user._id);
  const visible = [];
  for (const link of links.slice(0, 100)) { const state = await linkState(ctx, link); if (state.selectable) visible.push(linkRow(link, state)); }
  const connections = await ownConnectionRows(ctx, user._id);
  return { userId: user._id, links: visible, linksMore: links.length > 100, connections: connections.slice(0, 100).map(connectionRow), connectionsMore: connections.length > 100 };
} });
export const linkPage = query({ args: browseArgs, handler: async (ctx, args) => {
  const user = await sessionUser(ctx);
  const page = await ownLinks(ctx, user._id, args.cursor, browseSize(args.pageSize));
  const links = [];
  for (const link of page.page) {
    const state = await linkState(ctx, link);
    const issued = await ctx.db.query("ownerIssuedLinks").withIndex("by_link", q => q.eq("linkId", link._id)).unique();
    const pilot = issued?.generation === link.generation ? await ctx.db.get(issued.pilotId) : null;
    links.push({ ...linkRow(link, state), selectable: state.selectable,
      ...(pilot?.backendId === link.backendId && pilot.projectId === link.projectId ? { pilotIssued: true } : {}) });
  }
  return { links, complete: page.isDone, nextCursor: page.isDone ? null : page.continueCursor };
} });
export const connectionPage = query({ args: browseArgs, handler: async (ctx, args) => {
  const user = await sessionUser(ctx);
  const page = await ownConnections(ctx, user._id, args.cursor, browseSize(args.pageSize));
  return { connections: page.page.map(connectionRow), complete: page.isDone, nextCursor: page.isDone ? null : page.continueCursor };
} });
export const review = query({ args: reviewArgs, handler: async (ctx, args) => {
  const handoff = await ownHandoff(ctx, args.handoffId);
  const state = stateOf(handoff);
  if (state === "cancelled" || state === "expired") {
    const terminal = await terminalHandoffStatus(ctx, handoff, state);
    return { ...terminal, review: null, digest: null, offer: null };
  }
  const tuple = await reviewTuple(ctx, handoff, args.linkId, args.generation);
  if (handoff.state === "completed" && (handoff.linkId !== args.linkId || handoff.generation !== args.generation || handoff.reviewDigest !== tuple.digest)) fail("IDEMPOTENCY_CONFLICT", "Completed Connect tuple cannot change");
  return { state, ...tuple };
} });
export const complete = mutation({ args: { ...reviewArgs, digest: v.string() }, handler: async (ctx, args) => {
  const handoff = await ownHandoff(ctx, args.handoffId);
  if (stateOf(handoff) !== "pending" && handoff.state !== "completed") fail("FORBIDDEN", "Connect attempt is terminal");
  const tuple = await reviewTuple(ctx, handoff, args.linkId, args.generation);
  if (args.digest !== tuple.digest || (handoff.state === "completed" && (handoff.linkId !== args.linkId || handoff.generation !== args.generation || handoff.reviewDigest !== args.digest))) fail("IDEMPOTENCY_CONFLICT", "Review changed; inspect the exact Connect tuple again");
  // Direct helper reuse keeps session, current grant/link and app writes in one
  // authoritative transaction. No earlier browser/action check grants authority.
  // The ceiling is narrowed with the same shared definition the review used, so a
  // stale wider handoff cannot consent more than the browser was shown.
  const consent = await consentForSession(ctx, { grantId: handoff.grantId, linkId: args.linkId, generation: args.generation }, connectOfferedSubset(handoff.originalScopes));
  if (consent.absoluteExpiresAt !== tuple.review.absoluteExpiresAt) fail("IDEMPOTENCY_CONFLICT", "Consent ceiling changed");
  if (handoff.state !== "completed") await ctx.db.patch(handoff._id, { state: "completed", linkId: args.linkId, generation: args.generation, reviewDigest: args.digest });
  return { state: stateOf({ ...handoff, state: "completed" }), projectId: consent.projectId, absoluteExpiresAt: consent.absoluteExpiresAt };
} });
async function terminalHandoffStatus(ctx: QueryCtx, handoff: Doc<"connectHandoffs">, state: "cancelled" | "expired") {
  return await pilotGrantRequiresFreshLogin(ctx, handoff) ? { state, freshGrantRequired: true as const } : { state };
}
export const status = query({ args: selector, handler: async (ctx, args) => {
  const handoff = await ownHandoff(ctx, args.handoffId);
  const state = stateOf(handoff);
  if (state === "cancelled" || state === "expired") return terminalHandoffStatus(ctx, handoff, state);
  if (state === "pending") {
    await handoffGrant(ctx, handoff);
    const pilotSelection = await pilotHandoffSelection(ctx, handoff);
    return pilotSelection ? { state, pilotSelection } : { state };
  }
  await handoffGrant(ctx, handoff);
  const connection = await ctx.db.query("mcpConnections").withIndex("by_grant", q => q.eq("grantId", handoff.grantId)).unique();
  const valid = await currentConnection(ctx, connection);
  if (state === "connected") await currentRoot(ctx, valid.connection, "coord:read");
  return { state, projectId: valid.connection.projectId, absoluteExpiresAt: valid.connection.absoluteExpiresAt };
} });
export const cancel = mutation({ args: selector, handler: async (ctx, args) => {
  const handoff = await ownHandoff(ctx, args.handoffId);
  if (stateOf(handoff) === "pending") await ctx.db.patch(handoff._id, { state: "cancelled" });
  return { state: stateOf(handoff) === "pending" ? "cancelled" as const : stateOf(handoff) };
} });
// Pre-consent ingress uses only verified identity/grant, never connection
// authority. Caller-provided user/client/project strings cannot choose it.
// project is the server-verified target of a bound connection, so MCP ingress can aim this
// grant's own project tools without the host restating undiscoverable IDs. It is reported
// only once the binding itself verified, and it is a default, never authority: every domain
// transaction re-verifies the bearer against that exact connection.
export const inspectAccess = internalQuery({ args: { bearer: v.string() }, handler: async (ctx, args): Promise<{ userId: string; clientId: string; connectionId: string; scopes: string[]; bound: boolean; project?: { backendId: string; projectId: string } } | null> => {
  try {
    const access = await verifiedAccess(ctx, args.bearer);
    const connection = await ctx.db.query("mcpConnections").withIndex("by_grant", q => q.eq("grantId", access.grant._id)).unique();
    const valid = connection && await currentConnection(ctx, connection);
    if (valid?.connection.rootCredentialId) await currentRoot(ctx, valid.connection);
    const bound = !!valid?.connection.rootCredentialId;
    return { userId: access.user._id, clientId: access.grant.clientId!, connectionId: access.grant._id, scopes: valid ? valid.scopes.filter(scope => access.scopes.includes(scope)) : access.scopes, bound, project: bound ? { backendId: valid!.connection.backendId, projectId: valid!.connection.projectId } : undefined };
  } catch { return null; }
} });
export function connectIdentity(bearer: string, connection: Pick<Doc<"mcpConnections">, "backendId" | "projectId">, grantId: string) {
  return { token: "", oauthBearer: bearer, backendId: connection.backendId, projectId: connection.projectId, protocolVersion: PROTOCOL_VERSION, clientVersion: CLIENT_VERSION, capabilities: [...CAPABILITIES], requestId: `connect_${grantId.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 96)}` };
}
export const finish = internalMutation({ args: { bearer: v.string() }, handler: async (ctx, args) => {
  const access = await verifiedAccess(ctx, args.bearer);
  const connection = await ctx.db.query("mcpConnections").withIndex("by_grant", q => q.eq("grantId", access.grant._id)).unique();
  if (connection) {
    const state = await currentConnection(ctx, connection);
    if (!state.scopes.includes("coord:read") || !access.scopes.includes("coord:read")) fail("FORBIDDEN", "Read scope is required to verify Connect");
    await bindOAuth(ctx, connectIdentity(args.bearer, connection, access.grant._id));
    return { state: "bound" as const, backendId: connection.backendId, projectId: connection.projectId, grantId: access.grant._id, absoluteExpiresAt: connection.absoluteExpiresAt };
  }
  let handoff = await latestAttempt(ctx, access.grant._id);
  // The lineage of whatever this grant last recorded is checked before it is used to decide
  // anything, so a foreign or re-created grant can neither be reported nor counted against.
  if (handoff && (handoff.userId !== access.user._id || handoff.clientId !== access.grant.clientId || handoff.resource !== access.grant.resource || handoff.grantCreatedAt !== access.grant._creationTime)) fail("UNAUTHORIZED", "Connect attempt mismatch");
  if (handoff && await pilotGrantRequiresFreshLogin(ctx, handoff)) return blockedPilotAttempt(handoff);
  // A first attempt, or the next one after this grant's own attempt was cancelled or timed
  // out. The superseded row is left exactly as it stands: it keeps its own terminal state
  // and its own selector, so it stays history and can never be revived, authorized or bound.
  // Its successor gets a fresh random selector and its own ten-minute window, and still
  // requires full browser sign-in and exact-project consent of its own.
  if (!handoff || restartable(handoff, access.grant._creationTime)) {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const id = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
    const now = Date.now(), absoluteExpiresAt = access.grant._creationTime + CONNECTION_CAP_MS;
    const rowId = await ctx.db.insert("connectHandoffs", { id, grantId: access.grant._id, attempt: handoff ? attemptOf(handoff) + 1 : 1, userId: access.user._id, clientId: access.grant.clientId!, resource: access.grant.resource, grantCreatedAt: access.grant._creationTime, originalScopes: connectOfferedSubset(access.scopes), absoluteExpiresAt, createdAt: now, expiresAt: Math.min(now + HANDOFF_TTL_MS, absoluteExpiresAt), state: "pending" });
    handoff = await ctx.db.get(rowId);
  }
  if (!handoff || handoff.userId !== access.user._id || handoff.clientId !== access.grant.clientId || handoff.resource !== access.grant.resource || handoff.grantCreatedAt !== access.grant._creationTime) fail("UNAUTHORIZED", "Connect attempt mismatch");
  // Deterministic additions only: the same inputs produce the same userId, linkStatus and
  // next, so a lost reply retried against an unchanged link state still returns an
  // identical result and this mutation stays idempotent. A retry against a grant whose
  // attempt has since ended deliberately opens the next attempt instead, which is the whole
  // point of this path; it consumes one of the fixed attempts and nothing else.
  //
  // The restart verdict and the link verdict are independent and both reach the human: a
  // restartable ending still names why this user's own link cannot be selected, and an
  // unusable link never suppresses the offer to start the next attempt.
  const state = stateOf(handoff), readiness = await linkReadiness(ctx, access.user._id), url = handoffUrl(handoff.id);
  return { state, handoffId: handoff.id, url, expiresAt: handoff.expiresAt, userId: access.user._id, linkStatus: readiness.linkStatus, next: hostNext(hostStep(state, url, restartable(handoff, access.grant._creationTime)), access.user._id, readiness) };
} });
export const hostStatus = internalQuery({ args: { bearer: v.string() }, handler: async (ctx, args) => {
  const access = await verifiedAccess(ctx, args.bearer);
  const handoff = await latestAttempt(ctx, access.grant._id);
  if (handoff) {
    await handoffGrant(ctx, handoff);
    if (await pilotGrantRequiresFreshLogin(ctx, handoff)) return blockedPilotAttempt(handoff);
  }
  const readiness = await linkReadiness(ctx, access.user._id);
  const account = { userId: access.user._id, linkStatus: readiness.linkStatus };
  if (!handoff) {
    const connection = await ctx.db.query("mcpConnections").withIndex("by_grant", q => q.eq("grantId", access.grant._id)).unique();
    if (!connection) return { state: "not_started" as const, ...account, next: hostNext({ state: "not_started" }, access.user._id, readiness) };
    const valid = await currentConnection(ctx, connection);
    if (!valid.connection.rootCredentialId) return { state: "authorized_awaiting_host" as const, projectId: connection.projectId, absoluteExpiresAt: connection.absoluteExpiresAt, ...account, next: hostNext({ state: "authorized_awaiting_host" }, access.user._id, readiness) };
    await authenticate(ctx, connectIdentity(args.bearer, connection, access.grant._id), ["agent"], "projects.status");
    return { state: "connected" as const, projectId: connection.projectId, absoluteExpiresAt: connection.absoluteExpiresAt, ...account, next: hostNext({ state: "connected" }, access.user._id, readiness) };
  }
  if (handoff.state === "completed") {
    const valid = await currentConnection(ctx, await ctx.db.query("mcpConnections").withIndex("by_grant", q => q.eq("grantId", handoff.grantId)).unique());
    if (stateOf(handoff) === "connected") await authenticate(ctx, connectIdentity(args.bearer, valid.connection, access.grant._id), ["agent"], "projects.status");
  }
  // The browser URL is reported only while this attempt can still be authorized, so no
  // state names a link that would refuse the human who opened it. A restartable ending
  // names no link either: the successor's link does not exist until finish opens it.
  const state = stateOf(handoff), step = hostStep(state, handoffUrl(handoff.id), restartable(handoff, access.grant._creationTime));
  return { state, handoffId: handoff.id, expiresAt: handoff.expiresAt, ...account, ...(step.state === "pending" ? { url: step.url } : {}), next: hostNext(step, access.user._id, readiness) };
} });
export const hostCancel = internalMutation({ args: { bearer: v.string() }, handler: async (ctx, args) => {
  const access = await verifiedAccess(ctx, args.bearer);
  const readiness = await linkReadiness(ctx, access.user._id);
  const account = { userId: access.user._id, linkStatus: readiness.linkStatus };
  const handoff = await latestAttempt(ctx, access.grant._id);
  if (!handoff) return { state: "not_started" as const, ...account, next: hostNext({ state: "not_started" }, access.user._id, readiness) };
  await handoffGrant(ctx, handoff);
  // Classified once: the patch leaves this in-memory document untouched, so the reported
  // state is the pre-patch verdict mapped to cancelled, exactly as before. The same mapped
  // document decides restartability, so the guidance describes the attempt as it now stands
  // rather than as it was a moment earlier.
  const current = stateOf(handoff);
  if (current === "pending") await ctx.db.patch(handoff._id, { state: "cancelled" });
  const settled: Doc<"connectHandoffs"> = current === "pending" ? { ...handoff, state: "cancelled" } : handoff;
  const state = stateOf(settled);
  if (await pilotGrantRequiresFreshLogin(ctx, settled)) return { state, ...pilotLoginRequired(access.user._id) };
  return { state, ...account, next: hostNext(hostStep(state, handoffUrl(settled.id), restartable(settled, access.grant._creationTime)), access.user._id, readiness) };
} });
export const confirmStatus = internalMutation({ args: { bearer: v.string() }, handler: async (ctx, args) => {
  const access = await verifiedAccess(ctx, args.bearer);
  const connection = await ctx.db.query("mcpConnections").withIndex("by_grant", q => q.eq("grantId", access.grant._id)).unique();
  if (!connection) fail("UNAUTHORIZED", "Connect binding unavailable");
  await authenticate(ctx, connectIdentity(args.bearer, connection, access.grant._id), ["agent"], "projects.status");
  // The completed attempt is always this grant's newest: finish stops opening attempts once
  // a connection exists, and only a pending attempt can be completed. A superseded terminal
  // row is therefore never the one stamped here.
  const handoff = await latestAttempt(ctx, access.grant._id);
  if (handoff?.state === "completed" && handoff.connectedAt === undefined) await ctx.db.patch(handoff._id, { connectedAt: Date.now() });
  return { state: "connected" as const, projectId: connection.projectId, absoluteExpiresAt: connection.absoluteExpiresAt };
} });
// Exact deployment-owner readback; not a public browser/MCP provisioning path.
export const inspectLink = internalQuery({ args: { id: v.string() }, handler: async (ctx, args) => {
  const link = await ctx.db.query("identityLinks").withIndex("by_stable_id", q => q.eq("id", args.id)).unique();
  if (!link) return null;
  // The same shared classifier, so the owner readback can never disagree with what the
  // host and the browser say about one generation. Its lifecycle vocabulary is deliberately
  // left as it was: src/connect-owner.ts matches these exact names, so a source-credential
  // refusal is still reported here as authority_unavailable and the owner CLI's wording is
  // unchanged. The reason split is a Connect-surface addition, not an owner contract change.
  const state = await linkState(ctx, link);
  const eligible = state.selectable;
  const lifecycle = state.reason === null ? "current" : state.reason === "source_unavailable" ? "authority_unavailable" : state.reason;
  return { eligible, lifecycle, id: link.id, generation: link.generation, userId: link.userId, backendId: link.backendId, projectId: link.projectId, sourceCredentialId: link.sourceCredentialId, scopes: link.scopes, activationExpiresAt: link.activationExpiresAt, expiresAt: link.expiresAt, linkId: link._id, active: link.active };
} });

const ownerSelection = { userId: v.id("users"), backendId: v.string(), projectId: v.string(), sourceCredentialId: v.string() };
async function ownerInspection(ctx: QueryCtx | MutationCtx, args: { userId: Doc<"users">["_id"]; backendId: string; projectId: string; sourceCredentialId: string }) {
  const user = await ctx.db.get(args.userId);
  const source = await ctx.db.query("credentials").withIndex("by_stable_id", q => q.eq("id", args.sourceCredentialId)).unique();
  const project = await ctx.db.query("projects").withIndex("by_stable_id", q => q.eq("id", args.projectId)).unique();
  const newest = await ctx.db.query("identityLinks").withIndex("by_user_backend_generation", q => q.eq("userId", args.userId).eq("backendId", args.backendId)).order("desc").first();
  // Every unrevoked generation installation will revoke must stay reviewable; a
  // history preview window may omit older rows, this affected set never does.
  const unrevoked = await ctx.db.query("identityLinks").withIndex("by_user_backend_revoked", q => q.eq("userId", args.userId).eq("backendId", args.backendId).eq("revokedAt", undefined)).take(101);
  if (unrevoked.length > 100) fail("COVERAGE_INCOMPLETE", "Owner link replacement exceeds bounded review");
  const history = await ctx.db.query("identityLinks").withIndex("by_user_backend_generation", q => q.eq("userId", args.userId).eq("backendId", args.backendId)).order("desc").take(21);
  if (!user || !source || !project || source.backendId !== args.backendId || project.backendId !== args.backendId) fail("NOT_FOUND", "Owner link selection unavailable");
  const sourceView = { documentId: source._id, credentialId: source.id, memberId: source.memberId, role: source.role, projectIds: source.projectIds, expiresAt: source.expiresAt, revokedAt: source.revokedAt ?? null, lapsedAt: source.lapsedAt ?? null };
  const ordering = (a: { generation: number; id: string }, b: { generation: number; id: string }) => a.generation - b.generation || a.id.localeCompare(b.id);
  const affected = unrevoked.map(link => ({ id: link.id, generation: link.generation, projectId: link.projectId, sourceCredentialId: link.sourceCredentialId, active: link.active, expiresAt: link.expiresAt })).sort(ordering);
  const existing = history.slice(0, 20).map(link => ({ id: link.id, generation: link.generation, projectId: link.projectId, sourceCredentialId: link.sourceCredentialId, active: link.active, revokedAt: link.revokedAt ?? null, expiresAt: link.expiresAt })).sort(ordering);
  const highestGeneration = newest?.generation ?? 0;
  const review = { userId: args.userId, backendId: args.backendId, projectId: args.projectId, sourceCredentialId: args.sourceCredentialId, userEnabled: user.enabled && user.disabledAt === undefined, highestGeneration, source: sourceView, project: { repository: project.repository, remote: project.remote, defaultBranch: project.defaultBranch }, affected, existing, existingTruncated: history.length > 20 };
  return { review, digest: await digest(canonical(review)), highestGeneration };
}
export const inspectOwnerLink = internalQuery({ args: ownerSelection, handler: ownerInspection });
export const installOwnerLink = internalMutation({ args: { ...installLinkArgs, expectedStateDigest: v.string() }, handler: async (ctx, args) => {
  // The owner's normal Connect entry point selects one supported workflow combination.
  // Unsupported selections are refused, never quietly reduced. The generic internal
  // installLink writer keeps the full eight-scope policy for non-Connect use.
  if (!connectConsentSelection(args.scopes)) fail("INVALID_INPUT", `A Connect project link selects ${CONNECT_OFFER_SUMMARY} Select coord:read, optionally with coord:propose and/or coord:approval-request.`);
  const current = await ownerInspection(ctx, args);
  if (current.digest !== args.expectedStateDigest || args.generation !== current.highestGeneration + 1) fail("IDEMPOTENCY_CONFLICT", "Owner link state changed; review a fresh exact plan before replacing authority");
  const { expectedStateDigest: _reviewed, ...link } = args;
  return installIdentityLink(ctx, link);
} });

import { ConvexError, v } from "convex/values";
import { components } from "./_generated/api.js";
import { bounded, canonical, digest, fail, stableId } from "./auth.js";
import { currentGrant, currentLink, installIdentityLink, isOAuth, linkLineageRevoked, revokeExactLink, sessionUser } from "./oauthAuthority.js";
import { ownerAction } from "./ownerLinkingSchema.js";
import { internalMutation, mutation, query } from "./server.js";
import type { Doc, MutationCtx, QueryCtx } from "./server.js";
import { decode64, encode64, randomChallenge } from "../src/passkeys.js";

const hour = 3600_000;
const day = 24 * hour;
const proofWindow = 120_000;
const intentWindow = 600_000;
const maxQueue = 25;
const proofPurpose = "coord-owner-linking-v1";
type Ctx = QueryCtx | MutationCtx;
type Pilot = Doc<"ownerPilots">;
type Intent = Doc<"ownerIntents">;
type UserId = Doc<"users">["_id"];
type Request = Doc<"ownerLinkRequests">;
type SetupEvidence = NonNullable<Awaited<ReturnType<typeof mappedControl>>>;
const issueActions = ["issueOwn", "issueTeammate"] as const;
const closesWithPilot = (action: Intent["action"]) => action === "appoint" || action === "openEntry" || issueActions.some(issue => issue === action);
const closedSince = (pilot: Pilot, intent: Intent) => closesWithPilot(intent.action) && (intent.setupEpoch ?? 0) !== (pilot.setupEpoch ?? 0);
const missing = () => fail("FORBIDDEN", "Owner linking unavailable");
const stale = () => fail("IDEMPOTENCY_CONFLICT", "Review changed; read status and prepare a fresh review");
const live = (until: number | undefined) => typeof until === "number" && Number.isFinite(until) && until > Date.now();
const stateOf = (request: Request) => request.state === "pending" && !live(request.expiresAt) ? "expired" : request.state;
const origin = () => {
  const configured = process.env.CONVEX_SITE_URL;
  const site = configured && new URL(configured);
  if (!site || site.protocol !== "https:" || site.origin !== configured) return missing();
  return site;
};
async function browser(ctx: Ctx) {
  const identity = await ctx.auth.getUserIdentity();
  if (!identity?.subject) return missing();
  return { userId: (await sessionUser(ctx))._id, session: identity.subject };
}
async function pilotById(ctx: Ctx, id: Pilot["_id"]) {
  const pilot = await ctx.db.get(id);
  if (!pilot) return missing();
  const exact = await ctx.db.query("ownerPilots").withIndex("by_target", q => q.eq("deployment", pilot.deployment).eq("backendId", pilot.backendId).eq("projectId", pilot.projectId)).unique();
  if (exact?._id !== id) return missing();
  return pilot;
}
const appointmentsForTarget = (ctx: Ctx, pilot: Pilot) => ctx.db.query("ownerAppointments").withIndex("by_target", q => q.eq("deployment", pilot.deployment).eq("backendId", pilot.backendId).eq("projectId", pilot.projectId));
const appointment = (ctx: Ctx, pilot: Pilot) => appointmentsForTarget(ctx, pilot).unique();
const bindingReview = (binding: Doc<"ownerPrincipalBindings">) => ({
  id: binding._id, revision: binding.revision, issuer: binding.issuer, tenant: binding.tenant, subject: binding.subject,
  provenance: binding.provenance, organizationPerson: binding.organizationPerson ?? null,
});
async function currentBinding(ctx: Ctx, pilot: Pilot, userId: UserId) {
  const bindings = await ctx.db.query("ownerPrincipalBindings").withIndex("by_user", q => q.eq("pilotId", pilot._id).eq("userId", userId)).take(2);
  const binding = bindings[0];
  if (bindings.length !== 1 || !binding || binding.retiredAt !== undefined || !Number.isSafeInteger(binding.revision) || binding.revision < 1 ||
      !binding.issuer || !binding.tenant || !binding.subject) return null;
  const principals = await ctx.db.query("ownerPrincipalBindings").withIndex("by_principal", q => q.eq("pilotId", pilot._id).eq("issuer", binding.issuer).eq("tenant", binding.tenant).eq("subject", binding.subject)).take(2);
  return principals.length === 1 && principals[0]?._id === binding._id ? binding : null;
}
async function ownerAuthority(ctx: Ctx, pilot: Pilot, row: Doc<"ownerAppointments">) {
  if (row.pilotId !== pilot._id || row.suspendedAt !== undefined || !row.bindingDigest) return null;
  const binding = await currentBinding(ctx, pilot, row.userId);
  if (!binding || binding._id !== row.bindingId || await digest(canonical(bindingReview(binding))) !== row.bindingDigest) return null;
  return { appointmentId: row._id, bindingDigest: row.bindingDigest };
}
async function owner(ctx: Ctx, pilot: Pilot, userId: UserId) {
  const row = await appointment(ctx, pilot);
  const authority = row?.userId === userId && await ownerAuthority(ctx, pilot, row);
  if (!authority) return missing();
  return authority;
}
async function sourceFor(ctx: Ctx, pilot: Pilot) {
  const project = await ctx.db.query("projects").withIndex("by_stable_id", q => q.eq("id", pilot.projectId)).unique();
  const meta = await ctx.db.query("metadata").withIndex("by_backend", q => q.eq("backendId", pilot.backendId)).unique();
  const source = await ctx.db.query("credentials").withIndex("by_stable_id", q => q.eq("id", pilot.sourceCredentialId)).unique();
  if (!project || project.backendId !== pilot.backendId || !meta || meta.writersPaused ||
      !source || source.backendId !== pilot.backendId || !source.projectIds.includes(pilot.projectId) ||
      source.role !== "agent" || isOAuth(source) || source.revokedAt !== undefined || source.lapsedAt !== undefined || !live(source.expiresAt)) return missing();
  return { project: { repository: project.repository, remote: project.remote, defaultBranch: project.defaultBranch, policyVersion: project.policyVersion, configVersion: project.configVersion ?? null },
    source: { id: source.id, documentId: source._id, memberId: source.memberId, expiresAt: source.expiresAt } };
}
async function audit(ctx: MutationCtx, pilot: Pilot, actorId: string, operation: string, recordId: string, detail = "accepted") {
  await ctx.db.insert("audit", { projectId: pilot.projectId, actorId, operation: "ownerLinking." + operation, requestId: recordId, recordId, detail, at: Date.now() });
}
async function exactHandoff(ctx: Ctx, handoffId: string, userId: UserId) {
  if (!/^[a-f0-9]{64}$/.test(handoffId)) return null;
  const handoff = await ctx.db.query("connectHandoffs").withIndex("by_stable_id", q => q.eq("id", handoffId)).unique();
  if (handoff?.userId !== userId || handoff.state !== "pending" || !live(handoff.expiresAt) || !live(handoff.absoluteExpiresAt)) return null;
  try {
    const grant = await currentGrant(ctx, userId, handoff.grantId);
    return grant.clientId === handoff.clientId && grant.resource === handoff.resource && grant._creationTime === handoff.grantCreatedAt ? handoff : null;
  } catch { return null; }
}
type CleanupOriginPin = NonNullable<Doc<"ownerPilotHandoffs">["origin"]>;
async function recordPilotHandoff(ctx: MutationCtx, pilot: Pilot, handoff: Doc<"connectHandoffs">, origin?: CleanupOriginPin) {
  const row = await ctx.db.query("ownerPilotHandoffs").withIndex("by_handoff", q => q.eq("handoffId", handoff.id)).unique();
  if (row) {
    if (row.pilotId !== pilot._id || row.userId !== handoff.userId || row.grantId !== handoff.grantId ||
        row.cutoffEvidence !== undefined || row.cleanedAt !== undefined) return missing();
    if (origin) {
      if (row.origin && (row.origin.id !== origin.id || row.origin.digest !== origin.digest)) return missing();
      if (!row.origin) await ctx.db.patch(row._id, { origin });
    }
    return;
  }
  await ctx.db.insert("ownerPilotHandoffs", { pilotId: pilot._id, handoffId: handoff.id, userId: handoff.userId,
    grantId: handoff.grantId, ...(origin ? { origin } : {}) });
}
async function throttle(ctx: MutationCtx, key: string, limit: number) {
  const row = await ctx.db.query("ownerLinkingLimits").withIndex("by_key", q => q.eq("key", key)).unique();
  const now = Date.now();
  if (row && row.resetAt > now) {
    if (row.attempts >= limit) return false;
    await ctx.db.patch(row._id, { attempts: row.attempts + 1 });
  } else if (row) await ctx.db.patch(row._id, { resetAt: now + hour, attempts: 1 });
  else await ctx.db.insert("ownerLinkingLimits", { key, resetAt: now + hour, attempts: 1 });
  return true;
}
async function ownLinkView(ctx: Ctx, linkId: Doc<"identityLinks">["_id"], userId: UserId) {
  const link = await ctx.db.get(linkId);
  return link?.userId === userId ? linkView(ctx, link) : null;
}
async function linkView(ctx: Ctx, link: Doc<"identityLinks">) {
  let selectable = false;
  try { await currentLink(ctx, link, false); selectable = link.active || live(link.activationExpiresAt); } catch { /* history remains useful */ }
  return { linkId: link._id, generation: link.generation, backendId: link.backendId, projectId: link.projectId, sourceCredentialId: link.sourceCredentialId,
    activationExpiresAt: link.activationExpiresAt, expiresAt: link.expiresAt, scopes: link.scopes, active: link.active,
    revoked: link.revokedAt !== undefined, selectable };
}
type Handoff = Doc<"connectHandoffs">;
type HandoffTarget = Doc<"ownerHandoffSelections">["target"];
const handoffSelection = (ctx: Ctx, grantId: string) =>
  ctx.db.query("ownerHandoffSelections").withIndex("by_grant", q => q.eq("grantId", grantId)).unique();

async function selectionTarget(ctx: Ctx, target: HandoffTarget, pilot: Pilot, userId: UserId) {
  if ("requestId" in target) {
    const request = await ctx.db.get(target.requestId);
    if (request?.pilotId !== pilot._id || request.userId !== userId) return { invalid: true as const };
    return { linkId: request.linkId, waiting: stateOf(request) === "pending" };
  }
  const effect = await ctx.db.query("ownerEffects").withIndex("by_intent", q => q.eq("intentId", target.intentId)).unique();
  if (effect) {
    if (effect.pilotId !== pilot._id || effect.actorId !== userId || effect.action !== "issueOwn" || !effect.linkId) return { invalid: true as const };
    return { linkId: effect.linkId, waiting: false };
  }
  const intent = await ctx.db.get(target.intentId);
  if (!intent) return { waiting: false };
  if (intent.pilotId !== pilot._id || intent.userId !== userId || intent.action !== "issueOwn") return { invalid: true as const };
  return { waiting: !intent.terminal && !closedSince(pilot, intent) && live(intent.expiresAt) &&
    (intent.proofExpiresAt === undefined || live(intent.proofExpiresAt)) };
}

async function selectForHandoff(ctx: MutationCtx, pilot: Pilot, handoff: Handoff, target: HandoffTarget) {
  const before = await handoffSelection(ctx, handoff.grantId);
  const row = { pilotId: pilot._id, handoffId: handoff._id, userId: handoff.userId, grantId: handoff.grantId, target };
  if (!before) { await ctx.db.insert("ownerHandoffSelections", row); return; }
  if (before.pilotId !== pilot._id || before.userId !== handoff.userId) return missing();
  if (canonical(before.target) === canonical(target)) return;
  const previous = await selectionTarget(ctx, before.target, pilot, handoff.userId);
  if (previous.invalid || previous.linkId || previous.waiting) return stale();
  await ctx.db.replace(before._id, row);
}

async function pilotSelectionScope(ctx: Ctx, handoff: Handoff) {
  const selected = await handoffSelection(ctx, handoff.grantId);
  if (!selected) return null;
  const original = await ctx.db.get(selected.handoffId);
  if (!original || selected.userId !== handoff.userId || original.userId !== handoff.userId ||
      original.grantId !== handoff.grantId || original.clientId !== handoff.clientId ||
      original.resource !== handoff.resource || original.grantCreatedAt !== handoff.grantCreatedAt ||
      original.absoluteExpiresAt !== handoff.absoluteExpiresAt) return { invalid: true as const };
  return { selected, original };
}

// The caller has authenticated the pending handoff and its live grant. Another
// grant for the same account cannot inherit the selected project link.
export async function pilotHandoffSelection(ctx: Ctx, handoff: Handoff) {
  const scope = await pilotSelectionScope(ctx, handoff);
  if (!scope) return null;
  const unavailable = { state: "unavailable" as const };
  if (scope.invalid) return unavailable;
  const { selected, original } = scope;
  if (original._id !== handoff._id) {
    if ((original.attempt ?? 1) >= (handoff.attempt ?? 1) ||
        (original.state !== "cancelled" && !(original.state === "pending" && !live(original.expiresAt)))) return unavailable;
    const latest = await ctx.db.query("connectHandoffs").withIndex("by_grant_attempt", q => q.eq("grantId", handoff.grantId)).order("desc").first();
    if (latest?._id !== handoff._id) return unavailable;
  }
  return pilotSelectionState(ctx, selected, handoff.userId);
}

// Host replies and terminal browser readback only need the grant-level verdict.
// Older attempts on that exact grant can see the verdict without seeing a link.
export async function pilotGrantRequiresFreshLogin(ctx: Ctx, handoff: Handoff) {
  if (handoff.state === "completed") return false;
  const scope = await pilotSelectionScope(ctx, handoff);
  if (!scope || scope.invalid) return false;
  const status = await pilotSelectionState(ctx, scope.selected, handoff.userId);
  return "freshGrantRequired" in status;
}

async function pilotSelectionState(ctx: Ctx, selected: Doc<"ownerHandoffSelections">, userId: UserId) {
  const unavailable = { state: "unavailable" as const };
  const pilot = await pilotById(ctx, selected.pilotId);
  const target = await selectionTarget(ctx, selected.target, pilot, userId);
  if (target.waiting) return { state: "waiting" as const };
  const linkId = target.linkId;
  if (!linkId) return unavailable;
  const stored = await ctx.db.get(linkId);
  if (stored?.userId !== userId) return { ...unavailable, freshGrantRequired: true as const };
  const issued = await ctx.db.query("ownerIssuedLinks").withIndex("by_link", q => q.eq("linkId", linkId)).unique();
  const exactPilotLink = stored.backendId === pilot.backendId && stored.projectId === pilot.projectId &&
    issued?.pilotId === selected.pilotId && issued.generation === stored.generation;
  const link = await linkView(ctx, stored);
  if (link.selectable && exactPilotLink) return { state: "selected" as const, link };
  return link.revoked || !live(link.expiresAt) || (!link.active && !live(link.activationExpiresAt)) ||
    (exactPilotLink && await linkLineageRevoked(ctx, stored))
    ? { ...unavailable, freshGrantRequired: true as const } : unavailable;
}

const requestView = (row: Request) => ({ requestId: row._id, state: stateOf(row), expiresAt: row.expiresAt,
  ...(stateOf(row) === "pending" ? { reference: row.reference } : {}) });
export const requestAccess = mutation({
  args: { code: v.string(), submissionId: v.string(), handoffId: v.optional(v.string()) },
  handler: async (ctx, args) => {
    const userId = (await sessionUser(ctx))._id;
    const unavailable = { status: "unavailable" as const };
    stableId(args.submissionId);
    if (!/^[A-Za-z0-9_-]{22,64}$/.test(args.code) || (args.handoffId !== undefined && !/^[a-f0-9]{64}$/.test(args.handoffId))) return unavailable;
    const entryHash = await digest(args.code);
    const payloadHash = await digest(canonical({ version: 1, entryHash, handoffId: args.handoffId ?? null }));
    const accepted = await ctx.db.query("ownerRequestSubmissions").withIndex("by_submission", q => q.eq("userId", userId).eq("submissionId", args.submissionId)).unique();
    if (accepted) {
      if (accepted.payloadHash !== payloadHash || !live(accepted.purgeAt)) return unavailable;
      const request = await ctx.db.get(accepted.requestId);
      return request?.userId === userId && live(request.purgeAt) ? { status: "recorded" as const, ...requestView(request) } : unavailable;
    }
    // Older inactive-candidate rows cannot prove what payload was accepted.
    const legacy = await ctx.db.query("ownerLinkRequests").withIndex("by_submission", q => q.eq("userId", userId).eq("submissionId", args.submissionId)).unique();
    if (legacy) return unavailable;
    const pilots = await ctx.db.query("ownerPilots").withIndex("by_entry", q => q.eq("entryHash", entryHash)).take(2);
    if (pilots.length > 1) return unavailable;
    const pilot = pilots[0];
    if (pilot) {
      if (!pilot.intakeEnabled || !pilot.emergencyReady || !live(pilot.entryExpiresAt)) return unavailable;
      const appointments = await appointmentsForTarget(ctx, pilot).take(2);
      const appointed = appointments[0];
      if (appointments.length !== 1 || !appointed || appointed.userId === userId) return unavailable;
      const ownerUser = await ctx.db.get(appointed.userId);
      if (!ownerUser?.enabled || ownerUser.disabledAt !== undefined || !await ownerAuthority(ctx, pilot, appointed)) return unavailable;
    }
    // Unknown codes still consume the requester budget. A routed intake must prove authority before any write.
    if (!(await throttle(ctx, `owner-request:${userId}`, 15))) return unavailable;
    if (!pilot) return unavailable;
    const handoff = args.handoffId ? await exactHandoff(ctx, args.handoffId, userId) : null;
    if (args.handoffId && !handoff) return unavailable;
    if (!(await throttle(ctx, `owner-entry:${pilot._id}`, 100))) return unavailable;
    const queued = ctx.db.query("ownerLinkRequests").withIndex("by_pending_user", q => q.eq("pilotId", pilot._id).eq("userId", userId).eq("state", "pending").gt("expiresAt", Date.now()));
    const pending = await queued.unique();
    if (pending) {
      if (handoff) {
        await selectForHandoff(ctx, pilot, handoff, { requestId: pending._id });
        await recordPilotHandoff(ctx, pilot, handoff);
      }
      await ctx.db.insert("ownerRequestSubmissions", { userId, submissionId: args.submissionId, payloadHash, requestId: pending._id, purgeAt: pending.purgeAt });
      return { status: "recorded" as const, ...requestView(pending) };
    }
    const queue = await ctx.db.query("ownerLinkRequests").withIndex("by_queue", q => q.eq("pilotId", pilot._id).eq("state", "pending").gt("expiresAt", Date.now())).take(maxQueue);
    if (queue.length >= maxQueue) return unavailable;
    const now = Date.now();
    const row = { pilotId: pilot._id, userId, submissionId: args.submissionId, reference: randomChallenge().slice(0, 16),
      state: "pending" as const, revision: 1, expiresAt: now + day, purgeAt: now + 7 * day };
    const id = await ctx.db.insert("ownerLinkRequests", row);
    await ctx.db.insert("ownerRequestSubmissions", { userId, submissionId: args.submissionId, payloadHash, requestId: id, purgeAt: row.purgeAt });
    if (handoff) {
      await selectForHandoff(ctx, pilot, handoff, { requestId: id });
      await recordPilotHandoff(ctx, pilot, handoff);
    }
    await audit(ctx, pilot, userId, "request", id);
    return { status: "recorded" as const, requestId: id, state: row.state, expiresAt: row.expiresAt, reference: row.reference };
  },
});
export const withdraw = mutation({ args: { requestId: v.id("ownerLinkRequests") }, handler: async (ctx, args) => {
  const user = await sessionUser(ctx);
  const row = await ctx.db.get(args.requestId);
  if (!row || row.userId !== user._id || !live(row.purgeAt)) return missing();
  if (stateOf(row) !== "pending") return requestView(row);
  const pilot = await pilotById(ctx, row.pilotId);
  await ctx.db.patch(row._id, { state: "withdrawn", revision: row.revision + 1 });
  await audit(ctx, pilot, user._id, "withdraw", row._id);
  return requestView({ ...row, state: "withdrawn" });
} });
export const requestStatus = query({ args: { requestId: v.id("ownerLinkRequests") }, handler: async (ctx, args) => {
  const user = await sessionUser(ctx);
  const row = await ctx.db.get(args.requestId);
  if (!row || row.userId !== user._id || !live(row.purgeAt)) return missing();
  return { ...requestView(row), link: row.linkId ? await ownLinkView(ctx, row.linkId, user._id) : null };
} });
async function issuedPage(ctx: Ctx, pilot: Pilot, cursor: string | null) {
  const page = await ctx.db.query("ownerIssuedLinks").withIndex("by_pilot", q => q.eq("pilotId", pilot._id)).order("desc").paginate({ cursor, numItems: maxQueue });
  const links = await Promise.all(page.page.map(async row => {
    const link = await ctx.db.get(row.linkId);
    return link && link.generation === row.generation && link.backendId === pilot.backendId && link.projectId === pilot.projectId
      ? { linkId: row.linkId, generation: row.generation, active: link.active, revoked: link.revokedAt !== undefined, expiresAt: link.expiresAt }
      : null;
  }));
  return { links: links.filter(link => link !== null), nextCursor: page.isDone ? null : page.continueCursor };
}
export const issuedLinkPage = query({ args: { pilotId: v.id("ownerPilots"), cursor: v.string() }, handler: async (ctx, args) => {
  const { userId } = await browser(ctx);
  const pilot = await pilotById(ctx, args.pilotId);
  await owner(ctx, pilot, userId);
  return issuedPage(ctx, pilot, args.cursor);
} });
export const dashboard = query({ args: {}, handler: async ctx => {
  const { userId, session } = await browser(ctx);
  const own = await ctx.db.query("ownerLinkRequests").withIndex("by_user", q => q.eq("userId", userId)).order("desc").take(maxQueue);
  const appointments = await ctx.db.query("ownerAppointments").withIndex("by_user", q => q.eq("userId", userId)).take(2);
  const owned = appointments.length === 1 && appointments[0]!.suspendedAt === undefined ? appointments[0] : undefined;
  const candidate = owned ? await pilotById(ctx, owned.pilotId) : null;
  const pilot = candidate && owned && await ownerAuthority(ctx, candidate, owned) ? candidate : null;
  const requests = pilot ? await ctx.db.query("ownerLinkRequests").withIndex("by_queue", q => q.eq("pilotId", pilot._id).eq("state", "pending").gt("expiresAt", Date.now())).take(maxQueue) : [];
  const issued = pilot ? await issuedPage(ctx, pilot, null) : { links: [], nextCursor: null };
  // Live rows have at most 40 creations per hour under prepare's account limit.
  const pending = await ctx.db.query("ownerIntents").withIndex("by_session_expiry", q => q.eq("userId", userId).eq("session", session).eq("terminal", undefined).gt("expiresAt", Date.now())).order("desc").take(80);
  const effects = pilot ? await ctx.db.query("ownerEffects").withIndex("by_pilot", q => q.eq("pilotId", pilot._id)).order("desc").take(10) : [];
  return {
    own: await Promise.all(own.filter(row => live(row.purgeAt)).map(async row => ({ ...requestView(row), link: row.linkId ? await ownLinkView(ctx, row.linkId, userId) : null }))),
    ownIssued: await Promise.all(issued.links.map(row => ownLinkView(ctx, row.linkId, userId))),
    pending: await Promise.all(pending.map(async row => {
      const proofStarted = row.proofExpiresAt !== undefined;
      const target = row.action === "appoint" && !proofStarted ? await ctx.db.get(row.pilotId) : null;
      return { intentId: row._id, action: row.action, proofStarted,
        ...(target ? { setup: { account: userId, deployment: target.deployment, projectId: target.projectId } } : {}) };
    })),
    owner: pilot ? { pilotId: pilot._id, projectId: pilot.projectId, canIssue: pilot.issueEnabled && pilot.emergencyReady,
      canOpenEntry: pilot.intakeEnabled && pilot.emergencyReady,
      recent: effects.filter(row => row.actorId === userId).map(row => ({
        intentId: row.intentId, action: row.action, at: row.at, generation: row.generation ?? null,
      })),
      requests: await Promise.all(requests.map(async row => ({
        ...requestView(row), account: await ctx.runQuery(components.authUsername.public.getUsername, { userId: row.userId }),
        accountReference: (await digest(row.userId)).slice(0, 12),
      }))),
      ...issued } : null,
  };
} });

async function mappedControl(ctx: Ctx, pilot: Pilot, intent: Intent) {
  // This build has no qualified entry point to create a provider attestation,
  // mapping or witness. Reading existing trusted records is not provider auth.
  if (!pilot.setupEnabled || !pilot.emergencyReady || (pilot.policy !== "solo_allowed" && pilot.policy !== "witness_required") ||
      !Number.isSafeInteger(pilot.policyRevision) || pilot.policyRevision < 1 || await appointment(ctx, pilot)) return missing();
  const record = await ctx.db.query("ownerSetupAttestations").withIndex("by_intent", q => q.eq("intentId", intent._id)).unique();
  if (!record || record.pilotId !== pilot._id || record.deployment !== pilot.deployment || record.backendId !== pilot.backendId ||
      record.projectId !== pilot.projectId || record.sourceCredentialId !== pilot.sourceCredentialId || !record.controlReceipt ||
      record.policyRevision !== pilot.policyRevision || !live(record.expiresAt) || record.retiredAt !== undefined) return missing();
  const binding = await currentBinding(ctx, pilot, intent.userId);
  if (!binding || binding._id !== record.bindingId || binding.revision !== record.bindingRevision ||
      binding.issuer !== record.issuer || binding.tenant !== record.tenant || binding.subject !== record.subject) return missing();
  return { record, binding };
}
async function appointmentReview(ctx: Ctx, pilot: Pilot, intent: Intent, { record, binding }: SetupEvidence) {
  const { source, project } = await sourceFor(ctx, pilot);
  const action = { role: "owner" as const, neverAppointed: true, source, project, account: intent.userId, deployment: pilot.deployment,
    backendId: pilot.backendId, projectId: pilot.projectId, policy: pilot.policy, policyRevision: pilot.policyRevision,
    binding: bindingReview(binding),
    control: { id: record._id, receipt: record.controlReceipt, expiresAt: record.expiresAt } };
  const witness = record.witness;
  if (pilot.policy === "witness_required") {
    const expected = await digest(canonical({ version: 1, purpose: "first-owner-witness", intentId: intent._id, action }));
    if (!witness || !live(witness.expiresAt) || witness.retiredAt !== undefined || witness.appointmentDigest !== expected) return missing();
    const signer = await ctx.db.get(witness.bindingId);
    const user = signer && await ctx.db.get(signer.userId);
    if (!signer || signer.pilotId !== pilot._id || signer.retiredAt !== undefined || signer.revision !== witness.bindingRevision ||
        !signer.witnessAuthorized || !signer.organizationPerson || !binding.organizationPerson || signer.organizationPerson === binding.organizationPerson ||
        signer.userId === binding.userId || !user?.enabled || user.disabledAt !== undefined ||
        (signer.issuer === binding.issuer && signer.tenant === binding.tenant && signer.subject === binding.subject)) return missing();
  }
  const requiredWitness = pilot.policy === "witness_required" ? witness! : null;
  return { action, witness: requiredWitness, deadline: Math.min(record.expiresAt, requiredWitness?.expiresAt ?? Infinity) };
}

async function exactIssued(ctx: Ctx, pilot: Pilot, linkId: Doc<"identityLinks">["_id"], generation: number) {
  const marker = await ctx.db.query("ownerIssuedLinks").withIndex("by_link", q => q.eq("linkId", linkId)).unique();
  const link = await ctx.db.get(linkId);
  if (!link || !marker || marker.pilotId !== pilot._id || marker.generation !== generation || link.generation !== generation ||
      link.backendId !== pilot.backendId || link.projectId !== pilot.projectId) return missing();
  return link;
}
async function plan(ctx: Ctx, intent: Intent) {
  const pilot = await pilotById(ctx, intent.pilotId);
  if (intent.terminal || !live(intent.expiresAt) || closedSince(pilot, intent)) return stale();
  const base = { version: 1, action: intent.action, id: intent._id, actor: intent.userId, session: intent.session,
    deployment: pilot.deployment, backendId: pilot.backendId, projectId: pilot.projectId, expiry: intent.expiresAt,
    ...(closesWithPilot(intent.action) ? { closeGeneration: intent.setupEpoch ?? 0 } : {}) };
  if (intent.action === "appoint") {
    const qualification = await mappedControl(ctx, pilot, intent);
    const reviewed = await appointmentReview(ctx, pilot, intent, qualification);
    return { pilot, tuple: { ...base, appointment: reviewed.action, witness: reviewed.witness },
      view: { action: intent.action, deployment: pilot.deployment, projectId: pilot.projectId, backendId: pilot.backendId, account: intent.userId,
        role: "owner", sourceAgent: reviewed.action.source.memberId, policy: pilot.policy,
        providerReference: (await digest(canonical(reviewed.action.binding))).slice(0, 12) },
      deadline: reviewed.deadline, qualification };
  }
  const appointed = await owner(ctx, pilot, intent.userId);
  if (intent.action === "openEntry") {
    if (!pilot.intakeEnabled || !pilot.emergencyReady) return missing();
    const view = { action: intent.action, projectId: pilot.projectId, expiresAt: intent.termsAt + day,
      effect: "Create a request-only code and retire the previous code. A request grants no access." };
    return { pilot, tuple: { ...base, owner: appointed, policyRevision: pilot.policyRevision,
      previousEntry: pilot.entryHash ?? null, view }, view, deadline: intent.expiresAt, entryExpiresAt: view.expiresAt };
  }
  // Revoke reads retained provenance independently of the live source, recipient, and intake.
  if (intent.action === "revoke" && intent.linkId && intent.generation !== undefined) {
    const link = await exactIssued(ctx, pilot, intent.linkId, intent.generation);
    if (link.revokedAt !== undefined) return stale();
    const view = { action: intent.action, projectId: pilot.projectId, backendId: pilot.backendId, account: link.userId, linkId: link._id,
      generation: link.generation, scopes: link.scopes, activationExpiresAt: link.activationExpiresAt, expiresAt: link.expiresAt,
      sourceCredentialId: link.sourceCredentialId,
      effect: "Cut off all project access derived from this generation" };
    return { pilot, tuple: { ...base, owner: appointed, link, view }, view, deadline: intent.expiresAt, revoke: { linkId: link._id, generation: link.generation } };
  }
  const request = intent.requestId ? await ctx.db.get(intent.requestId) : null;
  if (intent.action === "deny" || intent.action === "issueTeammate") {
    if (!request || request.pilotId !== pilot._id || request.userId === intent.userId || stateOf(request) !== "pending") return stale();
  }
  if (intent.action === "deny" && request) {
    const view = { action: intent.action, projectId: pilot.projectId, account: request.userId, requestId: request._id };
    return { pilot, tuple: { ...base, owner: appointed, request: { id: request._id, revision: request.revision }, view }, view,
      deadline: request.expiresAt, deny: request };
  }
  if (!pilot.issueEnabled || !pilot.emergencyReady || !issueActions.some(action => action === intent.action)) return missing();
  if (intent.action === "issueTeammate" && (!request || !intent.referenceHash || await digest(request.reference) !== intent.referenceHash)) return missing();
  const recipient = request?.userId ?? intent.userId;
  const user = await ctx.db.get(recipient);
  if (!user?.enabled || user.disabledAt !== undefined) return missing();
  const { project, source } = await sourceFor(ctx, pilot);
  const last = await ctx.db.query("identityLinks").withIndex("by_user_backend_generation", q => q.eq("userId", recipient).eq("backendId", pilot.backendId)).order("desc").first();
  const existing = await ctx.db.query("identityLinks").withIndex("by_user_backend_revoked", q => q.eq("userId", recipient).eq("backendId", pilot.backendId).eq("revokedAt", undefined)).first();
  if (existing) fail("IDEMPOTENCY_CONFLICT", "An unrevoked link already exists for this account and backend");
  const expiresAt = Math.min(intent.termsAt + day, Math.floor(source.expiresAt));
  const activationExpiresAt = Math.min(intent.termsAt + hour, expiresAt);
  if (!live(activationExpiresAt)) return stale();
  const link = { id: `pilot_${intent._id}`, generation: (last?.generation ?? 0) + 1, userId: recipient, backendId: pilot.backendId,
    projectId: pilot.projectId, sourceCredentialId: source.id, activationExpiresAt, expiresAt, scopes: ["coord:read"] };
  const view = { ...link, action: intent.action, project, scope: "Project read only", account: recipient, sourceAgent: source.memberId,
    ...(request ? { requestId: request._id, matched: true } : {}) };
  return { pilot, tuple: { ...base, owner: appointed, policyRevision: pilot.policyRevision, project, source, link,
    request: request ? { id: request._id, revision: request.revision, referenceHash: intent.referenceHash!, matchedAt: intent.termsAt } : null },
    view, deadline: Math.min(intent.expiresAt, activationExpiresAt, request?.expiresAt ?? Infinity), issue: { link, request } };
}

const selector = { intentId: v.id("ownerIntents") };
async function ownIntent(ctx: Ctx, intentId: Intent["_id"]) {
  const who = await browser(ctx);
  const intent = await ctx.db.get(intentId);
  if (!intent || intent.userId !== who.userId || intent.session !== who.session) return missing();
  return intent;
}
export const prepare = mutation({
  args: { pilotId: v.id("ownerPilots"), action: ownerAction, requestId: v.optional(v.id("ownerLinkRequests")),
    reference: v.optional(v.string()), linkId: v.optional(v.id("identityLinks")), generation: v.optional(v.number()), handoffId: v.optional(v.string()) },
  handler: async (ctx, args) => {
    const who = await browser(ctx);
    const pilot = await pilotById(ctx, args.pilotId);
    if (args.action === "appoint") {
      if (!pilot.setupEnabled || !pilot.emergencyReady || await appointment(ctx, pilot)) return missing();
      await sourceFor(ctx, pilot);
    } else await owner(ctx, pilot, who.userId);
    const isRequest = args.action === "issueTeammate" || args.action === "deny";
    const isRevoke = args.action === "revoke";
    const handoff = args.handoffId && args.action === "issueOwn" ? await exactHandoff(ctx, args.handoffId, who.userId) : null;
    if (Boolean(args.requestId) !== isRequest || Boolean(args.reference) !== (args.action === "issueTeammate") ||
        Boolean(args.linkId) !== isRevoke || (args.generation !== undefined) !== isRevoke ||
        (args.handoffId && !handoff)) return missing();
    if (!await throttle(ctx, `owner-review:${who.userId}`, 40)) return { status: "unavailable" as const };
    let referenceHash: string | undefined;
    if (args.action === "issueTeammate") {
      const request = args.requestId && await ctx.db.get(args.requestId);
      if (!request || request.pilotId !== pilot._id || request.userId === who.userId || stateOf(request) !== "pending" ||
          !args.reference || !/^[A-Za-z0-9_-]{16}$/.test(args.reference) || args.reference !== request.reference) return { status: "unavailable" as const };
      referenceHash = await digest(args.reference);
    }
    const now = Date.now();
    const intentId = await ctx.db.insert("ownerIntents", { ...who, pilotId: pilot._id, action: args.action, termsAt: now, expiresAt: now + intentWindow,
      ...(closesWithPilot(args.action) ? { setupEpoch: pilot.setupEpoch ?? 0 } : {}),
      ...(args.requestId ? { requestId: args.requestId } : {}), ...(args.linkId ? { linkId: args.linkId, generation: args.generation! } : {}),
      ...(referenceHash ? { referenceHash } : {}) });
    if (args.action === "appoint") return { status: "control_required" as const, intentId, account: who.userId, deployment: pilot.deployment, projectId: pilot.projectId };
    const intent = (await ctx.db.get(intentId))!;
    const reviewed = await plan(ctx, intent);
    if (handoff) {
      await selectForHandoff(ctx, pilot, handoff, { intentId });
      await recordPilotHandoff(ctx, pilot, handoff);
    }
    return { status: "review" as const, intentId, digest: await digest(canonical(reviewed.tuple)), review: reviewed.view };
  },
});
export const review = query({ args: selector, handler: async (ctx, args) => {
  const intent = await ownIntent(ctx, args.intentId);
  const reviewed = await plan(ctx, intent);
  return { status: "review" as const, intentId: intent._id, digest: await digest(canonical(reviewed.tuple)), review: reviewed.view };
} });
export const beginProof = mutation({ args: { ...selector, digest: v.string() }, handler: async (ctx, args) => {
  const intent = await ownIntent(ctx, args.intentId);
  if (intent.challenge !== undefined) return stale();
  const reviewed = await plan(ctx, intent);
  if (args.digest !== await digest(canonical(reviewed.tuple))) return stale();
  const rp = origin();
  const purpose = intent.action === "appoint" ? "coord-first-owner-v1" : proofPurpose;
  const native = await ctx.runMutation(components.authPasskey.authentication.startAuthentication, { userId: intent.userId, purpose });
  if (!native.allowCredentials.length || native.allowCredentials.length > 32 || native.challenge.byteLength !== 32) return missing();
  const challenge = encode64(new Uint8Array(native.challenge));
  const proofExpiresAt = Math.min(Date.now() + proofWindow, intent.expiresAt, reviewed.deadline);
  if (!live(proofExpiresAt)) return stale();
  await ctx.db.patch(intent._id, { challenge, reviewDigest: args.digest, proofExpiresAt });
  return { challenge, rpId: rp.hostname, timeout: proofExpiresAt - Date.now(), userVerification: "required" as const,
    allowCredentials: native.allowCredentials.map(key => ({ type: "public-key" as const, id: encode64(new Uint8Array(key.id)), transports: key.transports ?? [] })) };
} });
const assertion = v.object({ id: v.string(), rawId: v.string(), type: v.literal("public-key"), clientExtensionResults: v.object({}),
  response: v.object({ clientDataJSON: v.string(), authenticatorData: v.string(), signature: v.string(), userHandle: v.optional(v.string()) }) });
async function settleIntent(ctx: MutationCtx, intent: Intent, terminal: NonNullable<Intent["terminal"]>) {
  if (intent.action === "appoint") {
    const attestation = await ctx.db.query("ownerSetupAttestations").withIndex("by_intent", q => q.eq("intentId", intent._id)).unique();
    if (attestation) await ctx.db.delete(attestation._id);
  }
  await ctx.db.patch(intent._id, { terminal, challenge: undefined, reviewDigest: undefined, proofExpiresAt: undefined,
    referenceHash: undefined, expiresAt: Date.now() + day });
  return { status: terminal };
}
export const finish = mutation({ args: { ...selector, response: assertion }, handler: async (ctx, args) => {
  const intent = await ownIntent(ctx, args.intentId);
  if (intent.terminal) return { status: intent.terminal };
  if (!intent.challenge || !intent.reviewDigest || !live(intent.proofExpiresAt)) return settleIntent(ctx, intent, "stale");
  let reviewed: Awaited<ReturnType<typeof plan>>;
  try {
    reviewed = await plan(ctx, intent);
  } catch (error) {
    // Expected validation failures carry structured codes. Infrastructure errors
    // escape so the caller reads back or cancels without inventing a terminal effect.
    if (error instanceof ConvexError && typeof error.data === "object" && error.data &&
      ("code" in error.data) && ["FORBIDDEN", "UNAUTHORIZED", "IDEMPOTENCY_CONFLICT"].includes(String(error.data.code))) {
      return settleIntent(ctx, intent, "stale");
    }
    throw error;
  }
  if (await digest(canonical(reviewed.tuple)) !== intent.reviewDigest) return settleIntent(ctx, intent, "stale");
  const rp = origin();
  const { response } = args;
  try {
    for (const [name, value] of Object.entries({ ...response.response, id: response.id, rawId: response.rawId })) bounded(value, 8192, name);
    const bytes = decode64(response.response.clientDataJSON, 8192);
    const data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (data?.challenge !== intent.challenge || data.origin !== rp.origin || data.type !== "webauthn.get" ||
        (data.crossOrigin !== undefined && data.crossOrigin !== false) || data.topOrigin !== undefined || response.id !== response.rawId) return settleIntent(ctx, intent, "refused");
  } catch { return settleIntent(ctx, intent, "refused"); }
  const purpose = intent.action === "appoint" ? "coord-first-owner-v1" : proofPurpose;
  const proof = await ctx.runMutation(components.authPasskey.authentication.finishAuthentication, {
    purpose, expectedOrigin: rp.origin, expectedRpId: rp.hostname, response,
  });
  if (!proof.success || proof.userId !== intent.userId) {
    // Commit the consumed challenge on an ordinary proof refusal; ask for fresh review.
    return settleIntent(ctx, intent, "refused");
  }
  const result: { linkId?: Doc<"identityLinks">["_id"]; generation?: number; appointmentId?: Doc<"ownerAppointments">["_id"] } = {};
  let entryCode: string | undefined;
  let recipientId: UserId | undefined;
  let controlReceipt: string | undefined;
  if ("qualification" in reviewed && reviewed.qualification) {
    const { record, binding } = reviewed.qualification;
    const { pilot } = reviewed;
    result.appointmentId = await ctx.db.insert("ownerAppointments", {
      pilotId: pilot._id, deployment: pilot.deployment, backendId: pilot.backendId, projectId: pilot.projectId,
      userId: intent.userId, bindingId: binding._id, bindingDigest: await digest(canonical(bindingReview(binding))), appointedAt: Date.now(),
    });
    controlReceipt = record.controlReceipt;
    await ctx.db.delete(record._id);
  } else if ("entryExpiresAt" in reviewed && reviewed.entryExpiresAt !== undefined) {
    entryCode = randomChallenge();
    await ctx.db.patch(reviewed.pilot._id, { entryHash: await digest(entryCode), entryExpiresAt: reviewed.entryExpiresAt });
  } else if ("issue" in reviewed && reviewed.issue) {
    const { link, request } = reviewed.issue;
    const installed = await installIdentityLink(ctx, link, "createOnly");
    await ctx.db.insert("ownerIssuedLinks", { pilotId: reviewed.pilot._id, ...installed });
    if (request) await ctx.db.patch(request._id, { state: "issued", revision: request.revision + 1, linkId: installed.linkId });
    recipientId = link.userId;
    Object.assign(result, installed);
  } else if ("revoke" in reviewed && reviewed.revoke) {
    await revokeExactLink(ctx, reviewed.revoke, false);
    Object.assign(result, reviewed.revoke);
  } else if ("deny" in reviewed && reviewed.deny) {
    await ctx.db.patch(reviewed.deny._id, { state: "denied", revision: reviewed.deny.revision + 1 });
    recipientId = reviewed.deny.userId;
  } else return missing();
  const receipt = { ...result, intentId: intent._id, pilotId: reviewed.pilot._id, actorId: intent.userId, action: intent.action, at: Date.now() };
  await ctx.db.insert("ownerEffects", { ...receipt, reviewDigest: intent.reviewDigest,
    ...(intent.requestId ? { requestId: intent.requestId } : {}), ...(recipientId ? { recipientId } : {}), ...(controlReceipt ? { controlReceipt } : {}) });
  await audit(ctx, reviewed.pilot, intent.userId, intent.action, intent._id, intent.action === "issueTeammate" ? "trusted-channel match attested" : "verified passkey");
  await ctx.db.delete(intent._id);
  return { status: "committed" as const, ...receipt, ...(entryCode ? { entryCode } : {}) };
} });
export const receipt = query({ args: selector, handler: async (ctx, args) => {
  const who = await browser(ctx);
  const record = await ctx.db.query("ownerEffects").withIndex("by_intent", q => q.eq("intentId", args.intentId)).unique();
  if (!record) {
    const intent = await ctx.db.get(args.intentId);
    if (intent?.userId !== who.userId) return { status: "unavailable" as const };
    if (intent.terminal) return { status: intent.terminal };
    if (intent.session !== who.session) return { status: "unavailable" as const };
    if (!live(intent.expiresAt) || (intent.proofExpiresAt !== undefined && !live(intent.proofExpiresAt))) return { status: "stale" as const };
    if (closesWithPilot(intent.action)) {
      const pilot = await pilotById(ctx, intent.pilotId);
      if (closedSince(pilot, intent)) return { status: "stale" as const };
    }
    return { status: "pending" as const };
  }
  if (record.actorId !== who.userId) return missing();
  const pilot = await pilotById(ctx, record.pilotId);
  const appointed = await appointment(ctx, pilot);
  if (appointed?.userId !== who.userId || appointed.pilotId !== pilot._id) return missing();
  const link = record.linkId ? await ctx.db.get(record.linkId) : null;
  const current = link && link.generation === record.generation ? await ownLinkView(ctx, link._id, link.userId) : null;
  const eligibility = current?.selectable ? (current.active ? "active" : "awaiting_activation") :
    current ? (current.revoked ? "revoked" : !live(current.expiresAt) ? "expired" : "unavailable") : null;
  return { status: "committed" as const, action: record.action, at: record.at, projectId: pilot.projectId, linkId: record.linkId ?? null,
    generation: record.generation ?? null, eligibility,
    expiresAt: link?.expiresAt ?? null, suspended: appointed.suspendedAt !== undefined };
} });
export const cancel = mutation({ args: selector, handler: async (ctx, args) => {
  const who = await browser(ctx);
  const intent = await ctx.db.get(args.intentId);
  if (intent?.userId !== who.userId) {
    const effect = await ctx.db.query("ownerEffects").withIndex("by_intent", q => q.eq("intentId", args.intentId)).unique();
    return { status: effect?.actorId === who.userId ? "committed" as const : "unavailable" as const };
  }
  if (intent.terminal) return { status: intent.terminal };
  if (intent.session !== who.session) return { status: "unavailable" as const };
  return settleIntent(ctx, intent, "cancelled");
} });

// Server-only containment. It never creates authority or clears the appointment marker.
// Revoke the identified generations separately via the existing exact deployment-owner fallback.
export const closePilot = internalMutation({ args: { pilotId: v.id("ownerPilots"), closeOwnership: v.boolean() }, handler: async (ctx, args) => {
  const pilot = await pilotById(ctx, args.pilotId);
  const row = await appointment(ctx, pilot);
  const setupEpoch = (pilot.setupEpoch ?? 0) + 1;
  if (!Number.isSafeInteger(setupEpoch)) return missing();
  await ctx.db.patch(pilot._id, { setupEnabled: false, setupEpoch, intakeEnabled: false, issueEnabled: false, entryHash: undefined, entryExpiresAt: undefined });
  const suspending = args.closeOwnership && row && row.suspendedAt === undefined;
  if (suspending) await ctx.db.patch(row._id, { suspendedAt: Date.now() });
  if (suspending || pilot.setupEnabled || pilot.intakeEnabled || pilot.issueEnabled || pilot.entryHash !== undefined) await audit(ctx, pilot, "deployment_owner", "closePilot", pilot._id);
  return { closed: true, suspended: Boolean(row && (row.suspendedAt !== undefined || args.closeOwnership)) };
} });
async function verifiedGrantOrigin(ctx: Ctx, pilot: Pilot, handoff: Handoff) {
  const rows = await ctx.db.query("ownerPilotGrantOrigins").withIndex("by_handoff", q => q.eq("handoffId", handoff._id)).take(2);
  const origin = rows[0];
  if (rows.length !== 1 || !origin || origin.retiredAt !== undefined || !Number.isSafeInteger(origin.revision) || origin.revision < 1 ||
      origin.pilotId !== pilot._id || origin.deployment !== pilot.deployment || origin.backendId !== pilot.backendId ||
      origin.projectId !== pilot.projectId || origin.userId !== handoff.userId || origin.grantId !== handoff.grantId ||
      origin.attempt !== (handoff.attempt ?? 1)) return missing();
  const { basis } = origin;
  if (basis.kind !== "workflow") {
    if (!Number.isSafeInteger(basis.generation) || basis.generation < 1) return missing();
    const link = await exactIssued(ctx, pilot, basis.linkId, basis.generation);
    if (link.userId !== handoff.userId || (basis.kind === "freshRevokedLink" &&
        (link.revokedAt === undefined || handoff.grantCreatedAt < link.revokedAt))) return missing();
  }
  return { basis, pin: { id: origin._id, digest: await digest(canonical(origin)) } };
}

// The browser can pin existing independent evidence for its exact handoff.
export const recordFreshCleanupHandoff = mutation({ args: { handoffId: v.string(), linkId: v.id("identityLinks"), generation: v.number() }, handler: async (ctx, args) => {
  const user = await sessionUser(ctx);
  const marker = await ctx.db.query("ownerIssuedLinks").withIndex("by_link", q => q.eq("linkId", args.linkId)).unique();
  if (!marker) return missing();
  const pilot = await pilotById(ctx, marker.pilotId);
  if (!pilot.emergencyReady) return missing();
  const handoff = await exactHandoff(ctx, args.handoffId, user._id);
  if (!handoff) return missing();
  if (await ctx.db.query("mcpConnections").withIndex("by_grant", q => q.eq("grantId", handoff.grantId)).unique()) return missing();
  const { basis, pin } = await verifiedGrantOrigin(ctx, pilot, handoff);
  if (basis.kind !== "freshRevokedLink" || basis.linkId !== args.linkId || basis.generation !== args.generation) return missing();
  await recordPilotHandoff(ctx, pilot, handoff, pin);
  return { status: "recorded" as const };
} });

// Only an affirmative, exact component revocation with an atomic local receipt
// proves cutoff. A missing grant on the bounded inventory cannot do so.
export const cleanUnboundGrant = internalMutation({ args: { pilotId: v.id("ownerPilots"), handoffId: v.string() }, handler: async (ctx, args) => {
  if (!/^[a-f0-9]{64}$/.test(args.handoffId)) return missing();
  const pilot = await pilotById(ctx, args.pilotId);
  const row = await ctx.db.query("ownerPilotHandoffs").withIndex("by_handoff", q => q.eq("handoffId", args.handoffId)).unique();
  if (!row || row.pilotId !== pilot._id) return missing();
  if (row.cutoffEvidence === "component_revoked" && row.cleanedAt !== undefined) return { status: "cutoff" as const, cleanedAt: row.cleanedAt, evidence: row.cutoffEvidence };
  if (!pilot.emergencyReady || row.cutoffEvidence !== undefined || row.cleanedAt !== undefined) return missing();
  const handoff = await ctx.db.query("connectHandoffs").withIndex("by_stable_id", q => q.eq("id", row.handoffId)).unique();
  const connection = await ctx.db.query("mcpConnections").withIndex("by_grant", q => q.eq("grantId", row.grantId)).unique();
  if (!handoff || handoff.userId !== row.userId || handoff.grantId !== row.grantId || handoff.state === "completed" || connection) return missing();
  const { pin } = await verifiedGrantOrigin(ctx, pilot, handoff);
  // An existing pin cannot be superseded. Old unpinned observations need independent evidence.
  if (row.origin && (row.origin.id !== pin.id || row.origin.digest !== pin.digest)) return missing();
  // The component's exact owner/ID mutation can find an older grant beyond the inventory window.
  const confirmed = await ctx.runMutation(components.mcp.grants.revoke, { userId: row.userId, grantId: row.grantId });
  if (confirmed !== true) return { status: "unconfirmed" as const };
  const cleanedAt = Date.now();
  const evidence = "component_revoked" as const;
  await ctx.db.patch(row._id, { origin: pin, cleanedAt, cutoffEvidence: evidence });
  await audit(ctx, pilot, "deployment_owner", "cleanUnboundGrant", row._id, evidence);
  return { status: "cutoff" as const, cleanedAt, evidence };
} });
export const sweep = internalMutation({ args: {}, handler: async ctx => {
  const now = Date.now();
  const requests = await ctx.db.query("ownerLinkRequests").withIndex("by_purge", q => q.lte("purgeAt", now)).take(100);
  const submissions = await ctx.db.query("ownerRequestSubmissions").withIndex("by_purge", q => q.lte("purgeAt", now)).take(100);
  const intents = await ctx.db.query("ownerIntents").withIndex("by_expiry", q => q.lte("expiresAt", now)).take(100);
  const limits = await ctx.db.query("ownerLinkingLimits").withIndex("by_reset", q => q.lte("resetAt", now)).take(100);
  for (const row of requests) await ctx.db.delete(row._id);
  for (const row of submissions) await ctx.db.delete(row._id);
  for (const row of limits) await ctx.db.delete(row._id);
  for (const row of intents) {
    const attestation = await ctx.db.query("ownerSetupAttestations").withIndex("by_intent", q => q.eq("intentId", row._id)).unique();
    if (attestation) await ctx.db.delete(attestation._id);
    await ctx.db.delete(row._id);
  }
  return { requests: requests.length, intents: intents.length };
} });

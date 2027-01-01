import { defineTable } from "convex/server";
import { v } from "convex/values";

export const ownerAction = v.union(v.literal("appoint"), v.literal("issueOwn"), v.literal("issueTeammate"), v.literal("deny"), v.literal("revoke"), v.literal("openEntry"));

export const ownerLinkingTables = {
  ownerPilots: defineTable({
    deployment: v.string(), backendId: v.string(), projectId: v.string(), sourceCredentialId: v.string(),
    policy: v.union(v.literal("solo_allowed"), v.literal("witness_required")), policyRevision: v.number(),
    setupEnabled: v.boolean(), intakeEnabled: v.boolean(), issueEnabled: v.boolean(), emergencyReady: v.boolean(),
    setupEpoch: v.optional(v.number()),
    entryHash: v.optional(v.string()), entryExpiresAt: v.optional(v.number()),
  }).index("by_target", ["deployment", "backendId", "projectId"]).index("by_entry", ["entryHash"]),
  ownerAppointments: defineTable({
    pilotId: v.id("ownerPilots"), deployment: v.string(), backendId: v.string(), projectId: v.string(),
    userId: v.id("users"), bindingId: v.id("ownerPrincipalBindings"), bindingDigest: v.optional(v.string()),
    appointedAt: v.number(), suspendedAt: v.optional(v.number()),
  }).index("by_target", ["deployment", "backendId", "projectId"]).index("by_user", ["userId"]).index("by_pilot", ["pilotId"]),
  // No caller can populate these trust records on this build. A qualified provider and
  // witness mechanism must produce them, with updates visible at commit.
  ownerPrincipalBindings: defineTable({
    pilotId: v.id("ownerPilots"), userId: v.id("users"), issuer: v.string(), tenant: v.string(), subject: v.string(),
    provenance: v.union(v.literal("verified_provider"), v.literal("protected_enrollment")),
    revision: v.number(), retiredAt: v.optional(v.number()),
    organizationPerson: v.optional(v.string()), witnessAuthorized: v.optional(v.boolean()),
  }).index("by_user", ["pilotId", "userId"]).index("by_principal", ["pilotId", "issuer", "tenant", "subject"]),
  ownerSetupAttestations: defineTable({
    pilotId: v.id("ownerPilots"), intentId: v.id("ownerIntents"), bindingId: v.id("ownerPrincipalBindings"),
    deployment: v.string(), backendId: v.string(), projectId: v.string(), sourceCredentialId: v.string(),
    bindingRevision: v.number(), issuer: v.string(), tenant: v.string(), subject: v.string(),
    controlReceipt: v.string(), policyRevision: v.number(), expiresAt: v.number(), retiredAt: v.optional(v.number()),
    witness: v.optional(v.object({
      bindingId: v.id("ownerPrincipalBindings"), bindingRevision: v.number(), appointmentDigest: v.string(),
      receipt: v.string(), expiresAt: v.number(), retiredAt: v.optional(v.number()),
    })),
  }).index("by_intent", ["intentId"]),
  ownerLinkRequests: defineTable({
    pilotId: v.id("ownerPilots"), userId: v.id("users"), submissionId: v.string(), reference: v.string(),
    state: v.union(v.literal("pending"), v.literal("withdrawn"), v.literal("denied"), v.literal("issued")),
    revision: v.number(), expiresAt: v.number(), purgeAt: v.number(), linkId: v.optional(v.id("identityLinks")),
  }).index("by_submission", ["userId", "submissionId"]).index("by_user", ["userId"]).index("by_pending_user", ["pilotId", "userId", "state", "expiresAt"]).index("by_queue", ["pilotId", "state", "expiresAt"]).index("by_purge", ["purgeAt"]),
  ownerRequestSubmissions: defineTable({
    userId: v.id("users"), submissionId: v.string(), payloadHash: v.string(),
    requestId: v.id("ownerLinkRequests"), purgeAt: v.number(),
  }).index("by_submission", ["userId", "submissionId"]).index("by_purge", ["purgeAt"]),
  ownerIntents: defineTable({
    pilotId: v.id("ownerPilots"), userId: v.id("users"), session: v.string(), action: ownerAction,
    requestId: v.optional(v.id("ownerLinkRequests")), linkId: v.optional(v.id("identityLinks")), generation: v.optional(v.number()),
    referenceHash: v.optional(v.string()), termsAt: v.number(), reviewDigest: v.optional(v.string()),
    challenge: v.optional(v.string()), proofExpiresAt: v.optional(v.number()), expiresAt: v.number(),
    setupEpoch: v.optional(v.number()),
    terminal: v.optional(v.union(v.literal("stale"), v.literal("refused"), v.literal("cancelled"))),
  }).index("by_expiry", ["expiresAt"]).index("by_session_expiry", ["userId", "session", "terminal", "expiresAt"]),
  ownerEffects: defineTable({
    intentId: v.id("ownerIntents"), pilotId: v.id("ownerPilots"), actorId: v.id("users"), action: ownerAction,
    at: v.number(), linkId: v.optional(v.id("identityLinks")), generation: v.optional(v.number()),
    appointmentId: v.optional(v.id("ownerAppointments")), requestId: v.optional(v.id("ownerLinkRequests")),
    recipientId: v.optional(v.id("users")), reviewDigest: v.string(), controlReceipt: v.optional(v.string()),
  }).index("by_intent", ["intentId"]).index("by_pilot", ["pilotId"]),
  ownerIssuedLinks: defineTable({
    pilotId: v.id("ownerPilots"), linkId: v.id("identityLinks"), generation: v.number(),
  }).index("by_link", ["linkId"]).index("by_pilot", ["pilotId"]),
  ownerPilotHandoffs: defineTable({
    pilotId: v.id("ownerPilots"), handoffId: v.string(), userId: v.id("users"), grantId: v.string(),
    origin: v.optional(v.object({ id: v.id("ownerPilotGrantOrigins"), digest: v.string() })),
    cleanedAt: v.optional(v.number()), cutoffEvidence: v.optional(v.literal("component_revoked")),
  }).index("by_handoff", ["handoffId"]),
  // This revision has no writer. An independently qualified authority must supply exact origin.
  ownerPilotGrantOrigins: defineTable({
    pilotId: v.id("ownerPilots"), deployment: v.string(), backendId: v.string(), projectId: v.string(),
    handoffId: v.id("connectHandoffs"), userId: v.id("users"), grantId: v.string(), attempt: v.number(),
    revision: v.number(), retiredAt: v.optional(v.number()),
    basis: v.union(
      v.object({ kind: v.literal("workflow") }),
      v.object({ kind: v.literal("issuedLink"), linkId: v.id("identityLinks"), generation: v.number() }),
      v.object({ kind: v.literal("freshRevokedLink"), linkId: v.id("identityLinks"), generation: v.number() }),
    ),
  }).index("by_handoff", ["handoffId"]),
  ownerHandoffSelections: defineTable({
    pilotId: v.id("ownerPilots"), handoffId: v.id("connectHandoffs"), userId: v.id("users"), grantId: v.string(),
    target: v.union(v.object({ requestId: v.id("ownerLinkRequests") }), v.object({ intentId: v.id("ownerIntents") })),
  }).index("by_grant", ["grantId"]),
  ownerLinkingLimits: defineTable({ key: v.string(), resetAt: v.number(), attempts: v.number() })
    .index("by_key", ["key"]).index("by_reset", ["resetAt"]),
};

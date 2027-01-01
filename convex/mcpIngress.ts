import { McpServer, tool } from "@convex-dev/mcp";
import type { HttpRouter } from "convex/server";
import type { McpUser, ToolCtx } from "@convex-dev/mcp";
import { httpRouter, httpActionGeneric, makeFunctionReference } from "convex/server";
import { v } from "convex/values";
import { CAPABILITIES, CLIENT_VERSION, PROTOCOL_VERSION, boundedMcpClientInfo } from "../src/protocol.js";
import { components, internal } from "./_generated/api.js";
import { identityArgs } from "./authArgs.js";
import { connectIdentity } from "./connect.js";
import { CONNECT_OFFERED_SCOPES, CONNECT_OFFER_SUMMARY, CONNECT_SCOPE_PURPOSE } from "../src/oauth-scopes.js";
import { repositoryMemorySource } from "./schema.js";

const { token: _token, oauthBearer: _bearer, ...requestArgs } = identityArgs;
// The bound project operations take no identity boilerplate. backendId/projectId are
// optional because the server already knows this grant's bound target and a host cannot
// discover those IDs from anywhere; requestId is optional because a host with no
// idempotency key of its own should not have to invent one in Coord's format. The
// first-party wire handshake (protocolVersion/clientVersion/capabilities) is not on this
// surface at all: capability names such as run-grants-v1 are compatibility markers, not
// permissions, and asking a host to declare them reads to the host as an escalation
// request. Direct Convex callers still send and are still checked on all three.
const projectArgs = { backendId: v.optional(v.string()), projectId: v.optional(v.string()), requestId: v.optional(v.string()) };
function bearerFrom(request: Request): string | undefined {
  const value = request.headers.get("Authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1];
  return value && value.length <= 4096 ? value : undefined;
}
function toolsFor(bearer: string | undefined, bound?: { backendId: string; projectId: string }) {
  const forward = (ctx: ToolCtx, name: string, args: Record<string, unknown>, kind: "query" | "mutation") => {
    // The request-local closure never accepts identity claims from McpUser or
    // tool args as authority. The actual domain transaction verifies this bearer.
    const payload = { ...args, token: "", oauthBearer: bearer };
    return kind === "query" ? ctx.runQuery(makeFunctionReference<"query">(name), payload as never) : ctx.runMutation(makeFunctionReference<"mutation">(name), payload as never);
  };
  // Defaults only. An explicitly supplied backendId or projectId is forwarded exactly as
  // given, so naming the wrong target still fails closed on bearerActor's own mismatch
  // refusal rather than being silently redirected at this connection's bound project.
  // The supplied default is itself only a default: the domain transaction re-verifies the
  // bearer against that exact connection, so nothing here can widen authority.
  const project = (ctx: ToolCtx, name: string, args: Record<string, unknown>, kind: "query" | "mutation") => {
    const backendId = args.backendId ?? bound?.backendId, projectId = args.projectId ?? bound?.projectId;
    if (typeof backendId !== "string" || typeof projectId !== "string") throw new Error("This grant has no bound project connection. Finish connecting Coord first.");
    // A generated request ID makes each call its own request; a host that wants an
    // idempotent retry keeps supplying its own and replays against the identical payload.
    // That is why coord_propose_rule and coord_request_rule_approval advertise
    // idempotentHint: false — without a caller-supplied ID a host retry is a second
    // attempt, which proposeRule refuses and requestRule turns into a second human
    // decision. coord_cancel_approval_request stays idempotentHint: true because cancel
    // only patches a request that is not already cancelled, so repeating it leaves the
    // record and the returned view unchanged whatever request ID it runs under.
    return forward(ctx, name, { ...args, backendId, projectId, requestId: args.requestId ?? crypto.randomUUID(), protocolVersion: PROTOCOL_VERSION, clientVersion: CLIENT_VERSION, capabilities: [...CAPABILITIES] }, kind);
  };
  return {
    coord_bind: tool({ description: "Bind this live OAuth connection after authenticated browser project consent. Does not approve artifacts.", args: requestArgs, scope: "coord:read", annotations: { readOnlyHint: false, idempotentHint: true, openWorldHint: false }, handler: (ctx, args) => forward(ctx, "oauthAuthority:bind", args, "mutation") }),
    coord_status: tool({ description: "Read current project and goal status of this connection's own bound project. Call it with no arguments.", args: projectArgs, scope: "coord:read", annotations: { readOnlyHint: true, openWorldHint: false }, handler: (ctx, args) => project(ctx, "projects:status", args, "query") }),
    coord_project_rules: tool({ description: "Read approved project rules of this connection's own bound project. Call it with no arguments.", args: projectArgs, scope: "coord:read", annotations: { readOnlyHint: true, openWorldHint: false }, handler: (ctx, args) => project(ctx, "memories:projectRules", args, "query") }),
    coord_review_memories: tool({ description: "List proposed rules or learned lessons for advisory review.", args: { ...projectArgs, kind: v.union(v.literal("rule"), v.literal("lesson")), cursor: v.optional(v.string()) }, scope: "coord:read", annotations: { readOnlyHint: true, openWorldHint: false }, handler: (ctx, args) => project(ctx, "memories:reviewList", args, "query") }),
    coord_review_memory: tool({ description: "Read canonical detail at one exact revision and hash. Expand every chunk before requesting approval.", args: { ...projectArgs, memoryId: v.string(), revision: v.number(), hash: v.string(), offset: v.optional(v.number()) }, scope: "coord:read", annotations: { readOnlyHint: true, openWorldHint: false }, handler: (ctx, args) => project(ctx, "memories:reviewDetail", args, "query") }),
    coord_propose_rule: tool({ description: "Propose source-backed guidance; this grants no approval authority. Retrying without an explicit requestId is a new attempt, not a replay: supply your own requestId to make a retry idempotent.", args: { ...projectArgs, memoryId: v.string(), content: v.string(), sources: v.array(repositoryMemorySource), applicability: v.array(v.string()), confidence: v.string() }, scope: "coord:propose", annotations: { readOnlyHint: false, idempotentHint: false, openWorldHint: false }, handler: (ctx, args) => project(ctx, "memories:proposeRule", args, "mutation") }),
    coord_request_rule_approval: tool({ description: "Request exact human passkey approval and return its binding and status. A chat response is not approval. Retrying without an explicit requestId asks a second human decision rather than replaying the first: supply your own requestId to make a retry idempotent, or read the returned request back instead of retrying.", args: { ...projectArgs, memoryId: v.string(), revision: v.number(), hash: v.string() }, scope: "coord:approval-request", annotations: { readOnlyHint: false, idempotentHint: false, openWorldHint: false }, handler: (ctx, args) => project(ctx, "approvalRequests:requestRule", args, "mutation") }),
    coord_approval_request: tool({ description: "Read authoritative approval request status after pending or uncertain outcomes.", args: { ...projectArgs, approvalRequestId: v.string() }, scope: "coord:read", annotations: { readOnlyHint: true, openWorldHint: false }, handler: (ctx, args) => project(ctx, "approvalRequests:get", args, "query") }),
    coord_cancel_approval_request: tool({ description: "Withdraw a pending approval request; completed decisions cannot be cancelled.", args: { ...projectArgs, approvalRequestId: v.string() }, scope: "coord:approval-request", annotations: { readOnlyHint: false, idempotentHint: true, openWorldHint: false }, handler: (ctx, args) => project(ctx, "approvalRequests:cancel", args, "mutation") }),
  };
}
function onboardingTools(bearer: string | undefined) {
  const args = () => { if (!bearer) throw new Error("Authenticated access bearer required"); return { bearer }; };
  return {
    coord_finish_connect: tool({ description: "Finish connecting this exact authenticated OAuth grant. Open its protected browser handoff, confirm project consent, then retry to bind and verify actual project status. Relay the returned userId, linkStatus, url and next to the user in plain language: name the exact Application user ID this grant belongs to, say whether that user's project link is ready, needs Activate this project link, is missing, or merely did not appear in the newest hundred recorded links and needs Show more project links, or exists for that exact user but cannot be used because it is revoked, past its recorded deadline, never activated in time, or its agent access source credential is unavailable, give the exact browser link and clicks when supplied, and name the exact question to ask here next. If linkStatus is pilot_link_permanently_unavailable, relay the fresh login steps in next instead of suggesting a same-login retry. When linkStatus names one of those reasons, the project link is recorded against this exact Application user ID: relay that reason, the recorded deadline where next names one, and the owner remedy, and do not suggest signing in as another account. OAuth authorization alone is not project access.", annotations: { readOnlyHint: false, idempotentHint: true, openWorldHint: false }, handler: async ctx => {
      const result = await ctx.runMutation(internal.connect.finish, args());
      if (result.state !== "bound") return result;
      const status = await ctx.runQuery(makeFunctionReference<"query">("projects:status"), connectIdentity(args().bearer, result, result.grantId));
      const verified = await ctx.runMutation(internal.connect.confirmStatus, args());
      // Connect state is recorded per OAuth grant, so anything that mints a fresh grant starts
      // over: the binding just completed belongs to this grant alone and does not transfer.
      // Restarting the host's session reuses its stored token and keeps that binding, which is
      // why restart is the named action here and re-authentication is named as the thing not to
      // do. A host reconnect control is described conditionally, by what a fresh login does,
      // rather than claimed to destroy a binding on every host: only one host was exercised.
      return { ...verified, status, next: "Connected: this grant is bound and a real project status read succeeded. Restart this host's session to discover project tools. Do not re-authenticate or re-run the host's login to refresh them, and treat a host reconnect control the same way if it performs a fresh login: Connect state is per grant, so a new login mints a new grant that does not carry this connection, and that new grant must be authorized in the browser again. Automatic same-conversation refresh is host-dependent and unqualified." };
    } }),
    coord_connect_status: tool({ description: "Read the exact current Connect handoff state for this authenticated grant, without guessing another connection. Report its userId, linkStatus and next verbatim so a user whose project link was installed under a different username sees that mismatch immediately instead of an unexplained empty project list. A linkStatus that names a revoked, expired, never-activated or source-unavailable link is not that mismatch: the link belongs to this exact Application user ID, so relay the reason and the owner remedy from next rather than sending the user to another account.", annotations: { readOnlyHint: true, openWorldHint: false }, handler: ctx => ctx.runQuery(internal.connect.hostStatus, args()) }),
    coord_cancel_connect: tool({ description: "Cancel only this pending Connect handoff. It does not disconnect an existing connection, and it ends this attempt alone. When next allows a new attempt on this same host login, the user can finish connecting again to receive a new browser link. When next requires a fresh login, relay its fresh authorization steps. Report its returned userId, linkStatus and next so the user knows which Application user ID was affected and what to do next, including the reason when linkStatus names why an existing project link cannot be used.", annotations: { readOnlyHint: false, idempotentHint: true, openWorldHint: false }, handler: ctx => ctx.runMutation(internal.connect.hostCancel, args()) }),
  };
}
class OnboardingMcpServer extends McpServer {
  override async authenticate(ctx: ToolCtx, request: Request): Promise<McpUser | null> {
    const bearer = bearerFrom(request); if (!bearer) return null;
    return ctx.runQuery(internal.connect.inspectAccess, { bearer });
  }
}
// Override only the supported public hook: read-only review must not depend on
// the package's optional stale-telemetry touch mutation.
class QueryOnlyMcpServer extends McpServer {
  override async authenticate(ctx: ToolCtx, request: Request): Promise<McpUser | null> {
    const bearer = bearerFrom(request); if (!bearer) return null;
    return ctx.runQuery(makeFunctionReference<"query">("oauthAuthority:inspectBearer"), { bearer }) as Promise<McpUser | null>;
  }
}
const options = {
  name: "coord", version: "0.1.0",
  consentUrl: process.env.COORD_OAUTH_CONSENT_URL ?? (process.env.CONVEX_SITE_URL ? `${process.env.CONVEX_SITE_URL}/connect` : ""),
  instructions: `Review and propose through scoped tools. Binding requires a live browser session, owner-installed project link and exact grant consent. Use the protected /connect page for sign-in and exact grant-to-project consent. When a Connect onboarding tool returns userId, linkStatus, url or next, relay every one of them to the user in plain language rather than summarizing: the exact Application user ID this host login is bound to, whether that user's project link is ready, needs Activate this project link, is missing, or merely did not appear in the newest hundred recorded links and needs Show more project links, or exists for that exact user but cannot be used because it is revoked, past its recorded deadline, never activated in time, or its agent access source credential is unavailable, the exact browser link and clicks when supplied, and the exact question to ask here next. A reason-naming linkStatus means the link is recorded against this exact Application user ID, so relay the reason and the owner remedy instead of suggesting another account. A browser OAuth approval only authenticates the host client; a separate interactive chat request is what reaches project consent. Human approval requires the protected passkey page. Project tools act on the project this grant is already bound to and need no identity arguments: call them without backendId, projectId or any protocol, client-version or capability field, and never ask the user to supply those. Supplying a backendId or projectId that is not this connection's bound project is refused as a target mismatch that names the bound project; that refusal means the grant is bound and must never be relayed as a reason to re-authorize or redo the browser consent flow. ${CONNECT_OFFER_SUMMARY}`,
  // Connect advertises only the permissions its delivered workflows need, each with
  // its human-facing purpose. The backend policy still maps all eight scope names.
  scopes: Object.fromEntries(CONNECT_OFFERED_SCOPES.map(scope => [scope, CONNECT_SCOPE_PURPOSE[scope]!])),
  accessTokenTtlMs: 5 * 60_000, deviceFlow: false,
};
// Optional observation is bounded independently of the SDK's own request parser.
// Cancel a cloned tee without awaiting its peer (which the SDK consumes next).
async function optionalObservation<T>(action: Promise<T>, timeoutMs = 2_000): Promise<T | undefined> {
  let cancelTimeout = () => {};
  try { return await Promise.race([action.catch(() => undefined), new Promise<undefined>(resolve => { const timeout = setTimeout(resolve, timeoutMs); cancelTimeout = () => clearTimeout(timeout); })]); }
  finally { cancelTimeout(); }
}
async function observationJson(message: Request | Response): Promise<unknown> {
  const reader = message.clone().body?.getReader();
  if (!reader) return undefined;
  const deadline = Date.now() + 2_000;
  let size = 0; const chunks: Uint8Array[] = [];
  try {
    for (;;) {
      const chunk = await optionalObservation(reader.read(), Math.max(0, deadline - Date.now()));
      if (!chunk) { void reader.cancel().catch(() => undefined); return undefined; }
      const { value, done } = chunk;
      if (done) break;
      size += value.byteLength;
      if (size > 16 * 1024) { void reader.cancel().catch(() => undefined); return undefined; }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch { return undefined; }
  finally { reader.releaseLock(); }
}
function record(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}
class RequestScopedMcpServer extends QueryOnlyMcpServer {
  override registerRoutes(http: HttpRouter): void {
    const consentUrl = this.options.consentUrl;
    if (consentUrl && (new URL(consentUrl).protocol !== "https:" || consentUrl !== `${process.env.CONVEX_SITE_URL}/connect`)) throw new Error("Protected OAuth consent must use the exact HTTPS site /connect page");
    const routes = httpRouter();
    super.registerRoutes(routes);
    for (const [path, method, handler] of routes.getRoutes()) {
      http.route({ path, method, handler: path === `${this.path}/oauth/authorize` && !consentUrl
        ? httpActionGeneric(async () => new Response("Protected OAuth consent is not configured for this deployment. Set its exact HTTPS site origin to use the delivered /connect page.", { status: 503, headers: { "Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8" } }))
        : handler });
    }
  }
  override async handleMcp(ctx: ToolCtx, request: Request): Promise<Response> {
    const pendingObservation = observationJson(request);
    const bearer = bearerFrom(request);
    const access = bearer ? await ctx.runQuery(internal.connect.inspectAccess, { bearer }) : null;
    const scoped = access?.bound
      ? new QueryOnlyMcpServer(components.mcp, { ...options, tools: { ...toolsFor(bearer, access.project), ...onboardingTools(bearer) }, warnings: false })
      : new OnboardingMcpServer(components.mcp, { ...options, tools: onboardingTools(bearer), warnings: false });
    const response = await scoped.handleMcp(ctx, request);
    if (response.status !== 200) return response;
    const observed = record(await pendingObservation);
    // This is a server-observed accepted legacy initialize exchange, not a
    // stateful session, executable attestation or human authentication.
    const clientInfo = boundedMcpClientInfo(record(observed?.params)?.clientInfo);
    if (observed?.jsonrpc === "2.0" && observed.method === "initialize" && (typeof observed.id === "number" || typeof observed.id === "string") && clientInfo && bearer && response.status === 200) {
      const accepted = record(await observationJson(response)); const result = record(accepted?.result);
      if (accepted?.jsonrpc === "2.0" && accepted.id === observed.id && accepted.error === undefined && typeof result?.protocolVersion === "string" && record(result.serverInfo)?.name === "coord") {
        try { await optionalObservation(ctx.runMutation(internal.attribution.recordHandshake, { bearer, clientInfo })); }
        catch { /* Optional telemetry cannot change an authenticated protocol response. */ }
      }
    }
    return response;
  }
}
export const mcpIngress = new RequestScopedMcpServer(components.mcp, { ...options, tools: toolsFor(undefined) });

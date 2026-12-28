import { createHash, randomUUID } from "node:crypto";
import { canonicalJson } from "./canonical.js";
import { buildContext, type ContextSource } from "./context.js";
import { CoordError, DEFAULTS, boundedMcpClientInfo, type Harness, type RunIdentity } from "./protocol.js";
import type { CoordBackend, RunConnection } from "./mcp.js";
import { IDEA_FILING_INSTRUCTIONS, RUNTIME_IDEA_HANDOFF } from "./idea-filing.js";

export function backendFailure(error: unknown): CoordError {
  if (error instanceof CoordError) return error;
  const data = error && typeof error === "object" && "data" in error ? error.data : undefined;
  if (data && typeof data === "object" && "code" in data && typeof data.code === "string") {
    const known = ["LEASE_REVOKED", "STALE_EPOCH", "UNAUTHORIZED", "FORBIDDEN", "CONFLICT_UNRESOLVED", "COVERAGE_INCOMPLETE", "GOAL_NOT_APPROVED", "BLOCKED_ENV", "INVALID_INPUT", "IDEMPOTENCY_CONFLICT", "UNSUPPORTED_FOR_AUTONOMOUS_EXECUTION", "CAPACITY_EXHAUSTED", "NOT_FOUND", "PROTOCOL_INCOMPATIBLE", "UNTRUSTED_WORKSPACE_CONFIG", "LAUNCH_UNCERTAIN", "CHECKPOINT_INCOMPLETE", "BLOCKED_CHECKPOINT", "PUBLICATION_STALE", "NEEDS_HUMAN"];
    if (known.includes(data.code)) return new CoordError(data.code as CoordError["code"], `Coord backend rejected operation: ${data.code}`);
  }
  // Never return raw backend/network errors: they can contain request credentials.
  return new CoordError("BLOCKED_ENV", "Coord backend unavailable or returned an invalid response");
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new CoordError("BLOCKED_ENV", "Invalid backend check-in response");
  return value as Record<string, unknown>;
}

function clientObservation(value: unknown, provenance: "self_reported" | "mcp_handshake") {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const observation = value as Record<string, unknown>;
  const clientInfo = boundedMcpClientInfo(observation.clientInfo);
  if (provenance === "self_reported" && observation.reportedOrigin !== "local_mcp_initialize") return undefined;
  if (observation.provenance !== provenance || !clientInfo || typeof observation.observedAt !== "number" || !Number.isFinite(observation.observedAt) || observation.observedAt < 0) return undefined;
  return { provenance, clientInfo, observedAt: observation.observedAt, ...(provenance === "self_reported" ? { reportedOrigin: "local_mcp_initialize" } : {}) };
}
function observations(response: Record<string, unknown>, run: Record<string, unknown>) {
  const local = clientObservation(run.clientObservation, "self_reported");
  const connection = clientObservation(response.connectionClientObservation, "mcp_handshake");
  const supervisor = run.supervisorObservation && typeof run.supervisorObservation === "object" && !Array.isArray(run.supervisorObservation) ? run.supervisorObservation as Record<string, unknown> : undefined;
  const spawned = supervisor?.provenance === "supervisor_spawned" && typeof supervisor.observedAt === "number" && Number.isFinite(supervisor.observedAt) && supervisor.observedAt >= 0 ? { provenance: "supervisor_spawned" as const, observedAt: supervisor.observedAt } : undefined;
  return local || connection || spawned ? { ...(local ? { clientObservation: local } : {}), ...(connection ? { connectionClientObservation: connection } : {}), ...(spawned ? { supervisorObservation: spawned } : {}) } : undefined;
}
export interface CheckInOffer { observations?: ReturnType<typeof observations>; text: string; messageIds: string[]; blocked: boolean }
export function renderCheckIn(value: unknown, identity: RunIdentity, maxBytes: number = DEFAULTS.updateBytes): CheckInOffer {
  const response = record(value), task = record(response.task), run = record(response.run);
  if (task.id !== identity.taskId || task.epoch !== identity.epoch || run.id !== identity.runId || run.epoch !== identity.epoch || run.goalRevision !== identity.goalRevision || !Array.isArray(response.messages) || typeof response.complete !== "boolean") throw new CoordError("STALE_EPOCH", "Check-in identity or coverage differs from the admitted run");
  let blocked = !response.complete || response.conflictBlocked === true;
  if (!Array.isArray(task.dependencies) || task.dependencies.length > 20) throw new CoordError("COVERAGE_INCOMPLETE", "Declared dependency metadata is missing or invalid");
  const dependencies = task.dependencies.map(value => {
    const dependency = record(value);
    if (typeof dependency.taskId !== "string" || dependency.taskId.length > 128 || !["published", "merged"].includes(String(dependency.mode)) || (dependency.artifact !== undefined && (typeof dependency.artifact !== "string" || dependency.artifact.length > 128))) throw new CoordError("COVERAGE_INCOMPLETE", "Declared dependency identity is invalid");
    return { taskId: dependency.taskId, mode: dependency.mode, ...(dependency.artifact === undefined ? {} : { artifact: dependency.artifact }) };
  });
  const encodedDependencies = canonicalJson(dependencies);
  const dependencyInfo = Buffer.byteLength(encodedDependencies) <= 512 ? { complete: true, items: dependencies } : { complete: false, count: dependencies.length, digest: createHash("sha256").update(encodedDependencies).digest("hex"), expand: "coord_context lists exact pins; coord_dependency_input reads a declared input. Neighbor latest pointers never replace pins." };
  const sources: ContextSource[] = [{ id: "current-run", kind: "task", revision: `${identity.epoch}:${task.progressRevision}`, status: "available", text: JSON.stringify({ ...identity, state: task.state, policyVersion: response.policyVersion, complete: response.complete, dependencies: dependencyInfo }) }];
  const pending: string[] = [];
  for (const item of response.messages) {
    const message = record(item);
    const requiresExpansion = message.requiresExpansion === true;
    if (typeof message.id !== "string" || (!requiresExpansion && typeof message.payload !== "string") || typeof message.conflict !== "boolean" || message.recipientTaskId !== identity.taskId || !Number.isSafeInteger(message.recipientEpoch)) throw new CoordError("BLOCKED_ENV", "Invalid backend message identity");
    if (requiresExpansion) blocked = true;
    if (message.conflict && message.resolution !== "accepted") blocked = true;
    if (message.state === "acknowledged_by_agent") continue;
    sources.push({ id: message.id, kind: "work", revision: `${identity.epoch}:${String(message.state)}`, status: "available", text: JSON.stringify({ type: message.type, payload: message.payload ?? message.payloadPreview ?? "", requiresExpansion, conflict: message.conflict, resolution: message.resolution ?? "unresolved" }) });
    if (message.recipientEpoch === identity.epoch && !requiresExpansion) pending.push(message.id);
  }
  const warning = "Coord editing/publication blocked: unresolved conflict or incomplete check-in coverage. Use Coord MCP for details.\n";
  const context = buildContext(sources, { mode: "update", maxBytes: maxBytes - Buffer.byteLength(warning, "utf8") });
  const messageIds = pending.filter(id => context.included.includes(id));
  blocked ||= context.omitted.length > 0;
  return { text: `${blocked ? warning : ""}${context.text}`, messageIds, blocked, observations: observations(response, run) };
}

export async function fetchCheckIn(run: RunConnection, maxBytes?: number): Promise<CheckInOffer> {
  return renderCheckIn(await run.client.query("tasks:checkIn", { ...run.identity }), run.identity, maxBytes);
}

export async function recordOffer(client: CoordBackend, identity: RunIdentity, messageIds: readonly string[]): Promise<void> {
  for (const messageId of messageIds) await client.mutation("messages:receipt", { ...identity, messageId, state: "offered_to_turn" }, randomUUID());
}

export interface HookOptions { harness: Harness; event: string; run?: RunConnection; input?: unknown }
export async function runCoordHook(options: HookOptions): Promise<Record<string, unknown>> {
  const events = options.harness === "antigravity" ? ["SessionStart", "PreInvocation", "PreToolUse"] : ["SessionStart", "PreToolUse"];
  if (!events.includes(options.event)) throw new CoordError("INVALID_INPUT", "Unsupported Coord hook event");
  let text = "Coord session is not registered. Use the Coord skill and register an approved task before substantive modification. Advisory reads and proposals remain available.";
  const startupGuidance = options.event === "SessionStart" ? `\n\n${options.run ? RUNTIME_IDEA_HANDOFF : IDEA_FILING_INSTRUCTIONS}` : "";
  let blocked = false;
  const input = record(options.input ?? {});
  const tool = options.harness === "antigravity" ? input.toolCall && record(input.toolCall).name : input.tool_name;
  const nativeMutation = typeof tool !== "string" || /^(Bash|apply_patch|Edit|Write|NotebookEdit|run_command|edit_file|write_to_file|replace_file_content|multi_replace_file_content)$/.test(tool);
  if (options.run) {
    try {
      const offer = await fetchCheckIn(options.run, DEFAULTS.updateBytes - Buffer.byteLength(startupGuidance));
      await recordOffer(options.run.client, options.run.identity, offer.messageIds);
      text = offer.text; blocked = offer.blocked;
    } catch (error) { const failure = backendFailure(error); text = `${failure.code}: ${failure.message}. Stop run-scoped edits and publication; read-only diagnostics remain available.`; blocked = true; }
  } else if (options.event === "PreToolUse") blocked = nativeMutation;
  text += startupGuidance;
  // Keep diagnostic and conflict-resolution tools usable while disputed edits are blocked.
  const deny = blocked && nativeMutation;
  if (options.harness !== "antigravity") return { hookSpecificOutput: { hookEventName: options.event, additionalContext: text, ...(options.event === "PreToolUse" && deny ? { permissionDecision: "deny", permissionDecisionReason: text } : {}) } };
  if (options.event === "PreToolUse") return { decision: deny ? "deny" : "allow", reason: text };
  return { injectSteps: [{ ephemeralMessage: text }] };
}

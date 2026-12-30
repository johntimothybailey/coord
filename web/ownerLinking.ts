import type { Value } from "convex/values";

type Args = Record<string, Value>;
type Row = Record<string, unknown>;
type Request = (name: string, args?: Args) => Promise<unknown>;
type Hooks = {
  read: Request; mutate: Request; refresh: () => Promise<void>; handoff: () => string | undefined;
  assertion: (options: unknown, signal: AbortSignal) => Promise<Args | null>;
  display: (value: unknown) => string;
};
const object = (value: unknown) => value as Row;
const rows = (value: unknown): Row[] => Array.isArray(value) ? value.filter(row => row && typeof row === "object") : [];

export function ownerLinkingPanel(hooks: Hooks) {
  const panel = document.getElementById("owner-linking")!;
  const body = document.getElementById("owner-linking-body")!;
  const status = document.getElementById("owner-linking-status")!;
  const reviewHost = document.getElementById("owner-linking-review")!;
  let version = 0, operation = 0, busy = false;
  let controller: AbortController | undefined;
  let reviewId: string | undefined, pendingReceipt: string | undefined, submissionId: string | undefined;
  const message = "Outcome unavailable. Refresh the exact request or check its receipt before retrying.";
  const invoke = (fn: (current: () => boolean) => Promise<void>) => {
    if (busy) return;
    busy = true;
    const token = version, turn = ++operation;
    const current = () => version === token && operation === turn;
    void fn(current).catch(() => { if (current()) status.textContent = message; }).finally(() => { if (current()) busy = false; });
  };
  const add = (host: HTMLElement, value: string, tag = "p") => {
    const node = document.createElement(tag);
    node.textContent = value;
    host.append(node);
    return node;
  };
  const button = (host: HTMLElement, label: string, action: () => void) => {
    const node = document.createElement("button");
    node.type = "button";
    node.className = "btn btn-secondary";
    node.textContent = label;
    node.onclick = action;
    host.append(node);
    return node;
  };
  const input = (host: HTMLElement, label: string, limit: number) => {
    const wrapper = document.createElement("label");
    wrapper.textContent = label;
    const field = document.createElement("input");
    field.type = "text";
    field.maxLength = limit;
    field.autocomplete = "off";
    wrapper.append(field);
    host.append(wrapper);
    return field;
  };
  const readback = (intentId: string) => hooks.read("ownerLinking:receipt", { intentId }).then(object);
  const renderReview = (answer: Row) => {
    const id = String(answer.intentId);
    reviewId = id;
    reviewHost.replaceChildren();
    if (answer.status === "control_required") {
      add(reviewHost, "Verify deployment control for this setup from your protected operator terminal. This setup reference grants no access.");
      add(reviewHost, hooks.display({ setupReference: id, account: answer.account, deployment: answer.deployment, project: answer.projectId }), "pre");
      button(reviewHost, "Review after verifying deployment control", () => invoke(async current => {
        const reviewed = object(await hooks.read("ownerLinking:review", { intentId: id }));
        if (current()) renderReview(reviewed);
      }));
    } else {
      const reviewed = object(answer.review);
      const shown = { ...reviewed };
      for (const name of ["expiresAt", "activationExpiresAt"]) {
        if (typeof shown[name] === "number") shown[name] = new Date(shown[name]).toISOString();
      }
      add(reviewHost, "Review the exact change", "h3");
      add(reviewHost, hooks.display(shown), "pre");
      button(reviewHost, "Confirm this exact change with a passkey", () => invoke(async current => {
        const options = await hooks.mutate("ownerLinking:beginProof", { intentId: id, digest: String(answer.digest) });
        if (!current()) return;
        controller = new AbortController();
        let assertion: Args | null;
        try { assertion = await hooks.assertion(options, controller.signal); }
        catch { assertion = null; }
        if (!current()) return;
        if (!assertion) {
          await hooks.mutate("ownerLinking:cancel", { intentId: id });
          if (current()) { reviewId = undefined; reviewHost.replaceChildren(); status.textContent = "Passkey prompt cancelled. Start a fresh review."; }
          return;
        }
        pendingReceipt = id;
        reviewId = undefined;
        reviewHost.replaceChildren();
        let result: Row;
        try { result = object(await hooks.mutate("ownerLinking:finish", { intentId: id, response: assertion })); }
        catch {
          if (current()) {
            status.textContent = "Approval outcome uncertain. Check the receipt before preparing a new review.";
            await hooks.refresh();
          }
          return;
        }
        if (!current()) return;
        pendingReceipt = undefined;
        if (result.status !== "committed") { status.textContent = "Passkey proof refused. No change was confirmed. Start a fresh review."; return; }
        status.textContent = typeof result.entryCode === "string"
          ? "Share this private request-only code with the intended teammate: " + result.entryCode
          : "Change confirmed. " + hooks.display({ action: result.action, generation: result.generation, linkId: result.linkId });
        await hooks.refresh();
      }));
    }
    button(reviewHost, "Close review", () => {
      if (reviewId !== id) return;
      operation++; busy = false;
      controller?.abort();
      reviewId = undefined;
      reviewHost.replaceChildren();
      invoke(async current => {
        const cancelled = object(await hooks.mutate("ownerLinking:cancel", { intentId: id }));
        if (current() && cancelled.status === "cancelled") status.textContent = "Review closed. The underlying request is unchanged.";
      });
    });
  };
  const prepare = (args: Args) => invoke(async current => {
    if (reviewId || pendingReceipt) { status.textContent = "Close the current review or check the pending receipt first."; return; }
    const answer = object(await hooks.mutate("ownerLinking:prepare", args));
    if (!current()) return;
    if (answer.status === "unavailable") { status.textContent = message; return; }
    renderReview(answer);
  });
  return {
    reset() {
      version++; busy = false; controller?.abort();
      reviewId = undefined; pendingReceipt = undefined; submissionId = undefined;
      panel.hidden = true; body.replaceChildren(); reviewHost.replaceChildren(); status.textContent = "";
    },
    async load() {
      const token = version;
      let data: Row;
      try { data = object(await hooks.read("ownerLinking:dashboard")); }
      catch (error) {
        if (token === version) { panel.hidden = true; body.replaceChildren(); }
        throw error;
      }
      if (token !== version) return [];
      body.replaceChildren();
      panel.hidden = false;
      const handoff = hooks.handoff();
      if (handoff) {
        const code = input(body, "Private project request code", 64);
        code.type = "password";
        code.oninput = () => { submissionId = undefined; };
        button(body, "Request read-only project access", () => invoke(async current => {
          submissionId ??= crypto.randomUUID();
          const result = object(await hooks.mutate("ownerLinking:requestAccess", { code: code.value.trim(), submissionId, handoffId: handoff }));
          if (!current()) return;
          code.value = "";
          status.textContent = result.status === "recorded" ? "Request recorded. This grants zero project access." : "Request entry is unavailable.";
          await hooks.refresh();
        }));
      }
      for (const request of rows(data.own)) {
        add(body, "My request: " + String(request.state));
        if (request.state === "pending") {
          add(body, "Confirmation reference: " + String(request.reference) + ". Share only this reference when the owner contacts you through your trusted channel.");
          button(body, "Withdraw this pending request", () => invoke(async current => {
            const result = object(await hooks.mutate("ownerLinking:withdraw", { requestId: String(request.requestId) }));
            if (current()) { status.textContent = "Request status: " + String(result.state); await hooks.refresh(); }
          }));
        }
      }
      if (data.owner) {
        const owner = object(data.owner), pilotId = String(owner.pilotId);
        add(body, "Owner actions for " + String(owner.projectId), "h3");
        if (owner.canIssue && handoff) button(body, "Connect my agent", () => prepare({ pilotId, action: "issueOwn", handoffId: handoff }));
        if (owner.canOpenEntry) button(body, "Create a private request code", () => prepare({ pilotId, action: "openEntry" }));
        for (const request of rows(owner.requests)) {
          add(body, "Request from " + String(request.account ?? "account") + " · " + String(request.accountReference));
          add(body, "Contact the intended teammate independently. Compare their exact reference with " + String(request.reference) + ".");
          const reference = input(body, "Reference reported by the intended teammate", 16);
          button(body, "Review matched request", () => prepare({ pilotId, action: "issueTeammate", requestId: String(request.requestId), reference: reference.value.trim() }));
          button(body, "Review denial", () => prepare({ pilotId, action: "deny", requestId: String(request.requestId) }));
        }
        for (const link of rows(owner.links)) {
          const generation = Number(link.generation);
          add(body, "Pilot generation " + generation + (link.revoked ? " · revoked" : " · " + String(link.linkId)));
          if (!link.revoked) button(body, "Review exact revocation", () => prepare({ pilotId, action: "revoke", linkId: String(link.linkId), generation }));
        }
        for (const receipt of rows(owner.recent)) {
          button(body, "Check " + String(receipt.action) + " receipt · " + new Date(Number(receipt.at)).toISOString(), () => invoke(async current => {
            const result = await readback(String(receipt.intentId));
            if (current()) status.textContent = hooks.display(result);
          }));
        }
      } else if (!handoff) {
        const pilot = input(body, "Approved first-owner setup target", 128);
        button(body, "Prepare first-owner setup", () => prepare({ pilotId: pilot.value.trim(), action: "appoint" }));
      }
      if (pendingReceipt) button(body, "Check exact receipt", () => invoke(async current => {
        const result = await readback(pendingReceipt!);
        if (!current()) return;
        status.textContent = result.status === "committed" ? hooks.display(result) : "Receipt status: " + String(result.status);
        if (result.status !== "pending") pendingReceipt = undefined;
        await hooks.refresh();
      }));
      button(body, "Refresh project access", () => invoke(async () => { await hooks.refresh(); }));
      return [...rows(data.own).map(row => row.link), ...rows(data.ownIssued)].filter((link): link is Row => !!link && typeof link === "object");
    },
  };
}

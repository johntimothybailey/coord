import type { Value } from "convex/values";

type Args = Record<string, Value>;
type Row = Record<string, unknown>;
export type PilotLink = {
  linkId: string; backendId: string; projectId: string; sourceCredentialId: string; generation: number;
  activationExpiresAt: number; expiresAt: number; scopes: string[]; active: boolean; selectable: boolean; revoked: boolean;
};
export function pilotLink(value: unknown): value is PilotLink {
  if (!value || typeof value !== "object") return false;
  const link = object(value);
  return [link.linkId, link.backendId, link.projectId, link.sourceCredentialId].every(id => typeof id === "string" && id.length > 0) &&
    Number.isSafeInteger(link.generation) && Number.isFinite(link.activationExpiresAt) && Number.isFinite(link.expiresAt) &&
    Array.isArray(link.scopes) && link.scopes.length === 1 && link.scopes[0] === "coord:read" &&
    [link.active, link.selectable, link.revoked].every(flag => typeof flag === "boolean");
}
type Request = (name: string, args?: Args) => Promise<unknown>;
type Hooks = {
  read: Request; mutate: Request; refresh: () => Promise<void>; handoff: () => string | undefined;
  assertion: (options: unknown, signal: AbortSignal) => Promise<Args | null>;
  display: (value: unknown) => string;
};
const object = (value: unknown) => value as Row;
const rows = (value: unknown): Row[] => Array.isArray(value) ? value.filter(row => row && typeof row === "object") : [];
const receiptKey = "coord-connect-owner-receipt";

export function ownerLinkingPanel(hooks: Hooks) {
  const panel = document.getElementById("owner-linking")!;
  const body = document.getElementById("owner-linking-body")!;
  const status = document.getElementById("owner-linking-status")!;
  const reviewHost = document.getElementById("owner-linking-review")!;
  let version = 0, operation = 0, busy = false;
  let controller: AbortController | undefined;
  let reviewId: string | undefined, pendingReceipt: string | undefined, submissionId: string | undefined;
  let savedReceipt = sessionStorage.getItem(receiptKey) ?? undefined;
  let pending: Row[] = [], recoveryUnavailable = false;
  const saveReceipt = (id?: string) => {
    savedReceipt = id;
    if (id) sessionStorage.setItem(receiptKey, id);
    else sessionStorage.removeItem(receiptKey);
  };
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
  const reconcile = async (id: string, current: () => boolean, cancel = false) => {
    if (cancel) await hooks.mutate("ownerLinking:cancel", { intentId: id });
    const result = await readback(id);
    if (!current()) return;
    status.textContent = result.status === "committed" ? "Recorded change: " + hooks.display(result)
      : result.status === "pending" ? "This review is still pending. Cancel it before preparing a new review."
      : result.status === "unavailable" ? "No review you can resume or receipt is available here. Check current access before preparing a new review."
      : "Review " + String(result.status) + ". Start a fresh review if needed.";
    if (result.status !== "pending") {
      if (pendingReceipt === id) pendingReceipt = undefined;
      if (savedReceipt === id) saveReceipt();
    }
    await hooks.refresh();
  };
  const pendingControls = (id: string, canCancel: boolean) => {
    button(body, "Check exact receipt", () => invoke(async current => {
      await reconcile(id, current);
    }));
    if (canCancel) button(body, "Cancel unfinished review", () => invoke(current => reconcile(id, current, true)));
  };
  const retainPending = (id: string) => {
    pendingReceipt = id;
    reviewId = undefined;
    reviewHost.replaceChildren();
    pendingControls(id, true);
  };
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
        let options: unknown;
        try { options = await hooks.mutate("ownerLinking:beginProof", { intentId: id, digest: String(answer.digest) }); }
        catch {
          if (current()) {
            retainPending(id);
            status.textContent = "The passkey prompt could not start. Check or cancel this review before trying again.";
            await hooks.refresh();
          }
          return;
        }
        if (!current()) return;
        controller = new AbortController();
        let assertion: Args | null;
        try { assertion = await hooks.assertion(options, controller.signal); }
        catch { assertion = null; }
        if (!current()) return;
        if (!assertion) {
          retainPending(id);
          await reconcile(id, current, true);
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
        saveReceipt();
        if (result.status !== "committed") { status.textContent = "Review " + String(result.status) + ". Start a fresh review if needed."; await hooks.refresh(); return; }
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
      retainPending(id);
      invoke(current => reconcile(id, current, true));
    });
  };
  const prepare = (args: Args) => invoke(async current => {
    if (reviewId || pendingReceipt || pending.length || savedReceipt || recoveryUnavailable) {
      status.textContent = "Close the current review or check project access for a pending decision or receipt first.";
      return;
    }
    let answer: Row;
    try { answer = object(await hooks.mutate("ownerLinking:prepare", args)); }
    catch {
      if (current()) {
        recoveryUnavailable = true;
        status.textContent = "Review preparation could not be confirmed. Check for an unfinished decision before trying again.";
        await hooks.refresh();
      }
      return;
    }
    if (!current()) return;
    if (answer.status === "unavailable") { status.textContent = message; return; }
    saveReceipt(String(answer.intentId));
    renderReview(answer);
  });
  return {
    reset(signedOut = false) {
      version++; busy = false; controller?.abort();
      reviewId = undefined; pendingReceipt = undefined; submissionId = undefined;
      pending = [];
      if (signedOut) saveReceipt();
      panel.hidden = true; body.replaceChildren(); reviewHost.replaceChildren(); status.textContent = "";
    },
    async load() {
      const token = version;
      let data: Row;
      try { data = object(await hooks.read("ownerLinking:dashboard")); }
      catch (error) {
        if (token === version) {
          recoveryUnavailable = true;
          body.replaceChildren();
          panel.hidden = savedReceipt === undefined;
          if (savedReceipt && !reviewId) pendingControls(savedReceipt, false);
        }
        throw error;
      }
      if (token !== version) return;
      recoveryUnavailable = false;
      pending = rows(data.pending);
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
        const inventory = add(body, "", "div");
        const seen = new Set<string>();
        const renderLinks = (data: Row) => {
          for (const link of rows(data.links)) {
            const linkId = String(link.linkId), generation = Number(link.generation);
            if (seen.has(linkId)) continue;
            seen.add(linkId);
            add(inventory, "Pilot generation " + generation + (link.revoked ? " · revoked" : " · " + linkId));
            if (!link.revoked) button(inventory, "Review exact revocation", () => prepare({ pilotId, action: "revoke", linkId, generation }));
          }
          const cursor = data.nextCursor;
          if (typeof cursor !== "string") return;
          const more = button(inventory, "Show more pilot links", () => invoke(async current => {
            const next = object(await hooks.read("ownerLinking:issuedLinkPage", { pilotId, cursor }));
            if (!current() || !inventory.isConnected) return;
            more.remove();
            renderLinks(next);
          }));
        };
        renderLinks(owner);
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
      for (const row of pending) {
        const id = String(row.intentId);
        if (id === reviewId) continue;
        add(body, "Unfinished owner decision · " + String(row.action));
        if (row.proofStarted) add(body, "Check the exact receipt. If the review is still pending and the prompt is gone, cancel it and start a fresh review.");
        if (!row.proofStarted && !pendingReceipt && (!savedReceipt || savedReceipt === id)) button(body, "Resume exact review", () => invoke(async current => {
          if (reviewId || (savedReceipt && savedReceipt !== id)) return;
          const answer = row.setup ? { ...object(row.setup), status: "control_required", intentId: id }
            : object(await hooks.read("ownerLinking:review", { intentId: id }));
          if (current()) { saveReceipt(id); renderReview(answer); }
        }));
        pendingControls(id, true);
      }
      const unresolved = pendingReceipt ?? savedReceipt;
      if (unresolved && unresolved !== reviewId && !pending.some(row => row.intentId === unresolved)) pendingControls(unresolved, !!pendingReceipt);
      button(body, "Refresh project access", () => invoke(async () => { await hooks.refresh(); }));
      const links = [...rows(data.own).map(row => row.link), ...rows(data.ownIssued)].filter(pilotLink);
      if (handoff) for (const link of links.filter(row => row.revoked)) {
        button(body, "Record this fresh handoff for cleanup · " + link.projectId + " · generation " + link.generation, () => invoke(async current => {
          await hooks.mutate("ownerLinking:recordFreshCleanupHandoff", { handoffId: handoff, linkId: link.linkId, generation: link.generation });
          if (current()) status.textContent = "Fresh handoff recorded for operator cleanup. Cutoff is not yet confirmed.";
        }));
      }
    },
  };
}

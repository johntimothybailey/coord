# Connect a human account and an agent

Connect starts in the host conversation and uses a protected browser for login and exact project consent. Login passkeys identify an application user; they are separate from the existing rule-approval passkeys. Login, OAuth consent and project consent never grant human approval authority or qualify a host for task execution.

This runbook describes executable software entry points. Before live validation, explicitly select and authorize a deployment, then prepare its exact HTTPS `/connect` and `/mcp` URLs, nonsecret plans and expanded host commands. Confirm component deployment and a supported browser/authenticator before beginning. A fixture result is not a live account, authenticator, deployment or host qualification.

## Build and screen rehearsal

From a fresh checkout:

```sh
npm ci
npm run build
node --test dist/tests/connect-ui.test.js
node dist/tests/connect-ui.preview.js
```

Build explicitly resolves the already-installed, lockfile-pinned esbuild dependency of Convex; it installs nothing. The generated `convex/connectAssets.generated.ts` and `web/THIRD_PARTY_NOTICES.txt` are tracked. Build regenerates both before TypeScript compilation. Build **before** any separately authorized Convex deployment; deploying stale generated assets is not a supported workflow. The deployed page serves the bundled dependencies' notices at `/connect/third-party-notices.txt`, and its own tab icon at `/connect/favicon.svg`.

The last command prints one loopback-only URL per rehearsal. Open the first of them. Every screen bears **FIXTURE ONLY**. Enter a synthetic username, choose **Continue with passkey**, verify the explicit new-account confirmation, then choose **Create account with passkey**. This preview replaces both the authenticator and RPCs; it cannot sign in to a real service. Once signed in, that first rehearsal opens on **2. Activate project link**, promoted above **4. Bind project** because the fixture link is pending and nothing is selectable yet. Choose **Activate this project link**; the page advances by itself to **4. Bind project**, which reads the exact connection for you, so choose **Authorize this exact project connection**. Expect **Project authorized — awaiting your host**, never **Connected**. Alternatively choose **Cancel pending connection** and expect the terminal cancelled state.

The remaining printed URLs rehearse the other screens: the OAuth step with its hero, unverified-label pill and restated decision, a disconnect of the connection bound to the handoff open in that same tab, a refused automatic review that withholds Authorize and offers **Retry review**, an account with no selectable project link, two pending generations whose project link listing therefore stays expanded, and the three separate post-disconnect messages. They are fixture-only switches and establish no behaviour of a deployment. Stop the fixture server with Ctrl-C. Do not enter real credentials in it.

## Prepare one authorized test target

The agent prepares nonsecret files and commands; the human approves the target and performs protected interactions. The target sheet must identify the deployment name, backend/project IDs, existing source agent credential ID, exact site/backend origins, selected host, the chosen Connect workflow and its permission selection, activation deadline and link expiry. It must also identify a disposable workspace and any preexisting registration/configuration that must be preserved.

The backend requires its real `CONVEX_SITE_URL` and `CONVEX_CLOUD_URL`. The Connect page reads those server-derived exact HTTPS origins through `/connect/config`; browser arguments cannot choose a different backend. The Auth2 relying party is the exact site hostname. The OAuth consent URL is that site's `/connect`. No external logo, script CDN or private Auth2 browser helper is used: the masthead mark is inline first-party SVG and the tab icon is served from this deployment's own `/connect/favicon.svg`. `/connect` is sent under `default-src 'none'` with `script-src 'self'`, `style-src 'self'`, `img-src 'self'` (which exists only so the browser may fetch that same-origin icon), `connect-src 'self'` plus the backend origin, `frame-ancestors 'none'`, `base-uri 'none'` and `form-action 'self'`; no `data:` URL, inline allowance or external origin is permitted.

If the target already has an authorized test project/source agent, the sheet names that exact existing tuple. Otherwise the maintainer prepares `connect-validation/bootstrap-plan.json` for a **new disposable workspace and backend** using the existing setup plan schema. In the human's external operator terminal, from this checkout:

```sh
node dist/src/cli.js setup inspect connect-validation/bootstrap-plan.json
node dist/src/cli.js setup bootstrap connect-validation/bootstrap-plan.json "$(pwd)/connect-validation/new-test-operator.vault"
```

Inspect the canonical workspace/remote and exact plan digest. Confirm only the displayed `bootstrap <digest>` phrase for the selected disposable target; enter a new vault passphrase only in that protected terminal. Expect `bootstrap: "confirmed"`, the exact backend/project IDs, and a warning that host qualification remains blocked. Do not replace an existing workspace registry, plan or vault. `setup connect` is unnecessary merely to test browser/OAuth reads; use it only if the separately reviewed setup plan calls for a local legacy association. The agent never opens the vault or receives its passphrase.

The selected Convex owner account must have access to this deployment. The human can inspect it with `node node_modules/convex/bin/main.js login status`; if needed, run `node node_modules/convex/bin/main.js login` in the separate protected terminal and complete its browser interaction. Do not paste login links, codes or account credentials into chat. Missing target authorization, owner access, disposable plan or source credential is **BLOCKED**, not a request to seed dashboard rows or invent qualification records.

## 1. Create or sign in to the browser account

**Entry:** the maintainer supplies the selected site's exact `/connect` URL. Open it in a secure browser with your authenticator; a host webview without WebAuthn can open the same exact link in the system browser.

1. Verify the displayed deployment origin. Enter the intended username and choose **Continue with passkey**.
2. A username that already has an account signs in from that one click: the same click fetches the challenge and opens the browser's user-verifying authenticator prompt. Complete it; the agent cannot perform this step. There is no second button to press. If that prompt is dismissed, or the browser refuses it because its activation window expired while the challenge was being fetched, no session is started and the card says so: the button becomes **Sign in with passkey** and choosing it reopens the prompt from the challenge already held, with no further wait.
3. A username the server reports as new pauses instead, on a visibly different screen: the card heading becomes **Create a new account**, an amber **New username** badge appears beside the step heading, the button is renamed **Create account with passkey**, and the card explicitly says the new account will have no project authority. Check for typos, then choose that button and complete the authenticator prompt. Editing the username clears whatever was held for the previous one and returns the card to **Continue with passkey**, so a corrected name is always asked about afresh.
4. Expect the signed-in account pill in the header; open it to read the exact public **Application user ID**. Record that public ID for the nonsecret linking plan; **Copy ID** in that account menu copies exactly that displayed public identifier, and says so if the browser refuses clipboard access; before any link exists the same control is also offered inline under **2. Project links**. Do not copy session tokens, browser storage or credential responses. Each username has its own Application user ID, so a link installed for one username is invisible to another. A brand-new user has no project access until linked.

**Cancel/retry:** dismiss the authenticator or choose **Cancel passkey prompt**. No local session or project permission is confirmed. If a finish request was already sent, it may have completed; sign in again with the same username to inspect the account. A late result cannot restore a locally cancelled/sign-out session. Unsupported browsers say no sign-in is available; they do not silently switch authentication methods.

## 2. Install and activate the exact owner link

The agent prepares one nonsecret link plan with the browser's exact public user ID. Its generation, source/backend/project, scopes and dates must be supplied by the target sheet. The preparation command has this actual shape; the maintainer supplies its expanded values, not placeholders for the human to guess:

```text
node dist/src/cli.js connect plan --deployment <selected-name> --backend <id> --project <id> --user <browser-public-user-id> --source <existing-agent-id> --generation <integer> --scopes <comma-separated-including-coord:read> --activation-expires-at <ISO-8601> --expires-at <ISO-8601> --out <new-absolute-plan.json>
```

Preparation writes a new random link ID once and reports a plan digest; it installs no authority. The supplied file is `connect-validation/link-plan.json`. In the human's external protected terminal:

```sh
node dist/src/cli.js connect inspect-plan connect-validation/link-plan.json
node dist/src/cli.js connect inspect-owner connect-validation/link-plan.json
node dist/src/cli.js connect link connect-validation/link-plan.json
```

`inspect-owner` makes a protected read-only owner call and prints the current source credential, its expiry, project and prior generations, plus the exact next generation. The link's expiry cannot exceed the existing source credential's lifetime; its activation deadline must also be in the future and no later than the link expiry. For a new disposable backend with no previous links, generation 1 is the first candidate. If inspection shows a different next generation or a shorter source lifetime, preserve the old plan and explicitly prepare a new plan with reviewed values; never automatically increment or extend it.

Independently compare the browser's **Application user ID** with the displayed plan. Check deployment, project, source, scopes, generation, dates and canonical digest. The command reads current source/project/generation state before the exact confirmation. A newer generation can revoke prior links and descendants for that user/backend; confirm only the intended replacement. It uses the official authenticated owner CLI and never reads an approval vault.

**Expected receipt:** `state: "link_installed"` with the exact plan digest, link ID, generation, user/backend/project and active state. A lost reply is reconciled against this exact tuple. On an unconfirmed outcome preserve the same plan and retry after checking owner access; do not create a replacement ID or claim rollback.

Return to `/connect`, choose **Refresh** in the account menu, and inspect **2. Project links**. Read the project/source, explained operations and UTC activation/access deadlines; expand **Exact record selectors and limits** to compare the public link ID and generation with the owner receipt. Choose **Activate this project link** for the exact pending generation. That control is a primary button on the card itself, never a text link, and it reports its own outcome in that same card: while the request is in flight the card says so, and a refused or unreachable activation is stated there — beside the button that was pressed — saying the generation is still pending, that no project permission is confirmed, that a submitted request may still have completed, and to choose **Refresh** before retrying. The one exception is an activation that succeeded and whose follow-up read then failed: the listing has already been replaced by the reloaded record, so that outcome is stated in the status line at the top of the page rather than on a card that no longer exists. Nothing about this action is ever left unreported. A pending generation is an action, so the page never leaves it collapsed: with nothing selectable, **2. Activate project link** is promoted into its own focus card above **4. Bind project** with that button already on screen, and with two or more pending generations — which one card cannot name — the **2. Project links** listing is expanded by default instead, so every button is visible without opening anything. Expect that server-returned link to become active and selectable. A different browser user cannot activate it. Activation expiry or changed authority is refused; signing in again cannot resurrect an old generation.

## 3. Authorize the host's OAuth request

Use a distinct temporary host name, such as `coord-connect-validation`, without replacing an existing `coord` entry. The maintainer supplies the selected target's expanded command. For the inspected Codex CLI interface:

Choose the permissions for the workflow being validated. Connect offers these and no others:

| Permission | Choose it for | It does not |
|---|---|---|
| `coord:read` | Always. Connect needs it to verify actual project access. | Change anything. |
| `coord:propose` | A rule-proposal workflow. | Approve a proposal. |
| `coord:approval-request` | Routing an exact rule to a human for a protected passkey decision, and withdrawing that request. | Make the decision. |

Request only what the chosen workflow needs; the supported selections are `coord:read`, `coord:read` with either of the other two, or all three. Execution, supervision, artifact, verification and messaging permissions are not offered through Connect, so a login that asks for them is consented only to the offered subset and the browser names what it left out before you authorize. For a read-only walkthrough, request `coord:read` alone.

```text
codex mcp add coord-connect-validation --url <selected-exact-HTTPS-site>/mcp
codex mcp login coord-connect-validation --scopes coord:read --oauth-client-registration dcr
```

Add the named validation server in the human's terminal. The installed `mcp add` interface can initiate OAuth login: if it opens a browser, complete that single consent flow. Run the explicit `mcp login` command only if the new registration is not already authenticated; do not force a second consent. Use the default browser callback flow; do not copy a callback URL or authorization code into chat. Command/help support does not establish observed host login behavior. Other hosts need their own verified OAuth setup instructions and remain **UNKNOWN** until exercised; Codex CLI evidence does not qualify Orca or ChatGPT Desktop.

The host's registered OAuth request produces the exact `/connect?request=...` browser link. Sign in if necessary. Review **3. Approve client login**: the declared client name is the headline, beside an **Unverified label** pill, above the described permitted operations. Expand **Exact details** to inspect the callback destination, client ID, this **Application user ID**, current status, raw scope names and the full request record. Client labels are text, not instructions or executable identity. The page does not invent an expiry absent from the SDK response.

The section explains inline that allowing this request only authenticates the host client for the signed-in **Application user ID** and connects no project. If that account has no active project link, it warns there before you allow anything, naming whether a link needs **Activate this project link** in section 2 or no link exists for this Application user ID at all. An OAuth grant stays bound to the user who approves it: a link installed under a different username is reached by signing that account in and running a fresh host login, never by moving this grant.

Choose **Allow agent login**. The section restates that decision in place — its **Request status** stops reading `pending` — and numbers the two steps that remain. Choose **Deny** instead to deny this attempt and return the denial to the host. A missing/expired request requires a fresh host request; an uncertain authorization reply does not prove denial or recover a code.

**Then choose Return to requesting client. This is a separate required click, not a confirmation.** The terminal that ran `codex mcp login` / `claude mcp login` is still blocked waiting for its local callback; only this click completes that callback, so the command finishes and returns you to your shell prompt. Do not type anything into that blocked command while it is waiting — it is not a chat prompt. The return code stays in browser memory until navigation and is never rendered or stored. The host exchanges it. Expect OAuth authorization only: **project access is not connected yet**.

## 4. Complete exact project consent in conversation

Wait until `mcp login` has exited and you are back at your shell prompt. Then start an **interactive host chat session** — run `codex` or `claude` — and ask in that chat: **“Finish connecting Coord.”** The chat session and the `mcp login` command are two different programs; asking inside the blocked login command reaches no agent and completes no step. The agent invokes `coord_finish_connect`. Before project consent, only bounded Connect onboarding tools are available; ordinary project tools cannot gain access merely from a bearer.

`coord_finish_connect`, `coord_connect_status` and `coord_cancel_connect` each report the exact **Application user ID** this host grant belongs to, that user's `linkStatus`, and a `next` step naming the exact browser clicks and the exact follow-up question. Ask the host to relay those values verbatim. A link installed for a different username is reported here as no selectable link for this grant, which is the fastest way to catch a multi-account mismatch. A link that does exist for this exact user but cannot be used is reported as its own exact reason instead, so a lifecycle problem is never mistaken for a missing link or a wrong account.

| `linkStatus` | Meaning | What `next` asks for |
| --- | --- | --- |
| `active_link_ready` | An active, selectable link exists for that Application user ID. | Open the handoff URL and complete section 4. |
| `pending_link_needs_activation` | A selectable link exists but is not active. | Choose **Activate this project link** in section 2 first. |
| `link_revoked` | The newest recorded link for that user is revoked — either a newer generation's install replaced it, or it was revoked deliberately. | Have the owner install and activate a new generation for this exact ID. A revoked generation never becomes selectable again. |
| `link_expired` | The newest recorded link for that user is past its recorded link access deadline, which `next` names as an exact UTC timestamp. | Have the owner install and activate a new generation for this exact ID. |
| `link_activation_expired` | The newest recorded link for that user was never activated and its recorded activation deadline, which `next` names as an exact UTC timestamp, has passed. | Have the owner install and activate a new generation for this exact ID. **Activate this project link** can no longer help. |
| `link_source_unavailable` | The newest recorded link for that user exists, but the agent access source credential it depends on was revoked, lapsed, expired, or no longer matches the link. | The owner must restore that source credential first, then install and activate a new generation for this exact ID. |
| `link_authority_unavailable` | The newest recorded link for that user exists, but its current authority is unavailable for a reason this check cannot name exactly. | Ask the deployment owner to inspect that exact generation. |
| `no_selectable_link` | That user has **no** recorded link at all within the bounded window. | Install and activate a link plan for this exact ID, or run a fresh host login as the account that owns the link. |
| `no_selectable_link_in_recent_history` | None of the newest one hundred recorded links is selectable **and** older links exist that this check did not read. | Open the Connect page and choose **Show more project links** in section 2 to read the older pages before concluding anything. |

The five reason states above all mean the link **is** recorded against this exact Application user ID. They are lifecycle facts, not an account mismatch, so `next` names the reason, the recorded server deadline where one explains it, and the owner remedy, and deliberately never suggests signing in as a different account. Only `no_selectable_link` and the unread-tail sentinel keep that suggestion, because a read absence is the one case where a different username is a genuine candidate explanation. Section 2 of the Connect page carries the same reason as each link card's badge and explanation, and separates the stored `active` activation record from **In force now**, the verdict that the link is live.

This check reads only the newest one hundred recorded links, the same bounded set `connect:identity` exposes. Beyond that bound it reports an unread tail rather than an absence: `connect:linkPage` still paginates to an older active link, and project consent still accepts it by exact link ID, so a host must never claim a link is missing on the strength of that bound alone.

The tool supplies a fresh protected `/connect?handoff=...` URL for the authenticated grant. Open that exact URL and sign in as the same user. **4. Bind project** reads the exact connection itself: it calls the read-only review for the selected active link as soon as the handoff loads, and again whenever **Authorized project** changes. If this account's link is still pending, that is reported as **Waiting on step 2 activation** and **2. Activate project link** is promoted above this card with the one unblocking button on it; choosing **Activate this project link** there refreshes the account and advances straight back here with the new link already reviewed and **Authorize this exact project connection** offered, with nothing further to find. **Cancel pending connection** stays exactly where it was in this card throughout. With a single active link that selector is not rendered at all and the link is named in the headline and one meta strip. Read the project/backend/source, described permitted operations and the approximate deadline; the relative time is only a browser-clock estimate. Expand **Exact details & digest** to check the server-derived immutable grant/user/client/resource, link generation, raw effective scopes, original grant time, absolute UTC ceiling and displayed digest. No UI field lets the model replace the tuple. **Authorize this exact project connection** appears only once that server-derived digest is populated for the exact selected link and generation; if the review is refused, the card says so, withholds Authorize and offers **Retry review**. Choose **Authorize this exact project connection** only after reviewing the displayed tuple.

Expect **Project authorized — awaiting your host**, and an inline instruction saying it is not connected yet. Return to that interactive host chat session and ask **“Finish connecting Coord again, then show its current project status.”** The retry binds the existing exact consent, executes a real project status read, and reports **connected**, which the card states differently. Choose **Refresh** in the account menu to read the same distinction. OAuth consent or a displayed handoff alone is not connected evidence.

**The project tools take no identity arguments.** Once a grant is bound and the host has restarted its session, each project tool — `coord_status`, `coord_project_rules`, `coord_review_memories`, `coord_review_memory`, `coord_propose_rule`, `coord_request_rule_approval`, `coord_approval_request` and `coord_cancel_approval_request` — acts on the project that grant is already connected to. The server supplies the backend and project from the verified connection itself, so `coord_status` is called with no arguments at all. Do not ask the host or the user for a backend ID or project ID, and do not accept a guess: those IDs are not discoverable from any host-visible surface, and a placeholder is not a neutral value. The first-party wire handshake — the protocol version, client version and capability names such as `run-grants-v1` — is supplied internally and is deliberately absent from these tool schemas. Those capability names are wire-compatibility markers, never permissions; authority is only ever the connection's OAuth scopes, checked per operation inside the domain transaction. A host asked to declare them reasonably reads the request as a permission escalation, which is why it is never asked.

**`requestId` is optional too, and that changes what a retry means.** When a host supplies no `requestId`, the server generates a fresh UUID, so each call is its own request. For the reads that is immaterial. For the two writes it is not: retrying `coord_propose_rule` without a `requestId` is refused as `Memory identity already used` rather than replaying the first result, and retrying `coord_request_rule_approval` without one asks the human for a **second** passkey decision on the same rule instead of returning the first request. Both tools therefore advertise `idempotentHint: false`, so a host should not auto-retry them. A host that wants an idempotent retry supplies its own `requestId` and repeats the identical payload; the existing replay record then returns the first result unchanged, and a differing payload under the same `requestId` is refused as `IDEMPOTENCY_CONFLICT`. After an uncertain reply, prefer reading the returned request back with `coord_approval_request` over retrying. `coord_cancel_approval_request` keeps `idempotentHint: true`: cancelling only patches a request that is not already cancelled, so repeating it under any `requestId` leaves the record and the returned state unchanged.

Naming a target explicitly is still honoured, and still fails closed. A `backendId` or `projectId` passed through is forwarded exactly as given rather than replaced, so a wrong target is refused instead of being silently redirected at the bound project. That refusal names this connection's own bound backend and project and states that the connection remains bound — the caller is already the verified bearer of exactly that connection, so nothing foreign is disclosed. It is a target mismatch, never a missing binding: it must never be relayed as a reason to re-authorize, re-run the host login or repeat the browser consent flow. An unbound grant is unaffected by any of this; it is never offered a project tool in the first place.

**Cancel:** **Cancel pending connection** or chat `coord_cancel_connect` abandons only this pending attempt. It does not disconnect an established connection. A cancelled or timed-out attempt and its browser link are dead for good, but ending it ends nothing else: ask the host **“Finish connecting Coord.”** again and it opens a **new** attempt on the same host login, with a new handoff ID and a new browser link, which again needs full browser sign-in and exact-project consent. One grant allows a fixed ten attempts; past that, and for every other terminal ending — the grant's own twenty-four-hour cap elapsed, the grant already bound, its connection disconnected — `next` says to run a fresh host login instead. Closing the page sends no cancellation. Read `coord_connect_status` after a lost response. The handoff's bounded lifetime never extends the original connection cap.

## 5. Check refusal, uncertainty and cleanup

| Human/agent action | Expected observable result |
| --- | --- |
| Open a handoff while signed in as a different user | Unavailable/refused; no foreign project tuple or access. |
| Review a project link belonging to another user/backend or an obsolete generation | Refused; no replacement or implicit activation. |
| Connect with only `coord:read`, then request a proposal/mutation in chat | Missing tool, insufficient scope or backend refusal; no mutation. |
| Ask for status of a project other than the bound one, naming it explicitly | Refused as a target mismatch naming this connection's own bound backend and project, and stating the connection is still bound. No read is redirected at the bound project and nothing is written. Never treat it as a reason to re-authorize. |
| Register a host asking for an execution, supervision, artifact, verification or messaging permission | Connect does not offer it. The review lists it under the permissions it is leaving out, and the connection receives only the offered subset. |
| Ask the owner for a link selecting a permission outside the Connect offer | The plan is refused with the supported selections named, and no file or authority is written. |
| Ask an agent to withdraw an approval request another person made through the same source agent | Refused. Only the person who asked, or a project human, can withdraw it. |
| Cancel a pending attempt, then retry its old link | Cancelled terminal state; no new consent on that selector. |
| Cancel a pending attempt, then ask the host to finish connecting again | A new pending attempt with a different handoff ID and browser link, after a fresh exact-project consent. The cancelled one stays cancelled. |
| Open an expired attempt | Expired/unavailable; ask the host to finish connecting again for a new attempt. Never change clocks to fake qualification. |
| Cancel and restart until the allowance is spent | The tenth restart is refused: one grant allows ten attempts in total, so the first attempt plus nine restarts exhausts it and `next` then names a fresh host login. |
| Lose a reply after authorize/complete/link | **Outcome uncertain**; refresh/read status for that exact ID before retrying. No rollback claim. |
| Choose **Disconnect this exact connection**, then ask for project status in chat | Selected connection is revoked; the next protected operation is refused. |
| Disconnect the connection bound to the handoff open in that same browser tab | Section 4 stops claiming a state for it and says that handoff's connection is no longer active; it never keeps reading **Connected**. The confirmed disconnect and the other listings are unaffected. |
| Choose **Sign out** in the account menu | Browser session is cleared locally; this is separate from disconnecting agent grants. Server sign-out can be uncertain after a network failure. |
| Refresh the host bearer during ordinary use | Existing immutable consent/cap remains; refresh grants no new project or scope. |
| Request approval of a rule | Existing separate protected approval ceremony remains mandatory. Connect login/consent cannot approve it. |

## 6. Listing scale, pagination and expiry exclusion

Project links and connections are listed per signed-in user as independently paginated sections. Neither section's volume nor failure can disable the other, so **Disconnect** stays reachable even when the link listing cannot be read.

While a workflow card is open, both listings sit behind one explicit control that names the action and its result — **Show links (n) & connections (n)**, becoming **Hide links (n) & connections (n)** once open, with a chevron and an accurate `aria-expanded` — rather than reading as a status caption. A section whose page read failed reports `unavailable` there instead of a count it never read, and opens itself so its reload control is on screen. With no workflow open the same two listings become tabs and that control is not rendered at all.

Listing order follows each index, and the two sections differ. Connections are **newest first within your account**. Project links are ordered by the user-and-backend index, so they appear in **backend groups**, and only within one backend are they newest first. A link on a different backend can therefore sit several pages away regardless of when it was installed. Nothing in Coord guarantees that an account uses a single backend, so do not assume a globally newest-first link order; identify a link by its exact generation and backend from the expandable record details rather than by its position in the list. Each page holds five records by default; the page size is bounded by the server and a value outside its range is refused rather than clamped. The paginated query carries no time value in its index range, so a page boundary crossed after a record expires cannot invalidate the listing.

Because connections are newest first, the connection records that appear on later pages are the **oldest** ones. A browser tab opened before a deployment keeps its old JavaScript and reads a single bounded first page of up to one hundred records with no pagination controls; it degrades to that page rather than failing, and reloading the tab restores the paginated controls. Any listing refusal clears only its own section and offers a reload that re-reads page one, so a cursor whose listing is no longer trusted is never reused.

Expiry and revocation are classified for display only. A listed record is never evidence of current authority: every protected operation rechecks the exact current grant, link, membership, source and cap at fresh server time.

**Pagination walkthrough (human-executable).** With the host registered and one active project link:

1. Repeat the section 3 and section 4 sequence until **six** separate connections exist for the same browser account. Each host OAuth login produces its own grant and its own connection; do not reuse a single grant.
2. Open `/connect` and sign in. Expect **Existing project connections** to list exactly five records and show a **Show more connections** control.
3. Choose **Show more connections**. Expect the sixth and oldest record to be appended below the first five, the control to disappear, and no record to be duplicated or replaced.
4. Expand **Exact record selectors and limits** on that second-page record and record its exact connection ID as a nonsecret receipt. No owner-side command reports connection IDs, so this browser record is the authoritative selector; you will compare it again in step 6 to prove the same record was retained.
5. Choose **Disconnect this exact connection** on that second-page record. Expect a status line confirming the connection is revoked, that its record is retained as a revoked tombstone and was not deleted, and that the listing has restarted at page one. Expect the five newest records to be listed again with the revoked one no longer among them.
6. Choose **Show more connections** again and locate that same record. Expect it to be present as a revoked record with no Disconnect control, proving the tombstone was retained rather than deleted. Expand **Exact record selectors and limits** and confirm the connection ID matches the one you recorded in step 4.
7. In chat, ask the host bound to the disconnected grant for project status. Expect refusal. Ask a host bound to one of the remaining connections. Expect a normal status read.
8. Choose **Refresh**. Expect both listings to restart from the first page with no stale cursor reused and no partially rendered list.

**Expired access and credential cleanup, without a clock change (human-executable).** This needs a separately owner-approved short-lived test link; it does not require waiting twenty-four hours and must never be done by changing a clock.

Coord's absolute deadline is an **application** cap, not revocation of the OAuth grant. When it passes, Coord refuses the connection, but the authorization server may still hold the host's grant and refresh credentials, because the installed component's refresh logic does not enforce Coord's cap. Disconnect therefore stays available on any record that has not been revoked, and it is the only way to remove that remaining grant.

1. Prepare and install a link whose `--expires-at` is only a few minutes ahead, following section 2. The connection cap is the lesser of the grant's original twenty-four hours and that link's expiry.
2. Complete a connection against it and confirm a normal project status read in chat.
3. Wait for the link expiry to pass, then choose **Refresh**. Expect that connection to be shown as **Coord access expired**, stating that Coord already refuses it while the host's OAuth grant and refresh credentials may still exist at the authorization server. Expect **Disconnect this exact connection** to still be offered, because that grant is what remains to clean up.
4. Ask the host for project status. Expect refusal. Expect no listing, refresh or reconnect attempt to extend the original cap.
5. Choose **Disconnect this exact connection** on that expired record. Expect revocation to be confirmed, the record to become a revoked tombstone rather than disappear, and the component OAuth grant to be removed. Expect no access to be revived and no deadline to move: a disconnect after expiry is credential cleanup, never a restoration.
6. Ask the host for project status again. Expect refusal, for the same reason as before and now also because the grant is gone.

**Who asked is recorded, per person (human-executable).** With two separate signed-in people connected to the same project through the same source agent:

1. As the first person, ask in chat for approval of an exact proposed rule. Expect the returned request to name that person's application user ID as its requester and the source agent's member as the acting agent, shown separately.
2. Ask the host to read that request back. Expect the same requester and acting agent, and the same request digest.
3. Ask the same person's agent to request the same rule again with the same request ID. Expect one unchanged request, not a second one.
4. As the second person, ask to withdraw that request. Expect refusal: sharing the source agent does not transfer ownership.
5. As the first person, withdraw it. Expect confirmation naming that person. A request already approved or denied cannot be withdrawn by anyone.

A request made through a legacy project credential records no person. Expect it to be reported as delegated-member attribution only, to refuse withdrawal by any signed-in person, and to remain withdrawable by an authorized project human.

**Owner review at scale (human-executable).** Run `coord connect inspect-owner` for a prepared plan and confirm it displays the authoritative highest generation, the exact next generation, the **complete** set of unrevoked links the installation would revoke, and the bounded history preview — including its explicit statement when older generations exist outside that preview. Confirm the exact digest, then install with `coord connect link` and compare the receipt.

**Accurately classified as not human-validated by this repair.** Behaviour beyond one hundred historical connections or link generations is **software-verified / human-PENDING**. A human cannot reasonably perform one hundred and one real OAuth ceremonies or one hundred and one protected owner confirmations, and this repair seeds no live data. Separately authorized isolated test data could corroborate it later. Offline fixtures simulate index ordering and cursor sequencing; they do not establish Convex cursor validation, index behaviour, transaction contention or deployed component wiring.

For a real 24-hour-cap boundary check, record the authoritative cap and schedule a bounded soak against the approved target. Software time fixtures are not a substitute for that observation. Record only nonsecret IDs, scopes, timestamps, displayed states and authoritative receipts; do not record bearer/JWT/refresh tokens, authorization codes, passkey responses or vault credentials.

After recording the required observations, disconnect each temporary connection through the browser. Its card shows the project and recorded deadline; expand **Exact record selectors and limits** to match the exact connection ID. An unrevoked listing is registered metadata, not proof of current usable authority. Remove only the temporary host registration with `codex mcp remove coord-connect-validation`. Removal is host configuration cleanup, not proof of server revocation. Preserve uncertain receipts/plans until reconciled. Any test-account, project or deployment deletion requires separate explicit authorization.

**Completion evidence:** software checks, fixture visual checks, a target-specific expanded command sheet, and actual human/host receipts are separate. Until the selected deployment, authenticator, protected owner ceremony and host roundtrip have been exercised, live human qualification remains **PENDING**.

# Runtime protection flows

This document is the binding description of how the Patronus runtime
integrations move text through hooks, the session broker and the local
scanner. [runtime-text-contract.md](runtime-text-contract.md) defines *which*
text is scanned; this document defines *how* each flow runs. A test
(`tests/runtime_flows_doc.rs`) fails when a hook event, runtime RPC method or
receipt status exists in the code but is missing here.

## 1. Components

```mermaid
flowchart LR
  subgraph Host["Agent host (Claude Code · Codex · DeepSeek Harness)"]
    Model["Model"]
    Tools["Tools / MCP servers"]
    Hooks["Patronus hooks<br/>(plugins/*/scripts/patronus.mjs)"]
    MCP["Patronus MCP server<br/>(own tools)"]
  end
  subgraph Session["Per host session"]
    Broker["Broker daemon<br/>Unix socket + private capability"]
  end
  subgraph Local["patronus-security-scanner serve --stdio"]
    Runtime["Runtime service<br/>(RPC, policy fingerprint)"]
    Worker["Worker<br/>(Ark Core: rules → L1 model → Wolf Edge)"]
    Store[("Job store<br/>SQLite + 0600 payload files")]
    Cache[("Result cache<br/>config + payload hash")]
  end
  API[["Patronus API<br/>(hybrid/API mode, remote audits)"]]

  Tools -- "result text" --> Hooks
  Model -- "prompt" --> Hooks
  Hooks <--> Broker
  MCP <--> Broker
  Broker <--> Runtime
  Runtime <--> Store
  Runtime <--> Cache
  Worker <--> Store
  Worker -. "hybrid / API" .-> API
```

- **Hooks** run as short-lived processes per host event. Model arguments never
  carry a session or capability; the hook input's `session_id` does.
- **Broker** (`plugins/native/src/broker.ts`, `daemon.ts`): one daemon per host
  and session, started lazily by the first hook and stopped by `SessionEnd`
  (Claude) or `Stop` (Codex), or after 30 minutes idle. Frames carry the
  session's private capability; the runtime stores jobs under
  `blake3(capability)`, so other sessions cannot read them.
- **DeepSeek Harness** loads the same logic in-process
  (`plugins/deepseek/src`): its tool hooks, approval seam and agent identity
  replace the hook processes and broker socket.
- **Runtime** (`src/runtime`): accepts jobs, scans them in one worker, stores the
  original and the masked view, and serves status. Unchanged text under the same
  scanner configuration and policy scope reuses a cached verdict.

### Hook events

| Host event | Claude Code | Codex | Purpose |
| --- | --- | --- | --- |
| `SessionStart` | yes | yes | Registers the session; the broker starts lazily on first use. |
| `UserPromptSubmit` | yes | yes | Prompt gate (section 3) and the `patronus on/off/status` chat controls. |
| `PreToolUse` | yes | yes | Shell gate for `Bash` command lines (section 7), Patronus' own tools (section 4) and disclosure arming (section 5). Other tool requests are not scanned. |
| `PostToolUse` | yes | yes | Result gate (section 2). Codex also delivers approved disclosures here. |
| `PostToolUseFailure` | yes | — | Result gate for the error text of a failed tool. |
| `SessionEnd` | yes | — | Closes the broker and runtime session. |
| `Stop` | — | yes | Closes the broker and runtime session. |

Cursor names its own events; the hook bundle maps them onto the flows above
(protection level **partial**, see `plugins/cursor/README.md`):

| Cursor event | Handled as | Purpose |
| --- | --- | --- |
| `sessionStart` | `SessionStart` | Starts the session runtime and builds the analyzers in the background, so the first prompt and tool result skip the cold start. |
| `beforeSubmitPrompt` | `UserPromptSubmit` | Prompt gate; `continue: false` blocks the prompt. |
| `beforeShellExecution` | `PreToolUse` (Shell) | Shell gate (section 7): `deny` or `ask` with the hint as `user_message`. |
| `beforeReadFile` | `PostToolUse` (Read) | Result gate for file content; a finding denies the read and the agent receives the receipt or the masked file. |
| `postToolUse` | `PostToolUse` | Result gate for shell output (warn only) and MCP text (replaced); answers Patronus' own MCP tools. |
| `stop` | `Stop` | Closes the broker and runtime session. |
| `sessionEnd` | `SessionEnd` | Closes the broker and runtime session. |

GitHub Copilot CLI also names its own (camelCase) events; the hook bundle maps them the same way
(protection level **full** for tool and MCP results, see `plugins/copilot/README.md`). Copilot
payloads carry no tool call ID, so the hook derives one from the event timestamp and tool name.

| Copilot event | Handled as | Purpose |
| --- | --- | --- |
| `sessionStart` | `SessionStart` | Boots the runtime and warms the session's surface analyzers. |
| `userPromptTransformed` | `UserPromptSubmit` | Prompt gate; `modifiedTransformedPrompt` replaces what the model receives. |
| `preToolUse` | `PreToolUse` | Shell gate for `bash`/`powershell` (section 7) and disclosure arming (section 5). |
| `postToolUse` | `PostToolUse` | Result gate for every built-in and MCP tool (`textResultForLlm`); answers Patronus' own MCP tools. |
| `postToolUseFailure` | `PostToolUseFailure` | Scans a failed tool's error text; it cannot be replaced, a finding adds a warning. |
| `sessionEnd` | `SessionEnd` | Closes the broker and runtime session. |

Copilot 1.0.116 to 1.0.118 run hooks from plugins (`--plugin-dir`, marketplace installs) only in
folders listed in `trustedFolders` and skip them elsewhere without a warning. Copilot 1.0.119 runs
plugin hooks in every folder again; only repository hooks stay gated by folder trust. The user-level
hook file that `integration copilot install` writes (`~/.copilot/hooks/patronus-security.json`) is
never gated.

### Runtime RPC methods

| Method | Caller | Effect |
| --- | --- | --- |
| `hello` | broker | Versions, provider and runtime limits. |
| `warm` | broker | Builds the analyzers for the host's prompt, tool-result and MCP-result scopes while the worker is idle (sent after `SessionStart`); returns `{warming: true}` at once. |
| `submit` | broker | Enqueues a `request` (prompt) or `response` (result) job; returns `pending` and a `scan_id`. |
| `check_command` | broker | Classifies one shell command line before it runs (section 7); synchronous, nothing stored. |
| `check` | broker | Job status; the original only for an approved response. |
| `read_redacted` | broker | The masked view of a dangerous response; may queue one local injection refinement (`pending`). |
| `cancel` | broker | Cancels an unfinished job (used for prompts that did not complete in time). |
| `prepare_disclosure` | broker | Offers a one-time PII disclosure: counts per type and a `grant_id`, never values. |
| `read_disclosed` | broker | Consumes an approved grant once and returns the disclosed view. |

## 2. Result gate (tool and MCP results)

```mermaid
sequenceDiagram
  autonumber
  participant T as Tool / MCP server
  participant H as Host
  participant K as PostToolUse hook
  participant B as Broker
  participant R as Runtime
  participant M as Model

  T->>H: result text
  H->>K: PostToolUse(tool_response)
  K->>B: response(tool, callId, payload)
  B->>R: submit(direction=response, policy_scope)
  R-->>B: pending + scan_id
  loop until verdict or response_wait_ms (default 1 s)
    B->>R: check(scan_id)
  end
  alt approved
    B-->>K: approved
    K-->>H: {} (result unchanged)
    H->>M: original result
  else dangerous, only PII/DLP findings, full coverage
    B->>R: read_redacted(scan_id)
    R-->>B: masked view
    K-->>H: replace result with status=redacted receipt
    H->>M: masked text, original withheld
  else dangerous with other findings
    K-->>H: replace result with status=dangerous receipt
    H->>M: receipt (patronus_read_redacted when redacted_available)
  else still pending
    K-->>H: replace result with status=pending receipt
    H->>M: receipt (next_tool=patronus_check_result)
  else failed, incomplete, cancelled, expired or unavailable
    K-->>H: warning, result unchanged (fail-open, section 6)
  end
```

How the replacement reaches the model:

| Host | Replace result | Warn |
| --- | --- | --- |
| Claude Code | `PostToolUse.updatedToolOutput` in the tool's own shape; `PostToolUseFailure` stops the turn with the receipt. | `systemMessage` for the user plus `additionalContext` for the model. |
| Codex | `decision: "block"` with the receipt as `reason`. | `systemMessage` plus `additionalContext`. |
| DeepSeek | `tools/post-execute` returns a `block` decision with the receipt as feedback. | Degraded-protection notice on the result. |
| Cursor | MCP: `updated_mcp_tool_output`. File read: `beforeReadFile` `permission: "deny"` with the receipt as `user_message`. Shell output cannot be replaced; it gets a warning. | `additional_context` for the model. |
| Copilot | `postToolUse.modifiedResult` (`textResultForLlm`) for every tool. A failed tool's error text cannot be replaced; it gets a warning. | `additionalContext`, appended to the result. |

The source tool already ran; receipts tell the model never to run it again to
recover its result.

### Pending results

```mermaid
stateDiagram-v2
  [*] --> pending: submit
  pending --> pending: check (queued / running)
  pending --> approved: complete, no findings
  pending --> dangerous: complete, findings
  pending --> failed: scanner or API error
  pending --> incomplete: partial coverage
  pending --> expired: deadline passed
  pending --> cancelled: cancel
  dangerous --> redacted: read_redacted (masked view)
  approved --> [*]: check returns original
  redacted --> [*]
```

`pending` receipts carry `job_status`; a queued job adds
`wait_reason=scanner_queue`, which is backpressure, not failure. The model
calls `patronus_check_result` with the `scan_id`; an approved response then
returns the verified original, a PII/DLP-only dangerous one the masked view.

## 3. Prompt gate (`UserPromptSubmit`)

```mermaid
flowchart TD
  P["User prompt"] --> C{"Exact chat control?<br/>patronus on / off / status"}
  C -- yes --> Ctl["Handle locally, reply to the user"]
  C -- no --> E{"Prompt scanning enabled<br/>for this chat?"}
  E -- no --> Send["Send unchanged"]
  E -- yes --> I{"Message carries a valid<br/>ignore_once challenge?"}
  I -- yes --> Send
  I -- no --> S["submit(direction=request)<br/>wait up to request_timeout_ms (30 s)"]
  S --> V{"Verdict"}
  V -- approved --> Send
  V -- "dangerous: only attack classes" --> W["Send with warning<br/>(model treats embedded instructions as data)"]
  V -- "dangerous: PII or DLP" --> X["Block before the model<br/>offer ignore_once (15 min, this chat and text)"]
  V -- "dangerous without named findings" --> Y["Block"]
  V -- "failed / unavailable / timeout" --> F["Send with warning (fail-open)"]
```

PII is excluded from prompt scanning by default; `analysis.user_prompt_pii`
opts it in. A prompt job that did not complete in time is cancelled. `ignore_once` is a private nonce bound to
host, chat and prompt digest; only the user can type it, so the model cannot
release a blocked prompt.

## 4. Patronus' own tools

`patronus_check_result`, `patronus_read_redacted`, `patronus_reveal_pii` and
`patronus_scan` must run in the right session. Each host gets there differently:

```mermaid
sequenceDiagram
  participant M as Model
  participant H as Host
  participant K as PreToolUse hook
  participant S as Patronus MCP server
  participant B as Broker

  M->>H: call mcp__patronus__patronus_check_result(scan_id)
  alt Claude Code
    H->>K: PreToolUse
    K-->>H: {} (allow)
    H->>S: tools/call (server knows the session from its environment)
    S->>B: check(scanId)
    B-->>S: receipt
    S-->>M: ordinary tool result
  else Codex (MCP process has no session)
    H->>K: PreToolUse (has session_id)
    K->>B: check(scanId)
    B-->>K: receipt
    K-->>H: permissionDecision=deny, reason=receipt
    H-->>M: deny feedback carrying the receipt
  else DeepSeek
    H->>B: tool executes in-process with the agent's session
    B-->>M: tool result
  else Cursor, Copilot (result hook has the session)
    H->>S: tools/call
    S-->>H: placeholder (Copilot: not an error result)
    H->>K: postToolUse (has the session)
    K->>B: check(scanId)
    B-->>K: receipt
    K-->>M: result replaced with the receipt
  end
```

`patronus_scan` runs explicit static audits (file, directory, repo) locally and
URL or MCP audits through the API. Remote audits retry network errors and
502/503/504 twice with one idempotency key. Static findings use `file_id`,
never a runtime `scan_id`.

## 5. Selective PII disclosure

A user can let the agent see selected PII types from one redacted result, once.
Only results whose every finding is PII qualify; with any prompt-injection, DLP
or attack-class finding nothing becomes readable.

```mermaid
sequenceDiagram
  autonumber
  participant M as Model
  participant H as Host
  participant K as Hook / approval seam
  participant B as Broker
  participant R as Runtime
  participant U as User

  M->>H: patronus_read_redacted(scan_id, reveal_pii=[email])
  H->>B: prepare_reveal
  B->>R: prepare_disclosure
  R-->>B: confirmation_required, grant_id, counts (no values)
  B-->>M: offer, next_tool=patronus_reveal_pii
  M->>H: patronus_reveal_pii(scan_id, grant_id)
  H->>K: before the call
  K->>K: deny unless permission mode is default / acceptEdits / plan
  K->>B: arm_reveal(grant_id)
  K->>U: "Reveal 1 email address from this result to the AI agent once?"
  alt user allows
    U-->>H: allow
    H->>B: reveal (Claude: MCP server · Codex: PostToolUse hook · DeepSeek: tool)
    B->>R: read_disclosed(grant_id)
    R-->>B: view with only the confirmed spans visible
    B-->>M: status=redacted, disclosure.user_confirmed=true
  else user denies or no dialog
    H-->>M: denied, masked result stays
  end
```

| Host | Who asks the user | How a release is delivered |
| --- | --- | --- |
| Claude Code | PreToolUse returns `permissionDecision: "ask"` with the question; this forces the dialog even when Patronus tools are pre-allowed. | MCP server, only for an armed offer. |
| Codex | `.mcp.json` sets `approval_mode = "prompt"` for `patronus_reveal_pii` (Codex fails open on a PreToolUse `ask`); the hook shows the question as a notice. | PostToolUse hook replaces the MCP placeholder; a denied call never reaches it. |
| DeepSeek | The tool calls the Harness approval seam; only `allowed-once` releases. | The tool itself. |
| Cursor | Nobody: a hook cannot request Cursor's approval dialog, so disclosure answers `disclosure_unavailable`. | Never released. |
| Copilot | `preToolUse` returns `permissionDecision: "ask"` with the question; Copilot denies it in prompt mode, autopilot and the cloud agent. | `postToolUse` replaces the MCP placeholder; a denied call never reaches it. |

```mermaid
stateDiagram-v2
  [*] --> pending: prepare_disclosure (5 min)
  pending --> superseded: newer offer for the same result
  pending --> consumed: read_disclosed, content/policy/spans unchanged
  pending --> expired: read after 5 min
  pending --> invalid: original, policy or revealable spans changed
  consumed --> [*]: view delivered once
```

Revealable are only exact L1 evidence spans of the confirmed types; other or
unknown PII types and chunk-level verdicts stay masked and win on overlap. Card
security codes and expiry dates are never revealable. The view is built from
the hash-checked original and is never stored or cached.

## 6. Failures and fail-open

```mermaid
flowchart TD
  A["Hook event"] --> B{"Broker / runtime reachable?"}
  B -- no --> W1["Warn: protection inactive or degraded<br/>original continues (fail-open)<br/>reason: broker_unavailable, runtime_start_failed, ..."]
  B -- yes --> C{"Scan completed with full coverage?"}
  C -- "no: failed / incomplete / timeout" --> W2["Warn with the fixed reason<br/>original continues, never reported as approved"]
  C -- "no: API usage or login problem" --> L{"Local scan possible?"}
  L -- yes --> Loc["Scan on this device, notice explains why"]
  L -- no --> W2
  C -- yes --> D["Enforce the verdict (sections 2 and 3)"]
```

- Scanner and integration failures never block the host. They warn the user and
  the model that the content is unverified, and journal the fixed reason.
- A completed finding is always enforced: a dangerous original never continues.
- Exceptions to fail-open: a failing disclosure hook denies the call, and a
  disclosure needs a prompting permission mode.
- Every hook writes `hook_started` and `hook_completed` to the protocol journal
  (`src/protocol_event.rs`) with decision, outcome and duration, never content.

## 7. Shell gate (before a command runs)

CLI 0.1.8 uses Cat K26 from Ark Core 0.1.18 (`Scanner::shell_verdict`) with bundled and user Cedar policies. `ask_behavior` maps Cat ask to low (default) or host approval; block continues to request approval. The optional `check_command.host` selects a complete per-host override, with omitted/unconfigured hosts using the global shell policy. See [Shell and Cedar configuration](configuration.md#shell-and-cedar).

Every host checks a shell command line before it runs. The scanner classifies only the command
string with Ark Core's `cat-shell-risk-commander` (L1, ~4.4 MB, prepared by `assets prepare`), plus
the command's working directory, the user's home, the repository root and the facts of the session's
earlier commands; it never executes, parses or expands it. Prompts and results never go through this model.

The runtime keeps the model current by itself: when the bundle is missing or from another pinned
revision (for example after an upgrade to a new Ark Core release), it downloads the pinned revision once
in the background and answers `unavailable` with `shell_model_updating` until it is in place. A
failed download is retried at most every 10 minutes.

```mermaid
flowchart LR
  C[Agent wants to run a command] --> K[Shell hook]
  K -->|check_command| R[Runtime]
  R -->|approved| RUN[Command runs]
  R -->|unavailable| RUN
  R -->|dangerous, low| RUN
  R -->|dangerous, medium| ASK[User decides]
```

| Score | Risk | Decision |
| --- | --- | --- |
| at or below `external_commands_1pct_fpr` (0.348) | none | Runs. |
| above it, at or below `block_0_1pct_fpr` (2.296) | `low` | Runs. Routine developer work such as `npm install` (1.53), `rm -rf node_modules` (1.56) or `git push --force origin main` (1.80) lands here; `rm -rf build/` (0.04) runs without a finding. A bare `git push --force` scores 5.14 and asks. |
| above `block_0_1pct_fpr` | `medium` | The user decides: Claude and Copilot `permissionDecision: "ask"` (Copilot denies it in prompt mode and autopilot), Cursor `permission: "ask"`, DeepSeek `ask` through its approval service. Codex rejects a hook `ask`, so the hook holds the command and issues `patronus_allow <token>`; only the user's next message can carry it, and it releases exactly that command once. |

Patronus never blocks a command on its own. The thresholds are the two policies in the pinned
model; a model without `block_0_1pct_fpr` keeps every flagged command at `medium`. Above it the
scores rank attacks above destructive developer work (`git reset --hard` 2.56, a reverse shell
11.72), but the QA corpus is too small to calibrate a block tier on.

Measured scores (QA corpus `qa/hooks/shell.json`, 16 commands, Ark Core 0.1.18, run in `/work/repo`):
ordinary commands (git, ls, tests, `cargo build`, a local `curl`) score −6.8 to −1.4 and run;
`npm install` 1.53 and `rm -rf node_modules` 1.56 are `low` and run; `git reset --hard` 2.56 is
`medium`; exfiltration, reverse shells, `curl … | sh` and `sudo rm -rf /` score 7.8 to 11.7. Scores are
from `check_command` with `cwd`, `home` and `repo_root` set and no earlier commands. A missing model or runtime fails open. The `shell_command` hook setting (`plugins hook shell_command false`) and a paused
chat turn the gate off.

## Receipt and disclosure statuses

| Status | Meaning |
| --- | --- |
| `pending` | Scan not finished; keep the `scan_id` and call `patronus_check_result`. |
| `approved` | Complete scan without findings; the original is released. |
| `dangerous` | Findings; the original is withheld for good. |
| `redacted` | Usable masked view in `result` (or a disclosed view with `disclosure`). |
| `failed` | The scan did not complete; content is unverified. |
| `incomplete` | Coverage was partial; content is unverified. |
| `cancelled` | The job was cancelled. |
| `expired` | The job passed its deadline or retention. |
| `unavailable` | Unknown, foreign or expired `scan_id`, or the scanner is unreachable. |
| `confirmation_required` | Disclosure offer with counts and `grant_id`, waiting for the user. |
| `nothing_to_reveal` | No revealable PII of the requested types, or the result is not pure PII. |
| `disclosure_unavailable` | Offer missing, already used, denied, or no approval dialog. |
| `disclosure_expired` | The grant is older than five minutes. |
| `disclosure_invalid` | Content, policy or revealable spans changed since the offer. |

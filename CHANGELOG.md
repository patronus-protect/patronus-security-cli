# Changelog

## Unreleased

- Fix `integration claude update` and `integration codex update` reporting success without updating: the `patronus-local` marketplace pointed at the versioned release directory of the original install, so the host never saw a newer plugin. Update now stages the verified latest release, like install, and points the marketplace at it before updating the plugin. `--source` is accepted for update on every host.

## 0.1.8 - 2026-11-25

- Scan with **Ark Core 0.1.18** (`patronus-ark-core`, MIT OR Apache-2.0) instead of the full Ark gateway. The CLI no longer depends on the GPL `patronus-ark` crate, its queue or its L2/threat models.
- Categories are Ark Core's own: `pii`, `dlp` and the attack classes `injection`, `jailbreak`, `prompt_extraction`, `tool_poisoning`, `exfiltration` (default on) plus opt-in `agent_config_tampering`, `memory_poisoning`, `unsafe_action`, `resource_exhaustion`, `harmful_content`, `toxic_language`. Each is switchable in settings and the dashboard, as are each class's built-in L1 model and the `ark.injection.*` and 88 `ark.threat.*` rules.
- Levels are L1 (rules and Ark Core's built-in L1 text models) and L3 (+ Wolf Defender Edge for `injection`). Every attack class runs Ark Core's cascade: rules, then the class's L1 model, then Wolf only for injection input L1 left undecided. The defaults clear other attack classes below a rules score of 0.05, so their L1 models only judge rule signals; without that cut they flagged plain code and security documentation in the hook QA. The L1 models' detect cuts are stricter than Ark's: Ark's cuts flagged 8 to 206 of 1,109 benign developer texts per class (code, docs, tool results); the defaults allow at most one per class on that set. On that set the default L1 profile flagged 2 benign texts and caught 133 of 445 attacks (Ark 0.1.16: 1 and 97). The injection model's clear cut is off: Ark's cut cleared 116 of 229 injection attacks the rules left open before Wolf could see them. All cuts are configurable under `analysis.cascade`.
- Attack-class findings mask their chunk instead of only the words a rule matched, so an instruction's payload after the matched words is no longer released. `patronus_read_redacted` still narrows the mask on this device and then tries the extent of the rule evidence, keeping it only when the masked text scans clean in context. In the scripted end-to-end sessions at L3 every attack is withheld (Ark 0.1.16 at L1 and this release before the change: half).
- The dashboard's detection rules page lists Ark Core's categories in groups with a switch per category and per L1 model, a Wolf Defender Edge (L3) switch globally and per plugin surface with the model's readiness, and the rule filter per category. Saved settings keep only cascade cuts that differ from the shipped defaults, so later recalibrations reach existing installations.
- Plugin surfaces switch Wolf on or off (`wolf`) instead of the Injection/Threat L2/L3 assessments. API mode sends only Wolf's injection stage to the API, for text the local stages did not detect.
- Cat receives the command's working directory, the user's home and repository root, plus the facts of the session's earlier commands.
- Existing settings migrate on load: `prompt_injection` → `injection`, `jailbreak`, `prompt_extraction`, `tool_poisoning`; `threat` → `unsafe_action`, `harmful_content`, `exfiltration`, `toxic_language`; `l2` → `l3`; enabled injection assessments → `wolf = true`. Runtime plugins require Ark Core 0.1.18 and accept the new category names; L3 installations should run `assets prepare` to fetch Wolf Defender Edge.
- Session start now also builds the analyzers for the host's prompt, tool-result and MCP-result scopes in the background (runtime RPC `warm`); surfaces with the same profile share one analyzer. Measured with the Claude hooks 4 s after `SessionStart`: the first prompt takes 0.16–0.18 s instead of 0.8–1.1 s and the first tool result 0.1 s instead of 1.05 s, at L1 and L3. Cursor registers a `sessionStart` hook for this; before, its first prompt paid the whole runtime start.
- Fix Codex 0.164 and later running none of the Patronus hooks after `integration codex enable`: Codex now binds hook approval to the plugin's contents and reports a `<declaration>/<content>` hash, which is stored in `trusted_hash` and `trusted_content_hash`. Earlier Codex versions keep the single hash. Tested hosts: Codex 0.171.0, cursor-agent 2026.11.19.
- Publish unchanged API clients as 0.1.8 with the CLI, keeping the release manifests aligned.

## 0.1.7 - 2026-11-13

- Configure PII and DLP scoring independently (Strict, Balanced, Recall), globally or per plugin text surface; existing profiles inherit the global modes. Show scored-only rules as inactive in Strict. All native rules and PII/DLP modes stay local in every provider mode; only Wolf model stages use the API.
- Configure Cat ask verdicts as low (the existing default) or host approval, globally or per host. Add and validate named Cedar sources, absolute policy directories, bundle-default allowlists and Cat rule gates. Invalid settings do not replace the saved configuration.
- Refresh the local dashboard with the Control Plane palette, responsive navigation, mode controls, a Cedar editor/import and a saved-settings command classifier that never executes commands. Hosted MCP pages explain local settings and link to the official CLI installer; they do not access local settings.
- Load the dashboard shell and settings immediately, with verified activity loaded separately in the background. Paginate and filter activity tables without rewriting historical reports on a page request or settings save.
- Align all seven local dashboard pages with the current Control Plane layout, including grouped sidebar navigation, consistent forms, mobile actions and Cedar empty states.
- Keep Windows builds compatible with the updated ONNX Runtime and include its required DirectML companion DLL and license in the Windows archive; smoke-test the unpacked CLI. Update the automation build dependency `follow-redirects` to its patched release.
- Publish unchanged API clients as 0.1.7 with the CLI, keeping the release manifests aligned.

- Upgrade the pinned local engine to `patronus-ark 0.1.16`, including Ark Core, the shared native gate API and updated PII/DLP detection. Shell checks use the pinned K26 bundle and its Cedar policy score; the existing host mapping remains `low` through the block cut and `medium` above it. Runtime plugins require Ark 0.1.16. The runtime refreshes a missing or stale shell bundle in the background; offline installations should run `assets prepare` before upgrading.

- Shell check: the runtime client now accepts the `low` risk band introduced in 0.1.6. Until now it rejected every low-band verdict as an invalid response, so commands such as `npm install` or `cat .env` ran through the fail-open path, the hooks journaled `broker_unavailable` and the score was lost. Medium-risk commands were not affected.

## 0.1.6 - 2026-10-26

- Upgrade the local scanner to Ark 0.1.13: the shell-command model `cat-shell-risk-commander` moves to revision `30d77a80` with fewer false positives for routine agent scripting (heredocs into interpreters, loops, `ssh host '…'`, gh/git publishing) and recalibrated thresholds (`0.474714` / `2.517865`). PII detection adds Unicode and apostrophe e-mail local parts, IDN domains with IANA TLD validation, and checksum-validated Swedish, Danish, Norwegian and Finnish personal identifiers. The runtime downloads the new shell model in the background on first use; offline installs should run `assets prepare` before upgrading.
- Shell check: a flagged command at or below the model's 0.1% FPR threshold (`block_0_1pct_fpr`) is reported as `low` and runs without asking; only `medium` above it asks the user (Claude, Cursor, DeepSeek) or holds it for the one-time token (Codex). Routine commands like `npm install` or `git push --force` no longer interrupt the session.
- Publish the API clients (npm `@patronus-protect/api-client`, PyPI and crates.io `patronus-api-client`) as 0.1.6 together with the CLI; they are unchanged since 0.1.5.

## 0.1.5 - 2026-10-25

- Fix `patronus off`, `patronus on` and `patronus status` doing nothing in the Claude and Codex desktop apps: the apps add their own tagged context (for example `<system-reminder>`) next to the typed message, so the exact-message check never matched and the command was scanned as an ordinary prompt. Leading tagged context is now set aside first; quoted or embedded commands still never count.
- `patronus_check_result` waits for the pending scan like a tool result instead of returning the current status at once, so one call usually returns the final result and agents no longer poll in a tight loop.
- Session start warms the local scanner in the background when any scan surface is on, so model loading no longer delays the first prompt and tool results.
- Codex API plugin: add release notes for public submission, explain attachment and Dot file coverage, and point runtime protection to the full desktop Codex plugin, which already includes the hosted API connection.
- Publish the API clients (npm `@patronus-protect/api-client`, PyPI and crates.io `patronus-api-client`) as 0.1.5 together with the CLI; they are unchanged since 0.1.4.

## 0.1.4 - 2026-10-24

- Fix the shell gate letting every command through without notice after an upgrade that pins a new shell model revision (0.1.3 with Ark 0.1.11): the runtime now downloads the pinned `cat-shell-risk-commander` revision in the background when its bundle is missing or stale, instead of waiting for `assets prepare`.
- Publish the API clients (npm `@patronus-protect/api-client`, PyPI and crates.io `patronus-api-client`) as 0.1.4 together with the CLI; they are unchanged since 0.1.3.

## 0.1.3 - 2026-10-23

- Add a hosted API plugin with account OAuth guidance and explicit scans for selected text, documents, URLs and MCP metadata. Its package contains no local runtime hooks or scanner binaries.
- Add a shared interactive Patronus home for native and hosted MCP connections, with scan results, bounded polling, account navigation and optional local setup guidance.
- Add `patronus-security-scanner probe` and in-session runtime checks that distinguish hook scan coverage from host delivery and withholding.
- Include host event and surface context in runtime receipts, and preserve the scanner's coverage and fail-open behavior across Codex, Claude and DeepSeek.
- Let the user reveal selected PII types (for example email or IP addresses) from one redacted runtime result to the agent, once, through the host's approval prompt in Claude Code, Codex and DeepSeek Harness (`patronus_read_redacted` with `reveal_pii`, then `patronus_reveal_pii`). Only results with nothing but PII findings qualify; with any injection, DLP or threat finding nothing becomes readable. Static file results keep the masked view.
- Remote URL, MCP and file audits retry network errors and 502/503/504 responses up to twice with the same idempotency key, so a transient API failure no longer fails the audit or bills it twice.
- Bump the API clients (npm `@patronus-protect/api-client`, PyPI and crates.io `patronus-api-client`) to 0.1.3 so idempotency keys, `limit_kind` on quota errors and transient retries ship in a release; 0.1.2 on the registries does not have them.
- Keep internal deployment and review evidence, generated server files and incomplete integration artifacts out of the public repository.
- Upgrade the local scanner to Ark 0.1.11: more precise PII and DLP detection, new rules for German ID card, passport and tax numbers, EU VAT IDs, GitLab tokens and credentials in URLs, and an injection rule for credential-phishing login links. Saved plugin policies get the new rules at their default.

## 0.1.2 - 2026-09-23

- Fix native Claude/Codex hooks silently doing nothing when the host starts the plugin through a symlinked path (for example macOS `/var` or `/tmp`, or a linked home or plugin directory).
- Threat detection is now opt-in: onboarding no longer enables it at L2/L3 and keeps an explicit choice.
- When the Patronus API usage or rate limit is exhausted, scan locally instead in hybrid and API mode, and tell users and agents why (Claude, Codex, DeepSeek, CLI reports). If local scanning is unavailable, report the usage limit instead of "protection is inactive".
- In hybrid mode, an expired, missing or rejected Patronus login no longer leaves large results unscanned: they are scanned locally instead. Scans that cannot complete report the fixed reasons `authentication_expired`, `authentication_missing` or `authentication_rejected` with `patronus-security-scanner auth login` as the fix, instead of "protection is inactive" (Claude, Codex, DeepSeek, CLI reports, remote audits).
- Injection redaction narrows by iterative bisection on this device only: only still-flagged halves are split again, each finding has its own budget, and a finding that cannot be narrowed keeps its coarse mask without discarding the others. Findings without evidence spans now mask their chunk instead of the whole field.
- User prompts with only prompt-injection or threat findings are sent with a warning instead of being blocked; the model is told to treat embedded instructions as data. DLP/PII prompts stay blocked and now offer `ignore_once`, which works with pasted quoting and punctuation and survives a mismatched retry.
- Hybrid mode now analyzes tool/MCP results and files up to and including 2048 tokens on this device (previously 1024); only larger inputs use the API.
- Claude returns Patronus tool results as ordinary MCP results and shows a readable reason for blocked prompts.
- Changing the working directory no longer disables Claude runtime protection.

## 0.1.1 - 2026-09-17

- Add an interactive CLI start menu and show onboarding as five visible terminal steps.
- Refresh the local dashboard layout, account controls and scan entry point.
- Keep installed agent hosts visible in setup status and prevent repeated sign-in from replacing an active token.
- Tighten scan option validation and add local Rust, TypeScript and Python file-checker examples.

### Breaking CLI changes

- Remove the unused `--color` option from local scans.
- Accept `--server` only on `scan mcp`; `scan url` rejects it.
- Accept `--anonymous-api` only on `scan file`, and reject scan options that the anonymous upload ignores.
- Reject `--no-repo-config` outside `scan repo`, `--include`/`--ignore` on `scan file`, and `onboarding --format` without `--status` or `--check`.

## 0.1.0 - 2026-09-14

- Add package validation and gated crates.io, npm, and PyPI publishing for the three API clients.
- Add shared Rust, TypeScript, and Python Scan API clients, persistent anonymous
  URL-scan identities, and explicit `scan file --anonymous-api` document uploads.
- Organize Rust modules by domain while retaining existing public module aliases.
- Start queued scan execution budgets when a worker claims the job and expose
  queue state in runtime receipts. Use Ark's calibrated model decisions while
  preserving same-level DLP findings; retire plugin confidence overrides.
- Add rescanned static-file redaction, withholding results when findings are
  truncated, and preserve pending MCP protection through host content finalizers.
- Pin installers to a versioned release and stop installation instructions on
  checksum mismatch. Bound TypeScript API response bodies during streaming.
- Add an automated Cargo license policy that keeps Patronus Security under
  Apache-2.0 while explicitly approving the first-party GPL-3.0-only
  `patronus-ark` dependency.
- Gate releases on twelve installed-host E2E flows for Codex and DeepSeek, with
  artifact hashes, model-visible evidence, upgrade and scanner-recovery checks.
  Keep the suite opt-in outside release publishing.
- Fix Codex updates from local marketplaces: reinstall the local package and
  refresh hook trust without invoking the Git-only marketplace upgrade command.
- Add Codex and Claude native hook adapters with a shared local session broker, session-bound
  pending/status/redacted retrieval, and static scans that return bounded metadata. Completed findings
  are enforced while infrastructure failures fall open with explicit degraded context; scanner execution
  remains local with Ark 0.1.7.
- Upgrade the local scanner to Ark 0.1.7 and its ORT rc.13 dependency.
- Add a persistent local stdio runtime and native DeepSeek request/response gates, configurable
  500-ms response waits, and agent polling through pending receipts. Dangerous originals remain
  private; only approved originals or separately redacted dangerous responses can be retrieved.
- Bound runtime chunk preparation by the scan deadline while preserving static scan chunk records.
- Preserve cached model classifications when optional decision metadata is absent; expose bounded
  model-level metadata in runtime findings. Retain the known Ark 0.1.7 long-document detection
  regression and document separately validated L2/L3 tool flows.

- Initial standalone scanner, deterministic artifacts, opt-in support bundles, and Codex/Claude plugin adapters.
- Updated the analysis engine to `patronus-ark 0.1.3`.
- Project every Ark evidence span as a separate deduplicated finding with its own confidence and
  exact byte and line range.
- Prefer positive native L1 category results over sibling no-match detector results.
- Add 10–40 KiB realistic finance, threat-intelligence, and benign operations fixtures with scan
  contracts for a prompt-injection case and a model-backed threat case that both remain clean in
  the complete default L1 profile.

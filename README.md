# Hermes Bot Hub

Hermes Bot Hub is a private MCP bridge connecting ChatGPT → MCP bridge → Hermes on the host. It discovers local bot profiles, reads conversations directly from profile SQLite databases, and queries existing runs through the Hermes gateway. The bridge trusts locally owned profiles by default; an optional local policy restricts access.

The original tools remain available: `list_bots`, `get_bot_profile`, `create_bot`, `update_bot`, `list_conversations`, and `read_conversation`. Wave 1 adds `get_audit_log`, `list_bot_models`, `set_bot_model`, `rollback_bot_profile`, `get_gateway_health`, `list_bot_jobs`, and `get_job_delivery`. `get_bot_status` now includes PID and heartbeat evidence. All API GETs require an existing usable profile key and never provision `.env`. Wave 2 enables fresh `ask_bot` tasks, with durable request IDs and optional strict model lock. Wave 4 enables ownership-verified existing-session replies. Wave 2 adds `get_bot_run`, `stop_bot_run`, `approve_bot_run`, `evaluate_alerts`, and `list_incidents`. Dispatch and run control use existing keys only; missing keys return `api_key_missing`. `operations.db` preserves retries without duplicate sends; `incidents.db` preserves health and delivery transitions across restarts. Reuse the same request ID and payload to reconcile uncertain dispatches.

Policy lives at `BASE/policy.json` (or `HERMES_BRIDGE_POLICY`; tests can override `bridge.POLICY_PATH`). Without a file, responses report `policy_active: false`. With a file, `allowed_bots` and explicit tiers restrict every tool. Tiers are independent permissions: `read` for discovery, profiles, conversations, runs, health, models, jobs and audit; `operate` for model changes/rollback, task dispatch, run stop/approval and owned-session sends/model locks; `admin` for create/update. `allowed_tiers` and `allowed_models` can be lists or maps keyed by bot ID, with an optional `"*"` default. An optional `bots` map provides per-bot overrides. Missing tiers/models deny that operation. Invalid policy fails closed.

```json
{
  "allowed_bots": ["assistant"],
  "allowed_tiers": ["read", "operate"],
  "allowed_models": {"assistant": ["openrouter/anthropic/*"]}
}
```

Creating a new bot while a policy is active requires global `admin` plus an optional `bot_creation` section: `{"bot_creation": {"enabled": true, "allowed_patterns": ["ega-*"], "auto_register": true, "default_tiers": ["read", "operate", "admin"]}}`. The caller must hold the global (not per-bot) `admin` tier and the new bot ID must match an allowed pattern. With `auto_register`, successful creation atomically adds the bot to `allowed_bots` (0600) so subsequent tools authorize it immediately. `create_bot` supports `dry_run` previews and `request_id` idempotency (replays return the saved receipt; reusing an ID with a different payload conflicts), as does `create_bot_from_template` via `request_id`.

Model changes default to a read-only preview showing the requested route and inheriting jobs. Applying a change runs Hermes's native provider/model validator and assignment helper, saves the prior profile, checks `expected_revision` under the write lock, and reads back the effective route. Native validation failure is never bypassed. Preview does not assert credential availability. `update_bot` accepts `expected_revision` and `provider`; changing a provider-pinned model requires the provider too. Revisions are deterministic content hashes over `profile.yaml`, `config.yaml` and `SOUL.md`, so restoring identical content yields the same hash. Private snapshots live in `BASE/revisions/<bot>/<hash>.json`; receipts append to `BASE/audit.jsonl`. Snapshots contain the original configuration and must remain private. Audit actor identifies the local OS user, not a remote MCP caller.

Health reports `unknown` for missing, malformed, stale, future-dated or dead-PID evidence. It does not claim API reachability or future admission from state-file evidence; `gateway_reachable` stays null without a probe. Update channel is returned when present in state or readable Hermes configuration. Job monitoring reads existing schedules and SQLite receipts, reporting execution and delivery separately. A completed execution with no delivery receipt is `unverified`. Missing required WAL sidecars fail closed rather than creating files. No scheduler, gateway, session or live profile migration is performed by installation of this source.

Wave 3 adds `create_bot_job`, `update_bot_job`, `pause_bot_job`, `resume_bot_job`, `run_bot_job`, and `retry_job_delivery` (`operate`), `list_bot_templates` and `preview_bot_update` (`read`), `create_bot_from_template` and `archive_bot` (`admin`), and `pause_bot` / `resume_bot` (`operate`). Mutations default to `dry_run=True`; job HTTP calls never provision keys. Optional `allowed_destinations` uses the same global/map/per-bot scope as model policy (absent means unrestricted; an empty list denies all destinations). Paused jobs cannot be run until explicitly resumed.

Job pins require both provider and model; `clear_model_pin=True` restores inheritance. Current Hermes HTTP handlers may discard model fields: the bridge returns `model_pin_unconfirmed` if response verification fails. The gateway may already have created or updated the routine; inspect it before running. A gateway implementation supporting these fields is required for successful HTTP job pinning.

Delivery retry reads only saved receipt content, allocates a separate attempt ID, records it in private `BASE/delivery_retries.db` before sending, and uses Hermes's delivery queue without invoking the LLM. The native delivery helper queues a new delivery in the profile's queue; source receipt lookup itself is read-only. Delivered, in-flight, missing-content and policy-blocked receipts are refused. Hermes often prunes terminal content; it cannot be reconstructed. Unknown retry outcomes require reconciliation before another attempt; no automatic retry is performed.

Templates (`mail-radar`, `t3-work-coach`, `release-watcher`) create isolated profiles without credential/session copying, persist explicit toolset restrictions (empty by default), and park drafts unless `enabled=True`. Schedules are returned as staged configuration, never automatically installed. Parking uses `gateway.parked`; it does not cancel in-flight work or disable stored schedules. Archive parks the profile, snapshots its prior revision and records metadata while preserving profile files and history. No service restart is performed.

Wave 4 adds `send_to_conversation` and `set_session_model` (`operate`), `plan_hermes_upgrade` (`admin`), and `verify_hermes_upgrade` / `get_alert_delivery_readiness` (`read`). Existing-session replies (including `ask_bot` with `session_id`) require a readable local row with `source=api_server`, visible/unarchived flags, and a title other than `Bot Chat`. Foreign or unverifiable sessions fail closed before HTTP. Session model changes default to preview and require both provider and model; sends support optional `strict_model_lock=True`. All dispatch uses existing profile keys and model policy. The gateway must support the session chat/model endpoints and lock fields; local tests use mocks and do not establish live lock support.

Wave 5 adds bounded waiting to fresh, unlocked `ask_bot` runs. Set `wait_seconds` from 1 to 45 to receive a terminal result in the same call when available. If the wait expires, use the returned run ID with `get_bot_run` or reuse the request ID to reconcile. Waiting defaults to 0 and does not change request identity.

- `get_fleet_overview` (`read`) summarizes gateway health, visible bot status, jobs, delivery failures, and open incidents.
- `provision_bot_api_key` (`admin`) previews by default. Apply creates a missing key with 0600 permissions and returns a credential status. A served profile may require a gateway reload or profile refresh.
- `get_bot_usage` (`read`) reports cron and session token counts for a 1–90 day window, with cron breakdowns by model and job plus per-run, per-model, per-context, and per-source attribution where local evidence exists. Attribution counts carry measured/unavailable status with provenance and reconciliation, cache counters stay separate from total tokens, unknown context categories remain unknown, and provider charges are never estimated or labeled as billed cost. Session counts use session start time. Cron, session, and daily gateway counts are separate sources and may overlap.

Wave 6 adds saved profile controls for memory, skills, toolsets, MCP servers, and model routing.

- `read_bot_memory` and `update_bot_memory` manage `MEMORY.md` and `USER.md` with a combined revision. `list_bot_skills`, `read_bot_skill`, `upsert_bot_skill`, and `copy_bot_skill` handle one- or two-segment skill paths. Copying requires source read and destination operate access and transfers only `SKILL.md`.
- `list_bot_toolsets`, `set_bot_toolsets`, and `toggle_bot_mcp_server` manage saved toolsets and the enabled flag of existing servers. Listings expose only the server transport and hostname or executable name.
- `get_bot_model_routing`, `set_bot_fallback_models`, and `set_bot_auxiliary_model` manage ordered fallbacks and auxiliary task pins. Pins follow the bot's model policy. An empty fallback list clears the chain. The default auxiliary arguments reset a task's routing to auto.

Writes default to preview and use the operate tier. Supply the revision from the corresponding read to guard against stale edits. Applied writes save private snapshots and record audit receipts. These tools work on saved profile files and perform no gateway reload.

Wave 7 adds read-only `list_kanban_cards` and `get_kanban_card` with assignee policy, redaction, and bounded history. `create_kanban_card` and `update_kanban_card` require operate access and preview by default. Updates can reassign, comment, block, promote to ready, or archive using Hermes transitions. Hermes represents cancellation as `archived`, which can terminate a running worker and clean up its workspace. Multi-step updates follow native commits. If a later step fails, re-read the card before retrying.

`list_bot_loops` reads saved loop state. `control_bot_loop` previews pause, resume, and stop operations and applies them through Hermes when explicitly requested. Stopped loops appear as `cleared`. Skill listings read basic YAML frontmatter without starting a Hermes subprocess.

Wave 8 expands the catalog to 65 MCP tools.

- `rollback_bot_memory`, `rollback_bot_skill`, and `delete_bot_skill` preview by default and accept an expected revision. Omit the rollback target to use the latest saved snapshot. Skill deletion saves a snapshot and removes only `SKILL.md`. Memory rollback replaces each file atomically under the profile write lock.
- `delete_bot_job` previews from the local job ledger and uses the existing profile key to delete. `steer_bot_run` sends a message immediately to an active run using the existing profile key.
- `retry_kanban_card` previews or unblocks a blocked or scheduled card through Hermes. An optional comment follows the unblock in a separate native transaction. Re-read the card if applying the operation returns an error.
- `list_bot_context` reports saved `SOUL.md`, `AGENTS.md`, hooks, and plans with short redacted text previews. `list_bot_models` and `list_bot_skills` accept `query` and `limit`. Models also accept `provider` and `available_only`. A zero limit returns every match.

Run `python alert_pusher.py --once` on a scheduler to send newly opened and recovered incidents to `HERMES_ALERT_WEBHOOK_URL` as Discord messages or generic JSON. A healthy poll sends no incident messages. Set `HERMES_DEADMAN_URL` to ping an external monitor after a completed poll. Use `--dry-run` to preview the event count without sending requests or advancing incident state. Delivery failures appear as error codes in the JSON summary and a nonzero exit code. The incident ledger retains the events for cursor polling, but the runner does not retry failed deliveries.

Reply request IDs share `operations.db` with fresh tasks. Reusing an ID with a different target or payload conflicts. Completed replies return cached receipts; uncertain replies remain `unknown` and never resend automatically. Existing transcript content cannot establish completion of a particular reply. A retargeted response is flagged `target_retargeted` while preserving the requested session ID. Operator investigation is required for uncertain outcomes.

Upgrade plans are private JSON in `BASE/upgrade_plans`. The default probe reads only local git refs, with bounded subprocess calls; it never fetches, updates, runs a shell or restarts services. Cached refs do not prove current upstream state. Plans require operator approval, backups, an isolated ARM64 test and explicit manual execution. If no candidate SHA resolves, obtain a verified candidate and replan before execution. The manual channel command can move beyond a pinned SHA: compare upstream with the plan immediately before running and replan on drift. Verification reads heartbeat/version/SHA, served profiles and optional canary job receipts; stale heartbeat always yields `UNKNOWN`. A matching fresh canary is needed for `VERIFIED`; no canary task is launched by verification.

Alert readiness reports `hermes-tunnel` stdio request/response polling, not unprompted chat push. Schedule client calls to `evaluate_alerts`, then `list_incidents(state="all", since_cursor=...)`, persisting `next_cursor` and draining full pages. Readiness reads existing incident counts/cursors without creating a store. A full VM outage requires an external heartbeat observer outside the VM.

SQLite reads use read-only connections. Listings contain stored rows, and hidden Bot Chat rows are candidates rather than verified canonical ownership. Pages can shift during concurrent changes. Reads return raw active rows; compression copies can repeat, display deduplication and compacted history are unsupported, and ambiguous lineage fails closed. SQLite schema and WAL availability affect reads.

Run the bridge test suite on the VM with existing dependencies:

```sh
/home/ubuntu/.local/share/hermes-mcp-bridge/.venv/bin/python -m unittest -v test_bridge test_readonly_sqlite test_wave1 test_wave2 test_wave3 test_wave4 test_review_fixes test_wave5 test_wave6 test_wave7 test_wave8 test_wave9
```

The SQLite tests read schema text from the installed Hermes source at `/home/ubuntu/.hermes/hermes-agent/persistence/sqlite/_schema_ddl.py` (falling back to the legacy `hermes_state_common.py`); all test databases and profiles are temporary. `test_hermes_synthetic.py` is an integration experiment importing Hermes internals; do not run it without separately establishing that imports cannot prepare dependencies or affect runtime state.

This repository stores source only. The VM runs a separate installed copy; commits and pushes do not deploy, update, or restart it. No runtime configuration, credentials, or databases belong here.

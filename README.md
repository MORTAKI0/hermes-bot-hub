# Hermes Bot Hub

Hermes Bot Hub is a private MCP bridge connecting ChatGPT → MCP bridge → Hermes on the host. It discovers local bot profiles, reads conversations directly from profile SQLite databases, and queries existing runs through the Hermes gateway. The bridge trusts locally owned profiles by default; an optional local policy restricts access.

The original tools remain available. Wave 1 adds `get_audit_log`, `list_bot_models`, `set_bot_model`, `rollback_bot_profile`, `get_gateway_health`, `list_bot_jobs`, and `get_job_delivery`. `get_bot_status` now includes PID and heartbeat evidence. All API GETs require an existing usable profile key and never provision `.env`. Wave 2 enables fresh `ask_bot` tasks, with durable request IDs and optional strict model lock. Existing-session sends remain blocked. Wave 2 adds `stop_bot_run`, `approve_bot_run`, `evaluate_alerts`, and `list_incidents`. Dispatch and run control use existing keys only; missing keys return `api_key_missing`. `operations.db` preserves retries without duplicate sends; `incidents.db` preserves health and delivery transitions across restarts. Reuse the same request ID and payload to reconcile uncertain dispatches.

Policy lives at `BASE/policy.json` (or `HERMES_BRIDGE_POLICY`; tests can override `bridge.POLICY_PATH`). Without a file, responses report `policy_active: false`. With a file, `allowed_bots` and explicit tiers restrict every tool. Tiers are independent permissions: `read` for discovery, profiles, conversations, runs, health, models, jobs and audit; `operate` for model changes/rollback, fresh task dispatch, run stop/approval and blocked existing-session sends; `admin` for create/update. `allowed_tiers` and `allowed_models` can be lists or maps keyed by bot ID, with an optional `"*"` default. An optional `bots` map provides per-bot overrides. Missing tiers/models deny that operation. Invalid policy fails closed.

```json
{
  "allowed_bots": ["assistant"],
  "allowed_tiers": ["read", "operate"],
  "allowed_models": {"assistant": ["openrouter/anthropic/*"]}
}
```

Model changes default to a read-only preview showing the requested route and inheriting jobs. Applying a change runs Hermes's native provider/model validator and assignment helper, saves the prior profile, checks `expected_revision` under the write lock, and reads back the effective route. Native validation failure is never bypassed. Preview does not assert credential availability. `update_bot` accepts `expected_revision` and `provider`; changing a provider-pinned model requires the provider too. Revisions are deterministic content hashes over `profile.yaml`, `config.yaml` and `SOUL.md`, so restoring identical content yields the same hash. Private snapshots live in `BASE/revisions/<bot>/<hash>.json`; receipts append to `BASE/audit.jsonl`. Snapshots contain the original configuration and must remain private. Audit actor identifies the local OS user, not a remote MCP caller.

Health reports `unknown` for missing, malformed, stale, future-dated or dead-PID evidence. It does not claim API reachability or future admission from state-file evidence; `gateway_reachable` stays null without a probe. Update channel is returned when present in state or readable Hermes configuration. Job monitoring reads existing schedules and SQLite receipts, reporting execution and delivery separately. A completed execution with no delivery receipt is `unverified`. Missing required WAL sidecars fail closed rather than creating files. No scheduler, gateway, session or live profile migration is performed by installation of this source.

Wave 3 adds `create_bot_job`, `update_bot_job`, `pause_bot_job`, `resume_bot_job`, `run_bot_job`, and `retry_job_delivery` (`operate`), `list_bot_templates` and `preview_bot_update` (`read`), `create_bot_from_template` and `archive_bot` (`admin`), and `pause_bot` / `resume_bot` (`operate`). Mutations default to `dry_run=True`; job HTTP calls never provision keys. Optional `allowed_destinations` uses the same global/map/per-bot scope as model policy (absent means unrestricted; an empty list denies all destinations). Paused jobs cannot be run until explicitly resumed.

Job pins require both provider and model; `clear_model_pin=True` restores inheritance. Current Hermes HTTP handlers may discard model fields: the bridge returns `model_pin_unconfirmed` if response verification fails. The gateway may already have created or updated the routine; inspect it before running. A gateway implementation supporting these fields is required for successful HTTP job pinning.

Delivery retry reads only saved receipt content, allocates a separate attempt ID, records it in private `BASE/delivery_retries.db` before sending, and uses Hermes's delivery queue without invoking the LLM. The native delivery helper queues a new delivery in the profile's queue; source receipt lookup itself is read-only. Delivered, in-flight, missing-content and policy-blocked receipts are refused. Hermes often prunes terminal content; it cannot be reconstructed. Unknown retry outcomes require reconciliation before another attempt; no automatic retry is performed.

Templates (`mail-radar`, `t3-work-coach`, `release-watcher`) create isolated profiles without credential/session copying, persist explicit toolset restrictions (empty by default), and park drafts unless `enabled=True`. Schedules are returned as staged configuration, never automatically installed. Parking uses `gateway.parked`; it does not cancel in-flight work or disable stored schedules. Archive parks the profile, snapshots its prior revision and records metadata while preserving profile files and history. No service restart is performed.

SQLite reads use read-only connections. Listings contain stored rows, and hidden Bot Chat rows are candidates rather than verified canonical ownership. Pages can shift during concurrent changes. Reads return raw active rows; compression copies can repeat, display deduplication and compacted history are unsupported, and ambiguous lineage fails closed. SQLite schema and WAL availability affect reads.

Run focused synthetic tests on the VM with existing dependencies:

```sh
/home/ubuntu/.local/share/hermes-mcp-bridge/.venv/bin/python -m unittest -v test_bridge test_readonly_sqlite test_wave1 test_wave2 test_wave3
```

The SQLite tests read schema text from the installed Hermes source at `/home/ubuntu/.hermes/hermes-agent/persistence/sqlite/_schema_ddl.py` (falling back to the legacy `hermes_state_common.py`); all test databases and profiles are temporary. `test_hermes_synthetic.py` is an integration experiment importing Hermes internals; do not run it without separately establishing that imports cannot prepare dependencies or affect runtime state.

This repository stores source only. The VM runs a separate installed copy; commits and pushes do not deploy, update, or restart it. No runtime configuration, credentials, or databases belong here.

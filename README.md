# Hermes Bot Hub

Hermes Bot Hub is a private MCP bridge connecting ChatGPT → MCP bridge → Hermes on the host. It discovers local bot profiles, reads conversations directly from profile SQLite databases, and queries existing runs through the Hermes gateway. The bridge trusts locally owned profiles.

The ten MCP tools are `list_bots`, `list_conversations`, `read_conversation`, `ask_bot`, `send_to_conversation`, `get_bot_status`, `get_bot_run`, `get_bot_profile`, `create_bot`, and `update_bot`. Discovery, conversation listing and reading, local status snapshots, and existing run retrieval are implemented; run retrieval requires the gateway and can provision a profile API key. Both sending tools are blocked: session discovery can mutate metadata and admission can retarget a requested session. Status does not guarantee gateway availability or admission.

SQLite reads use read-only connections. Listings contain stored rows, and hidden Bot Chat rows are candidates rather than verified canonical ownership. Pages can shift during concurrent changes. Reads return raw active rows; compression copies can repeat, display deduplication and compacted history are unsupported, and ambiguous lineage fails closed. SQLite schema and WAL availability affect reads.

Run focused synthetic tests on the VM with existing dependencies:

```sh
/home/ubuntu/.local/share/hermes-mcp-bridge/.venv/bin/python -m unittest -v test_bridge test_readonly_sqlite
```

The SQLite tests read schema text from the installed Hermes source at `/home/ubuntu/.hermes/hermes-agent/hermes_state_common.py`; all test databases and profiles are temporary. `test_hermes_synthetic.py` is an integration experiment importing Hermes internals; do not run it without separately establishing that imports cannot prepare dependencies or affect runtime state.

This repository stores source only. The VM runs a separate installed copy; commits and pushes do not deploy, update, or restart it. No runtime configuration, credentials, or databases belong here.

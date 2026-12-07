# Devin Cloud Observability

Trace Devin Cloud turns and tool calls in [RawTree](https://rawtree.com) with OpenTelemetry. Find which tool took the most time, distinguish a shell exit code from a tool failure, and follow a turn back to its session. Metadata is the default; prompt, command, and tool response text are opt-in.

## Install

1. Install the [RawTree OpenTelemetry app](https://rawtree.com/docs/guides/opentelemetry) on the destination cluster. Choose a database and give the plugin a key scoped for ingestion there.
2. Save the key in Devin Secrets as `RAWTREE_API_KEY`. Don't paste the key into a manifest or commit it to Git.
3. In Devin **Customize → Plugins → Plugin settings → Edit manifest**, add the entry below to the appropriate list, preserving other entries. Start at personal scope. Replace the SHA placeholder with the full commit SHA of the reviewed revision of **`rawtreedb/devin-observability`** you want to install. Use `secret:org:RAWTREE_API_KEY` instead if the secret belongs to your organization.

```json
{
  "requiredPlugins": [
    {
      "source": "github",
      "repo": "rawtreedb/devin-observability",
      "sha": "<full commit SHA>",
      "env": {
        "RAWTREE_API_KEY": "secret:personal:RAWTREE_API_KEY",
        "RAWTREE_DATABASE": "devin",
        "RAWTREE_SERVICE_NAME": "devin-cloud"
      }
    }
  ]
}
```

4. Start a **new Devin Cloud session** and ask Devin to run a command. Wait for the turn to finish, then query the selected table. Running sessions keep the plugin and settings they started with. Don't enable two copies of the exporter in the same scope chain.

No local agent, Python packages, or Devin API key are required. The plugin uses Linux command hooks and Python 3's standard library. See [Devin's plugin guide](https://docs.devin.ai/product-guides/plugins) for installation scopes and secret references.

### Configuration

| Plugin environment variable | Default | Purpose |
| --- | --- | --- |
| `RAWTREE_API_KEY` | unset | Required for export. Without it, hooks do nothing, including no disk writes. |
| `RAWTREE_DATABASE` | `devin` | Selects the database via `x-rawtree-database`. |
| `RAWTREE_TRACES_TABLE` | unset → `traces` | Optional `x-rawtree-traces-table` override. Use 1–64 ASCII letters, digits or underscores, starting with a letter (e.g. `cloud_traces`, **not** `cloud-traces`). |
| `RAWTREE_SERVICE_NAME` | `devin-cloud` | Value of `resource.attributes.service.name`. |
| `RAWTREE_CAPTURE_MODE` | `metadata` | Only the exact value `content` enables text capture. |
| `RAWTREE_API_URL` | `https://api.rawtree.com` | Trusted HTTPS origin; the plugin appends `/otlp/v1/traces`. Redirects are not followed. Literal loopback HTTP is supported for local development. |

## What the traces mean

Each completed turn has an `invoke_agent devin` root. Turns in the same session share `attributes.gen_ai.conversation.id`, not a trace ID. Each observed tool completion emits an `execute_tool <name>` child. Compaction is a root event; no summary text is retained. The plugin doesn't observe model calls, tokens, ACUs, or a guaranteed final assistant reply.

- **Tool time:** `devin.tool.pairing=id` means matching hook call IDs; `name` means an unambiguous same-name pair when IDs were unavailable; `unmatched` means duration unknown, not instantaneous. `devin.turn.measured_tool_ms` counts overlapping observed intervals only once. Time outside those intervals is not model latency.
- **Outcomes:** `devin.tool_success=false` marks a reported tool failure. For `exec`, `devin.exec.exit_code` separately records a recognized terminal `Exit code: N` trailer in returned text. Missing means unknown, not zero. A tool can run successfully and return shell exit `7`.
- **Sizes:** `devin.prompt.bytes`, `devin.tool.output_bytes`, and `devin.tool.error_bytes` are UTF-8 byte counts, not token estimates. Counts include any shell wrapper in the returned string.

### Find slow turns

In the configured database, substitute your table for `traces` if needed:

```sql
SELECT traceId, attributes.gen_ai.conversation.id AS session_id,
       attributes.devin.turn.duration_ms AS turn_ms,
       attributes.devin.turn.measured_tool_ms AS measured_tool_ms,
       attributes.devin.turn.slowest_tool AS slowest_tool,
       attributes.devin.turn.tools_completed AS tools,
       attributes.devin.turn.tools_failed AS failed,
       attributes.devin.turn.nonzero_exits AS nonzero_exits
FROM traces
WHERE name = 'invoke_agent devin' AND resource.attributes.service.name = 'devin-cloud'
ORDER BY turn_ms DESC LIMIT 20
```

Open the `traceId` to inspect the child calls. Optional attributes appear only when observed; if a field has never been ingested, RawTree may not yet recognize its column name.

## Content capture (opt-in)

To investigate specific commands, add `"RAWTREE_CAPTURE_MODE": "content"` to the plugin's `env`. Use a destination with **restricted read access and appropriate retention**; a different table name alone is not an access control. Start a new session.

| Span | Optional text attributes | UTF-8 limits |
| --- | --- | --- |
| Turn root | `devin.content.prompt` | 8192 bytes |
| `exec` child | `devin.content.command` | 1024 bytes, whole or omitted |
| `read`, `write`, `edit` child | `devin.content.file_path` | 1024 bytes, whole or omitted |
| Completed tool | `devin.content.output`, `devin.content.error` | 4096 bytes each |

Candidate fields are screened **before** SQLite writes. The exporter omits fields containing the configured ingest key or recognized credential patterns, and fields over 32768 characters. When a command or selected path is withheld, its output/error are withheld too. Otherwise prompt/output/error text may be truncated at UTF-8 boundaries. The serialized content budget is 64 KiB per turn. No arbitrary tool-input objects or environment dumps are collected, but tool output can itself contain source code, personal data or secrets. Filtering is best effort, **not a guarantee**.

Example: on a content-enabled destination, find measured `exec` calls by duration:

```sql
SELECT traceId, attributes.devin.content.command AS command,
       attributes.devin.exec.exit_code AS shell_exit,
       (toFloat64(endTimeUnixNano) - toFloat64(startTimeUnixNano)) / 1000000 AS duration_ms
FROM traces
WHERE name = 'execute_tool exec' AND attributes.devin.tool.pairing IN ('id', 'name')
ORDER BY duration_ms DESC LIMIT 20
```

To opt out, remove `RAWTREE_CAPTURE_MODE` or set it to `metadata` for new sessions. Metadata workers cannot send queued content batches. Re-enabling content for the same destination can retry them. Opting out does not delete already stored data.

## Delivery and troubleshooting

**Custom table rejected, default works:** RawTree validates the OTLP header before inserting. A name such as `cloud-traces` gets HTTP 400 even if quoted as a SQL identifier later. Set `"RAWTREE_TRACES_TABLE": "cloud_traces"` in the plugin entry, save, and start a **new** Devin session. This config change works on v0.1.0 as well. From v0.1.1, invalid names are rejected locally with a value-free stderr diagnostic before queueing. The exporter never renames a table or falls back to `traces` on invalid input. Previously rejected batches are terminal; verify with a fresh completed turn.

Hooks append to a private SQLite queue at `~/.devin-observability-v1/queue.sqlite` (directory `0700`, files `0600`). `Stop` seals the turn and starts a detached sender. Network I/O is outside the foreground hook. Repeated `Stop` does not normally resend an acknowledged batch, but if an acknowledgement is lost the same span IDs can arrive twice. Delivery is best effort, not exactly once.

- Hooks skip malformed inputs and payloads over 1 MiB. Up to 512 tool/compaction records per turn are kept; `devin.events_dropped` reports known per-turn overflow. Observations can also be lost to lock contention, a full queue, a missing `Stop`, or sandbox shutdown.
- The DB is bounded to 4096 pages (normally 16 MiB plus transient journal). State older than seven days is pruned incrementally on new events, not by an idle timer. Content awaiting delivery is private to the sandbox user, not isolated from other code running as that user.
- Retryable failures are retried on a later `Stop` after backoff, with at most six recorded attempts. Partial rejection is terminal. If nothing arrives, check for a new session, secret availability, database/table selection, and a completed turn. Inspect counts without exposing content:

```sh
python3 - <<'PY'
import sqlite3
from pathlib import Path
p = Path.home() / '.devin-observability-v1/queue.sqlite'
if p.is_file():
    with sqlite3.connect(p.as_uri() + '?mode=ro', uri=True) as db:
        print(db.execute('SELECT state, count(*) FROM turns GROUP BY state').fetchall())
PY
```

`open` means waiting for `Stop`; `ready` means queued or retrying; `sent` means acknowledged. `warning`, `partial`, `rejected`, and `exhausted` are terminal receiver/delivery outcomes. To disable the plugin, remove the entry for new sessions; revoke the ingest key if writes from existing sessions must stop immediately.

## Development

Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` on Linux. Tests execute the installed hook commands against a loopback OTLP collector and a temporary home. No Devin or RawTree credentials needed.

[Apache License 2.0](LICENSE)

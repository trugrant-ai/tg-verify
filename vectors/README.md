# TruGrant golden test vectors

Contract version: see `VERSION`. These files are the contract (TruGrant interface contract,
section 15): every piece must give exactly the results in `expected.json`.

- Source of truth: `trugrant/vectors/`. `tg-verify/vectors/` is a byte-exact copy, minus
  `gen/`, the generator's source.
- Made by `trugrant/vectors/gen` (`cargo run -p tg-vectors-gen -- vectors`). Never edit by
  hand: a change to a vector is a change to the contract (contract 2.4).
- `MANIFEST.sha256` lists the SHA-256 of every file here (except itself), in `sha256sum`
  format. CI in both repos checks it.
- Test keys are published software keys (contract 15.2). Never use them anywhere real.
- `keys/` holds the fixed RSA test keys for RS256 passkeys (contract 20.20 K4): approver-rsa-1
  (2048 bits, e = 65537, the valid one), approver-rsa-short (1024 bits) and approver-rsa-e3
  (e = 3), both made to be refused. RSA keys cannot come from a seed, so the generator reads
  these files and copies them here unchanged.
- How a verifier reaches each expected result (check order, `seq` and failure codes) is
  in `trugrant/docs/vector-rules.md`.

## Layout: `<area>/<case>/`

| Area | Files | What it tests |
|---|---|---|
| encoding | `input.json`, `canonical.json`, `expected.json` (`times.json` for time-format) | JCS (contract 3.2), time format (3.3) |
| entries | `body.json` (exact bytes), `stored.json` (5.6 cases), `expected.json` | entry bodies (5), as an accepting reader sees them |
| sqs | `message.json`, `expected.json` | entry message envelope (14, and the lab's direct path 19.6) |
| signer | `state.json`, `request.json`, `expected.json` | checkpoint signing requests (8.1) against the signer's stored state |
| chain, checkpoint, approval, passkey, export | `export.jsonl`, `public-keys.json`, `expected.json` | chains (6), checkpoints (7), approvals (4.3), passkey bindings (4.6), export (10) |
| bundle | `current.json`, `trusted_keys.json`, `response.json`, `expected.json`; `secret-*` cases: `input.json`, `expected.json` | the Gate's checks on a new rules bundle (12.5) in the order of 20.8 s; Mandate's secret-value check (20.8 s) |
| policy | `bundle.json`, `input.json`, `expected.json` | decide() (plan 8.1, 20.8; limit scopes and counters_used keys 20.24, marks DP-9 and 20.28, the deny-rate trip 20.29): `expected.json` is the Decision without `trace`; every rule's `cedar` is the compiler's exact output |
| tighten | `bundle.json`, `overlays.json`, `input.json`, `expected.json` | tightening overlays over the bundle in force (20.62, FN-21): forbid, hold, disable_allow and limit overlays, each only taking allows away; `expected.json` is `{"decision"` (the Decision without `trace`), `"in_force"`, `"refused"}` (tighten_ids, sorted); an overlay rule whose `cedar` is not the compiler's, or whose id is not `t:<tighten_id>`, is refused |
| deny-messages | `messages.json`, `bodies.json` | the agent-facing deny body (plan 5.1): a fixed message per reason code (20.29), and each code's body as exact JCS bytes |
| llm | `table.json`; `requests/<case>/input.json`, `expected.json`; `usage/<case>/input.json`, `expected.json` | the LLM gateway's versioned request table and parser (20.31, GR-18: fields, agent and hosted tool types, `provider_tools`, refusals named `endpoint:`, `body`, `missing:`, `field:`, `tool_type:`), and usage and cost from JSON and streamed responses (FO-1) |
| capability-urls | `input.json`, `expected.json` | links that carry their own access (20.32, DP-10): built-in and profile patterns, strip mode, count and hosts |
| gate-mandate | `witness_keys.json`, `genesis.json`, `keys-<n>.json`, `bundle.json`, `expected.json`; samples: `event.txt` or `request.json` | the Gate's genesis check (13.0), key-change walk (13.0a), bundle check with the keys it trusts (12.5), control-stream framing (13.1) and heartbeat (13.2) |
| bundle-start | `genesis.json`, `customer_keys.json`, then `newest.json` and `prev.json` (a fresh start) or `in_force.json` and `bundle.json` (the next version), `expected.json` | the bundle chain a signed-only Gate checks (20.148): a signed bundle's `prev_signed` against how the bundle before came; `expected.json` is `{"ok": true, "hash", "base"}` or `{"ok": false, "error"}` |
| verify | `<area>--<case>/` copies of every record case above | tg-verify end to end (11.7) |
| tlog | `hashes/`, `tree/<n>-leaves/`, `batch/<case>/`, `log-entry/<case>/`; `verify/<case>/`: `export.jsonl`, `public-keys.json`, `anchors.json`, `expected.json`; `check/<case>/`: plus `batches/<seq>.json` | the public transparency log (20.145, OB-17): salt, tags and batch trees, the batch signature, the log entry check, tg-verify `--tlog` (V5) and the fork check of `tg tlog check` |
| vet | `tools.json`, `expected.json`; `compare/` and `text-hold/` also `approval.json` | the MCP server tool list fingerprint (20.130 a, GR-26): `hash` of the list and of each tool, and each tool's state against an approval; `text-hold` (20.242, GR-26 n): description-only tools as "text", the tool served for each and the hashes the Gates are told |
| protocols | `sql/postgres.json`, `sql/mysql.json`: `dialect`, `schema`, `cases` [{`statement`, `expected`}] | the SQL statement table of the db channel (20.172 b, GR-13): each text is an action (`class`, `verb`, `main_table`, `tables`), passed (`pass`), refused (`reason`, `detail`) or empty |
| protocols | `k8s/requests.json`: `cases` [{`method`, `path`, `query`, `expected`}]; `k8s/pod_risk.json`: `cases` [{`body`, `pod_risk`}]; `ssh/commands.json`: `cases` [{`command`, `expected`}] | the Kubernetes request table (20.172 c): each request is discovery, unparsed or a resource request (`verb`, `group`, `resource`, `subresource`, `namespace`, `name`, `tool_or_operation`, `target`, `access`), and a pod body's risky settings; the SSH command table (20.172 d): each command line is `argv`, complex (`at`, the first character that made it so) or empty |
| protocols | `k8s/writes.json`: `cases` [{`name`, `body`, `params`}]; `sql/functions.json`: `dialect`, `schema`, `cases` [{`statement`, `functions`}] | GR-39 (20.172 f): the rule params of a Kubernetes object being written (`kind`, `object_namespace`, `images`, `images_pinned`, `privileged`, `allow_privilege_escalation`, `host_network`, `host_pid`, `host_ipc`, `host_path`, `host_paths`, `capabilities`, `service_account_name`, `run_as_user`), or `"unparsed"` when a read field has the wrong type; the functions a SQL statement calls (lower case, as written, sorted) |
| gate-mandate (20.80) | `heartbeat-sightings*/heartbeat.json`, `sample-block/event.txt`, `expected.json` | Gate discovery sightings on the heartbeat and the Block event (ID-6): the checks Mandate applies and each sighting's key |
| content | `input.json`, `expected.json` | content checks with the built-in detectors (20.73, DP-5; 20.74, DP-8): the hits, what the filters do, and the answer as the agent gets it or the model request as it goes upstream |
| provenance | `input.json` (`kind` mcp_result, http_result, prompt with `endpoint`, or params; `body` or `body_text`), `expected.json` | context provenance part hashes (20.75 a, b, DP-6): each text over 64 characters, SHA-256 of its exact UTF-8 bytes, each once in the order met |
| policy-list | `bundle.json`, `input.json` (`agent_id`, `person_groups`, `chain`, `server`, `tools`, `changed`), `expected.json` | the tools an agent sees in a list (20.84, GR-9): `visible` names and `hidden` {name: why} |
| a2a-card | `input.json` (`card`, `jwks`, `approved_hash`), `expected.json` | a remote A2A agent card check (20.137 b, ID-22): `ok` with the card hash (SHA-256 of the JCS of the card without `signatures`), else `agent_card_unsigned`, `agent_card_unknown` (no signature verifies, as JWS with a detached JCS payload, under a key of the set) or `agent_card_changed` |
| memory | `input.json` (`mark`, and `result`, `params` or `request_path`), `expected.json` | memory_ref of a marked memory call (20.76 b, c, DP-7): the item ids at the mark's item_id_path, each once, at most 100; `id_missing` when none |
| gate-mandate (20.97) | `undo-approved-<case>/`: `event.json`, `people_keys.json`, `webauthn.json`, `context.json`, `expected.json` | the Gate's checks on UndoApproved (CO-8): admin passkey approvals of kind `undo` naming the undo, the write's result and the undo action's hash, within the hour |
| dpop | `input.json` (`proof`, `htm`, `htu`, `access_token`, `now`, `bound_jkt`, `seen_jtis`), `expected.json` | DPoP proofs (20.173, ID-15 Full; RFC 9449): `{"ok": true, "jkt"}` (the RFC 7638 thumbprint) or `{"ok": false, "reason"}` (`dpop_invalid`, `credential_replayed`) |
| guard | `reduce/<case>/`: `input.json` {`value`}, `expected.json` {`reduced`}; `apply/<case>/`: `input.json` {`decision`, `status`, `verdict`, `agent_guard`, `outage_mode`, `hold_ttl_s`}, `expected.json` {`decision`, `outage_mode`, `notify`}; `answer/<case>/`: `input.txt`, `expected.json` {`valid`, `verdict`} | the guard model (20.70 GR-7, 20.35 GR-16): a param value as the guard sees it, the guard's answer applied to a Decision (never looser), the model answer check |
| cap | `input.json` (`token`, `jwks`, `expect` {`iss`, `aud`, `op`, `params`, `now`}, `seen_jtis`), `expected.json` | Single-use capability tokens (20.181 a, ID-17): `{"ok": true, "claims"}` or `{"ok": false, "reason"}` (`cap_invalid`, `cap_expired`, `cap_wrong_aud`, `cap_params_changed`, `cap_replayed`) |
| samples | `samples.json` | the contract's samples, regenerated with the 15.2 keys |

`expected.json` for record cases holds `exit`, `result`, `check`, `seq`, `line` and `code` (contract 11.7).
For PASS it also holds `stdout`, the counts and `notes`. For other results it holds `stdout_prefix`.
Chain cases that pass also give `size`, `head`, `key_head` and `key_count`.
For `signer`, `expected.json` holds `status` and either `response` and `state_after` (200) or
`error`, the contract 3.10 code. The rules are in `trugrant/docs/vector-rules.md` section 10.
For `entries` and `sqs`, `code` is the error code an accepting service returns (contract 3.10).
`verify_code` is what tg-verify reports for the same bytes.
For `bundle`, `expected.json` is `{"ok": true, "hash"}` or `{"ok": false, "error"}`; response cases
require signatures (the lab's unsigned path, 19.3, is a Gate test, not a vector).

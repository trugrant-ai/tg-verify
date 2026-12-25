# TruGrant record and export format

> **This document is the public specification of the TruGrant record and export format.**
> Everything a verifier needs is here and in `vectors/`. It is taken from TruGrant's internal
> interface contract, so it keeps that contract's section numbers ("contract 15.2", "8.4"
> and so on). Where a number points outside this document, the section is internal and is not
> needed to verify a record; if this document and the golden vectors ever disagree, please
> report it (see [SECURITY.md](../SECURITY.md)).

This is the published format that tg-verify reads: an export file and a public-keys file. It is
sections 3 to 7, 10 and 11 of the TruGrant interface contract, version 1.7, copied word for word,
plus the lab note in 19.1, the report rules in 20.1, 20.2, 20.23 and 20.61, the distrust rules of
20.211 a, the RS256 passkey rules of
version 1.9 (20.20, in 3.4 and 3.6 below), and the transparency log's optional check V5 of
version 1.37 (20.145). Section numbers inside the text, such as "plan 6.4" or "8.4", point to
the TruGrant design plan and to other contract sections that are not published here. The
samples use the published test keys (contract 15.2), which are also in `vectors/samples/samples.json`.

Golden vectors: `vectors/` (it cites the same internal section numbers). It is a byte-exact copy of the vectors in the trugrant repo, and
`vectors/MANIFEST.sha256` lists every file. See `vectors/README.md` for the layout.

Rules that decide which check, seq and code a verifier reports are in "Verification details"
at the end (part of the contract since 1.7; section 20.1 wins where they differ).

```text
======================================================================================
3. ENCODING RULES (apply everywhere)
======================================================================================
3.1 JSON: UTF-8, no byte order mark.
3.2 Canonical form (plan 5): anything hashed or signed is JCS, RFC 8785.
  - Integers only. Every number must be an integer with absolute value <= 2^53 - 1 (larger
    numbers cannot be written exactly in JCS). Floats, NaN, exponents: refuse.
  - No duplicate keys; no lone UTF-16 surrogates. Refuse either.
  - Rule E (PINNED HERE): when a hashed or signed object crosses a boundary (SQS message,
    signer request, Witness request, bundle fetch, export file, approval), it travels as a
    JSON string holding its exact JCS text (type JCS-str), never as a nested object. The
    receiver hashes or checks the UTF-8 bytes of that string as given. The export file
    already works this way (plan 6.6); this rule makes every boundary the same.
  - Receivers that ACCEPT new objects into the record or sign them (the log assembler, the
    signer, the Witness) check that the bytes are already JCS: parse, re-encode as JCS,
    compare bytes; different = refuse with not_canonical. tg-verify never re-canonicalizes
    (plan 6.6): it hashes what it is given.
3.3 Time: RFC 3339, UTC, milliseconds, exactly "YYYY-MM-DDTHH:MM:SS.mmmZ" (24 chars),
  e.g. "2026-12-14T15:00:04.217Z". Any other form: refuse.
3.4 Binary: hashes are lowercase hex (hex32). Everything else is base64url without padding
  (b64u): signatures, public keys, credential ids, WebAuthn fields, COSE keys.
  - Public keys "spki": DER SubjectPublicKeyInfo, b64u. (Plan 6.7 writes "<b64>"; plan 5's
    general rule makes it base64url without padding. Listed in 17.)
  - ECDSA signatures: DER (ASN.1 SEQUENCE of r, s), exactly as AWS KMS returns them, strict
    DER. Verifiers accept both high-S and low-S values (KMS does not normalize S).
  - WebAuthn ES256 signatures: DER. EdDSA (Ed25519): raw 64 bytes. RS256: raw, exactly
    the key's modulus length in bytes (20.20).
3.5 Prefixes (domain separation). Exact bytes, ASCII:
    Used for            Bytes before the data                         Source
    entry chain         "TG-ENTRY-V1" 0x00                             plan 6.1
    key chain           "TG-KEY-V1" 0x00                               plan 6.1
    checkpoint sig      "TG-CHECKPOINT-V1" 0x0A ("\n")                 plan 6.4
    Witness cosig       "TG-COSIGN-V1" 0x0A                            plan 6.4, 5.7
    rules bundle sig    "TG-BUNDLE-V1" 0x0A                            plan 5.3
    resume/unsuspend    "TG-ORDER-V1" 0x0A                             PINNED HERE (17)
    passkey binding     "TG-REGISTER-V1" 0x0A                          PINNED HERE (17)
  A signature made with one prefix never checks under another. Later sections add the
  prefixes a verifier also needs (contract 1.37, 1.118, 1.282):
    agent passport      "TG-PASSPORT-V1" 0x0A                          20.144 b
    task mandate        "TG-MANDATE-V1" 0x0A                           V-11
    tlog salt           "TG-TLOG-SALT-V1" 0x00                         20.145 a
    tlog tag (HMAC)     "TG-TLOG-TAG-V1" 0x00                          20.145 a
    tlog leaf commit    "TG-TLOG-LEAF-V1" 0x00                         20.145 a
    tlog batch sig      "TG-TLOG-BATCH-V1" 0x0A                        20.145 b
  and a sealed field's AES-GCM AAD is "TG-SEAL-V1" 0x0A (20.33 c; not a signature; a
  verifier needs no key and never opens a sealed field). TruGrant's other internal prefixes
  never sign or hash anything in an export, a public-keys file, a passport or a mandate.
3.6 Algorithm tags
    "ECDSA-P256"   ECDSA on NIST P-256 with SHA-256 (KMS key spec ECC_NIST_P256, signing
                   algorithm ECDSA_SHA_256).
    "ML-DSA-65"    FIPS 204 ML-DSA-65, pure mode, empty context (20.113 a). spki: DER
                   SubjectPublicKeyInfo with the OID 2.16.840.1.101.3.4.3.18 and the
                   1,952-byte public key (RFC 9881); sig: the 3,309-byte FIPS 204 encoding.
                   KMS key spec ML_DSA_65, signing algorithm ML_DSA_SHAKE_256 (RAW up to
                   4,096 bytes, else EXTERNAL_MU: the signature is the same pure ML-DSA-65
                   signature over the message either way).
    A signature checks only under a key of the same alg. A tenant adds its ML-DSA-65 key by
    a normal key.change (20.113 c): from the checkpoint after the one covering that entry,
    every checkpoint carries one signature per key in force, both algs.
    WebAuthn passkeys use COSE numbers: -7 ES256, -8 EdDSA, -257 RS256 (RSASSA-PKCS1-v1_5
    with SHA-256). Mandate offers them in that order of preference (20.20).
    RS256 keys (20.20): modulus 2048 to 4096 bits inclusive, public exponent 65537 only.
    Verification is construct-and-compare: build the expected PKCS#1 v1.5 encoding of
    SHA-256(authenticator_data || SHA-256(client_data_json)) and compare it to the
    signature raised to e mod n; no parsing of the decoded block. A key outside these
    rules, or whose COSE alg differs from its entry's "alg", fails 4.3 c.
3.7 Signature objects
    sig   = {"kid": str, "alg": str, "sig": b64u}
    cosig = {"wid": str, "kid": str, "alg": str, "sig": b64u}
3.8 Identifiers (PINNED HERE): tenant, person_id, agent_id, session_id, hold_id, review_id,
  rule ids, limit ids, approver set ids, wid: opaque ASCII strings, 1 to 64 chars from
  [A-Za-z0-9._:-]. Customer kid = the full AWS KMS key ARN (<= 256 chars). Witness kid:
  opaque, same charset, <= 64 chars. Gate instance ids: see 14.2.
3.9 Entry reference (PINNED HERE, see 17 Q1): entry_ref = origin + "/" + origin_seq, e.g.
  "gate:g1-4c9e/17". It names an entry before its seq is known (the assembler assigns seq
  later). Mandate can always turn an entry_ref into a seq.
3.10 Errors from every internal HTTP API (PINNED HERE): HTTP status + body
  {"v":1,"error": str (stable code), "message": str (for people)}. Codes are listed per API.

======================================================================================
4. APPROVAL STATEMENTS AND WEBAUTHN ASSERTIONS
======================================================================================
4.1 Statement: the JCS object a person signs with a passkey. Challenge given to the
  authenticator = SHA-256(statement bytes) (plan 9.2 F2); in client_data_json it appears as
  b64u of those 32 bytes.
  Common fields: {"v":1, "tenant": str, "kind": str, "decision": "approve"|"deny",
                  "person_id": str, "time": time}
  Kinds:
    "hold"        + "hold_id": str, "action_hash": hex32                  (plan 9.2 F2)
    "bundle"      + "version": int, "bundle_hash": hex32 (decision approve only) (plan 8.4)
    "order"       + "order_hash": hex32 = SHA-256 of the order body (8.4)   PINNED HERE
    "passkey_add" + "binding_hash": hex32 = SHA-256 of the binding (8.5)    PINNED HERE
    "key_change"  + "change_hash": hex32 = SHA-256(JCS(change)) (5.3)       PINNED HERE
    "suspend"     + "agent_id": str (emergency page, plan 5.8; decision approve only)
                                                                          PINNED HERE
  A suspend statement can be replayed harmlessly (it only tightens), so it has no expiry.
  Later kinds (each "decision approve only"; a verifier checks them as any approval, 4.3):
    "drill"       + "drill_id": str, "drill_kind": str, "timer_s": int (20.42 a)   1.24
    "siem_sink"   + "sink_id": str, "destination_hash": hex32 (20.67 g)            1.52
    "retention"   + "entries_days": int, "sealed_days": int (20.68 a)               1.53
    "legal_hold_release" + "hold_id": str (20.68 d)                               1.53
    "staff_access" + "access_id": str (20.39 b)                                    1.56
    "privacy_erase" + "request_id": str, "seqs_hash": hex32 (20.143 f)              1.112
    "bypass_test" (1.23, 5.3 below) and "recovery_verify" (V-6) as their sections say.
  1.27: kind "bundle" gains "purpose": "publish" | "shadow" (absent = "publish").
4.2 Approval object (what travels and what is recorded):
  {"statement": JCS-str,
   "webauthn": {"credential_id": b64u, "authenticator_data": b64u,
                "client_data_json": b64u (the exact bytes the browser produced),
                "signature": b64u},
   "person_id": str}
4.3 Checks (tg-verify V4, the signer, the Gate re-check, Mandate):
  a client_data_json parses; "type" = "webauthn.get"; "challenge" = b64u(SHA-256(statement
    bytes)); "origin" is in genesis webauthn.origins.
  b authenticator_data[0..32] = SHA-256(rp_id from genesis); flags: UP (bit 0) and UV (bit 2)
    set.
  c signature checks over authenticator_data || SHA-256(client_data_json) with the
    credential's public key (COSE), algorithm from the key.
  d the credential is registered (tg-verify: a passkey.add earlier in the log, not removed
    by an earlier passkey.remove, whose binding checks per 4.6; signer and Gate: present in
    the current bundle's people_keys).
  e the person owns the credential: the statement's person_id and the approval object's
    person_id both equal the person_id that registered that credential (tg-verify: from its
    passkey.add; signer and Gate: from people_keys). Every reader checks this (17 Q8).
  f (signer, Gate, Mandate) the statement's tenant is this tenant and its other fields
    match what is being approved.
  Sign count is not checked (passkeys often report 0).
4.4 Sample (real hash; the action is the one in 5.4):
  statement bytes:
  {"action_hash":"b693d209eac043f9f31f912a67f1a8a1f550b9c465f88cd1785f6b7e02f3193c","decision":"approve","hold_id":"h_01","kind":"hold","person_id":"p_ana","tenant":"lab1","time":"2026-12-14T15:02:00.000Z","v":1}
  challenge in client_data_json: "oUUbwmcZPJnhuuqqK8mzd0d02g3JOnrrqu8GDhw0muU"
4.5 Vectors (vectors/approval/): valid-es256, valid-eddsa; bad: forged-signature,
  challenge-mismatch, type-create (webauthn.create), wrong-origin, wrong-rp-id-hash,
  uv-missing, up-missing, credential-unknown, credential-removed-before,
  approval-before-passkey-add, owner-mismatch (statement person_id is not the
  credential's owner), approval-person-mismatch, statement-not-canonical (signer/Mandate refuse; tg-verify
  hashes as given and so fails the challenge check only if it differs).


4.6 Passkey binding (17 Q7). The signer signs a binding (8.4) for every passkey it registers,
  and the passkey.add entry carries the binding and its signatures. Checks (tg-verify V4;
  Mandate before it writes the entry):
  a binding is JCS, kind "passkey_binding", and its tenant, person_id, roles,
    credential_id, public_key_cose and alg equal the passkey.add fields.
  b every signature present checks over "TG-REGISTER-V1\n" || binding bytes.
  c the signatures cover every customer key live at the passkey.add's seq s, or every key
    live just before the last key.change below s (the signer may sign just before a
    handover). "Live at x" = added by a key entry at seq < x and not retired by one at
    seq < x. This uses key entries only, so a range export (with its key prelude) can
    always check it.
  The genesis first_admin has no binding: the first checkpoint's signatures cover it.
  Vectors (vectors/passkey/): binding-valid, binding-valid-across-handover; bad:
  binding-missing, binding-bad-signature, binding-field-mismatch (roles differ),
  binding-signed-by-retired-key, binding-wrong-prefix.

======================================================================================
5. RECORD ENTRIES (plan 6.1 to 6.3)
======================================================================================
5.1 Body: one JCS object. Common fields, all required:
  {"v":1, "tenant": str, "type": str, "time": time, "origin": str, ...type fields}
  origin: "gate:<instance>" | "mandate:<instance>" | "signer:<instance>" (14.2, 17 Q12).
  The body has no seq; the assembler assigns seq (0 = genesis).
5.2 Entry types. "Lab" says whether the lab build writes it.
  Key entries (also in the key chain, 6.2):
  genesis (Lab: yes; always seq 0)
    customer_keys: [{kid, alg, spki}], witnesses: [{wid, kid, alg, spki}],
    witness_threshold: int, webauthn: {rp_id: str, origins: [str]},
    first_admin: {person_id, roles: [str], credential_id: b64u, public_key_cose: b64u,
                  alg: int (COSE), idp_proof_ref: str},
    checkpoint_policy: {every_entries: int, every_seconds: int}
    (field name first_admin: PINNED HERE; plan says "first admin passkey")
  key.change (Lab: in vectors; not used in the lab tenant)   fields PINNED HERE (17 Q6)
    change: {add_customer_keys: [{kid, alg, spki}], retire_customer_kids: [str],
             add_witnesses: [{wid, kid, alg, spki}], retire_witness_kids: [str],
             witness_threshold: int?}
    approved_by: [entry_ref]   (approval entries of kind key_change naming
                                change_hash = SHA-256(JCS(change)))
    Mandate sends those approval objects to the signer with the checkpoint request that
    covers the key.change (8.1, 17 Q6). Takes effect as 7.4 says.
  passkey.add (Lab: yes)
    person_id, roles: [str], credential_id: b64u, public_key_cose: b64u, alg: int,
    idp_proof_ref: str, approved_by: [entry_ref] (admins only; empty otherwise),
    binding: JCS-str (8.4), binding_sigs: [sig]       (17 Q7; checked per 4.6)
  passkey.remove (Lab: yes)
    person_id, credential_id: b64u, reason: str
  Other entries:
  action.decision (Lab: yes)
    action: {..} (5.3, as an object inside the body) | null,
    action_stored: {"ref": str, "bytes": int}? (only when action is null; 5.6),
    action_hash: hex32,
    outcome: "allow"|"deny"|"hold"|"notify"|"wait" ("wait": 1.149, 5.2 a), reason: str?,
    rule_ids: [str],
    bundle_version: int, autonomy: "observe"|"advise"|"act_with_approval"|"act_on_own",
    counters_used: {<limit_id>: int}, mode: "enforce"|"monitor", hold_id: str?,
    review_id: str?
    reason (PINNED HERE): a code from plan 5.1, or null when the outcome is allow, notify,
    or a hold set by a matched rule (rule_ids then name the rules).
    counters_used (PINNED HERE): per limit id, the running total BEFORE this call, so
    Explain can replay decide() exactly.
  action.result (Lab: yes)
    action_hash, status: "ok"|"error"|"unknown", upstream_code: int?, records: int,
    bytes_in: int, bytes_out: int, tokens_in: int, tokens_out: int, cost_micros: int,
    decision_ref: entry_ref     (status values and decision_ref: PINNED HERE; "unknown"
                                 is the assembler's "result unknown", plan 11.1)
  Fields below are PINNED HERE (the plan names these types only):
  hold.created (Lab: yes)   hold_id, action_hash, decision_ref: entry_ref,
                            approver_set: str, required: int, expires_at: time
  hold.released / hold.denied (Lab: yes)   hold_id, approval_refs: [entry_ref]
  hold.expired (Lab: yes)   hold_id
  approval (Lab: yes)       statement: JCS-str, webauthn: {..} (4.2), person_id
  review.opened (Lab: yes)  review_id, decision_ref, reviewers: str (approver set id),
                            window_ends: time
  review.fine / review.flag (Lab: yes)   review_id, person_id
  bundle.signed (Lab: yes)  version: int, hash: hex32, approval_refs: [entry_ref]
  agent.suspend (Lab: yes)  agent_id, reason: str, by: str (person_id | "limit" |
                            "review" | "emergency"); when by = "emergency" also
                            approval (the signed suspend statement) and received_at
                            (when the Gate received it) (20.17)
  agent.unsuspend (Lab: yes)   agent_id, order_hash: hex32
  account.halt / account.resume (after lab)   by / scope, order_hash
  session.end, owner.lapsed, limit.trip, containment.auto (after lab)
  seal.key (after lab; plan 6.2 lists kid, wrapped data key, key ARN, valid window)
  admin.action (after lab; plan 6.2 lists actor, what, target, before_hash, after_hash)
  Fields for the "after lab" types are fixed in a later contract version before those steps.
5.3 Structured action (plan 6.3). action_hash = SHA-256(JCS(action)).
  {"agent_id": str, "on_behalf_of": {"person_id": str, "idp_sub": str}?,
   "session_id": str, "channel": "mcp"|"http"|"llm", "server_or_service": str,
   "tool_or_operation": str, "access": "read"|"write", "target": str,
   "params": {..} (sealed fields become {"sealed":{"kid","nonce","ct"}}, after lab),
   "volume": {"records": int, "bytes": int}, "data_classes": [str],
   "llm": {"provider","model","max_tokens": int,"est_cost_micros": int}?,
   "chain": [] (Full), "trace": null (Full)}
  All keys are present; absent values are null (so the hash never depends on a writer
  leaving a key out). PINNED HERE. The one exception is inside "llm": "prompt_hash" (5.3 a).
  1.20 (contract 20.33): a sealed param is {"sealed": {"kid", "nonce", "ct"} | null,
  "class": str|null, "length": int}; seal.key entries carry kid, key_arn, wrapped_key,
  encryption_context, valid_from and valid_until. A verifier hashes the sealed form as
  recorded and needs no key (vectors verify/export--sealed-fields).
  1.21 (contract 20.34): bypass_test.broker {agent_id, target, run_id} and
  bypass_test.result {agent_id, target, run_id, attempts: [{route, source, value_fp,
  outcome, status}]} record the bypass self-test; admin.action carries actor, what,
  target, before_hash and after_hash. A verifier treats them as any other entry.
  1.22 (contract 20.42, FN-27): drill.start (drill_id, kind, by, timer_s, duration_s,
  real_s, gates) and drill.end (drill_id, kind, start_ref, ended, result, steps) are
  ordinary entries from origin mandate; a verifier hashes them like any other and needs
  nothing new (vectors verify/export--drill-entries).
  1.23 (contract 20.34, Mo's decisions of Dec 19): bypass_test.broker may carry
  "refused" (a route b hand-out refused for want of the start's passkey approval); an
  attempt's outcome may be "not_run"; admin.action "what" is "checklist.<state>" (done,
  not_done, not_applicable) with hashes over the target's {item: state}; an approval may
  approve a "bypass_test" statement {agent_id, run_id, targets}, checked as any approval
  (vectors verify/approval--valid-bypass-test). value_fp is the first 8 hex characters of
  a SHA-256 of the value, never characters of the value.
  1.24 (contract 20.42 a, e): a production tenant's drill carries the starter's approval
  of a "drill" statement {drill_id, drill_kind, timer_s}, and drill.start names it
  (approval_ref); the record-lag setting writes admin.action "settings.record_lag". A
  verifier checks the approval as any other (vectors verify/export--drill-approved).
  1.25 (contract 20.53, FN-18 keys flip): a tenant's customer key moves to another
  account and back by two ordinary key.change entries (the second adds again a kid the
  first retired). A verifier applies key events in order (5.3), so the kid is in force
  again from the second change, and the public-keys file lists it twice (valid_from_seq
  of each add); nothing new to check (vectors verify/export--key-flip-there-and-back).
  1.29 (contract 20.42 a, f): a refused drill start is an entry, type "drill.refused":
  by (person_id), via ("console" or "cli"), reason (a code such as passkey_required or
  drill_running), kind, and timer_s and approval_ref when there are. Not a key entry and
  no approval of its own: a verifier chains and hashes it as any other entry; nothing
  new to check (vectors entries/valid-drill-refused, entries/valid-drill-refused-approved).
  1.30 (contract 20.57): an action.decision may carry "rule_trial": {"trial_rules",
  "outcome", "reason", "rule_ids"} or {"trial_rules", "error"}, what the decision would
  have been with the bundle's rules on trial in force. Like "shadow", it is part of the
  body and hashed with it; a verifier checks nothing new in it (vectors
  entries/valid-action-decision-rule-trial). New policy vectors (rule fields access, mode
  and mode_until; hold and notify rules apply only under an allow rule) are for decide()
  implementations, not for the verifier.
  1.31 (contract 20.58, ID-10 periodic owner review): two entry types. "agent.review":
  agent_id, person_id (the owner), outcome ("confirmed" or "retire"), agent_hash,
  bundle_version, rule_ids, and note when given. "agent.review_overdue": agent_id,
  owner_person_id, reason ("due", "idle" or "retire"), flagged_at, due_at. The schedule
  change writes admin.action "settings.reviews". None is a key entry or carries an
  approval: a verifier chains and hashes them as any other entry; nothing new to check
  (vectors entries/valid-agent-review, valid-agent-review-retire,
  valid-agent-review-overdue, valid-admin-action-reviews). The policy vectors
  review-overdue-* and the reason code review_overdue are for decide() implementations.
5.2 a The Agent Action Capsule, field by field (the layout as of contract 1.315).
  An action.decision, its structured action (5.3) and the action.result that names it
  (decision_ref). Key order is JCS order (3.2); the body is hashed as given (6.1).
  action.decision, always present (5.2): v, tenant, type, time, origin (5.1); action
    (object, or null with action_stored, 5.6); action_hash; outcome; reason (string or
    null); rule_ids; bundle_version; autonomy; mode; counters_used ({<limit id>: int}).
    "judged_by": {"gate", "detectors", "pack", "engine"?, "build"?} is on every decision a
    Gate writes from contract 1.154 (20.193 c); older records lack it.
  action.decision, present only when they apply (left out otherwise), among them: hold_id
    (outcome hold), review_id (outcome notify), action_stored (5.6), wait (outcome wait,
    20.191), detail (a deny's detail, 20.26, 20.185), and the context fields detected,
    task, resumed, cred_binding, source, target_marks, flag, outside_risk, exception_id,
    hold_window_id, delivery, identity, change, finance, telecom, impact, child,
    interconnect, plan, charge, route, trace (20.99 a: the runtime's trace context, outside
    action_hash), disclosure, schema, history, repeats, repeat, facts, waited_for,
    groups_used, obo_cap, chain_decisions, content, guard, shadow, rule_trial, tightenings,
    provenance, memory, flags, headers_removed, untrusted, clients, rule_of_two, marks,
    data_flow, content_guard, conversation, mandate, mandate_delegation, undo_of, undo_id
    and unsealed. Each is defined in the contract section that added it; none is a key
    entry field and none changes what a verifier checks.
  action.result, always present (5.2): v, tenant, type, time, origin, action_hash, status
    ("ok"|"error"|"unknown"), upstream_code (int or null), records, bytes_in, bytes_out,
    tokens_in, tokens_out, cost_micros, decision_ref (entry_ref, 3.9). Present only when
    they apply, among them: reason and detail (20.26), capability_urls_stripped (20.32),
    capability_urls_proxied, data_links_seen, data_links_stripped, credential, content,
    content_guard, conversation_reply, charge, stream, search, memory_ref, interconnect,
    untrusted_media, undo, undo_id, standing_limits, sqlstate, schema, reply_tools,
    answer_classes, unsupported_result, response_held, failed_over, upstream_request_id.
  Readers: later contract versions add fields only, at the top level of these bodies or as
  values of their own fields, never by changing a field above. A reader ignores names it
  does not know; a verifier hashes them with the body. A record once written never
  changes, so these lists only grow.
5.3 a The structured action, field by field (as of contract 1.315).
  Exactly the 14 keys of 5.3, every one present:
    agent_id: str; on_behalf_of: {"person_id": str, "idp_sub": str} | null; session_id:
    str; channel: str; server_or_service: str; tool_or_operation: str; access: "read" |
    "write"; target: str ("" when none); params: {..}; volume: {"records": int, "bytes":
    int}; data_classes: [str]; llm: {..} | null; chain: [element]; trace: null.
  channel: "mcp", "http", "llm", and from later versions "a2a" (20.83), "local" (local
    tools), "db", "k8s", "ssh", "netconf", "restconf", "gnmi" and "copilot_studio". Read it
    as an opaque string: more may come.
  llm (1.12, 20.31; 20.139 b): {"provider": str, "model": str, "max_tokens": int,
    "est_cost_micros": int, "provider_tools": [{"type": str, "target": str | null}],
    "prompt_hash"?: hex32}. provider_tools is always present from contract 1.12 ([] when
    none). prompt_hash is the one key in an action that is left out when absent (a call the
    Gate's parser refused, or a Gate before 1.101).
  chain element (1.70, 20.83 a): {"agent_id": str, "session_id": str, "decision_ref":
    entry_ref, "on_behalf_of": {"person_id", "idp_sub"} | null, "via": "a2a" | "mcp" |
    "delegate"}; first = the first agent, last = the direct caller; [] for a direct call.
  params: the call's arguments as recorded. A sealed value is the 1.20 form above. A number
    JCS cannot carry (not an integer within +-(2^53 - 1)) is recorded as the string
    "num:" + its shortest round-trip decimal form (contract 1.134, 20.182 d: 12.50 ->
    "num:12.5", 1e300 -> "num:1e+300"), so every body stays within 3.2 and action_hash is
    over the action as recorded.
  action_hash = SHA-256 of the action's JCS (5.3), the same whether inline or stored (5.6).
5.4 Samples (real bytes and hashes; produced by the step 0 generator's first draft):
  seq 0, genesis (test keys from 15.2):
  {"checkpoint_policy":{"every_entries":1000,"every_seconds":10},"customer_keys":[{"alg":"ECDSA-P256","kid":"arn:aws:kms:us-east-2:111122223333:key/0b1c2d3e-0000-4000-8000-000000000001","spki":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEBXbMP9t5kEd5-IlxSDU5yKtkmdlYrYv1npPFhjpm4tYeHTC2k4M65KgboEETrAxKgIib645GCTjV6gMiMEdqXA"}],"first_admin":{"alg":-7,"credential_id":"1w8DATnzwi85Ucip88iukg","idp_proof_ref":"onboarding-invite","person_id":"p_owner","public_key_cose":"pQECAyYgASFYICSFDp068ysf8fiNBT21A46xkzKgQuoRcOUN5G4KSxtPIlggnz_uCy2Jgyy55t007CvQ4rrEnCq1PL7B6LbPa1j7ERw","roles":["admin"]},"origin":"mandate:m1-7b2d","tenant":"lab1","time":"2026-12-14T15:00:00.000Z","type":"genesis","v":1,"webauthn":{"origins":["https://app.example-tg.com"],"rp_id":"example-tg.com"},"witness_threshold":1,"witnesses":[{"alg":"ECDSA-P256","kid":"w1-k1","spki":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEzDzwMc8jPNH2BM2DQDS6_TctMonyBovhrho1FtSzyTPYAIBCQ6zxS_JgW_EJFCVdltT64UbxElag9PeWXoJjQ","wid":"w1"}]}
    body_hash  97390c75aff27c38dd77b87d0ee9e5f9b7f940dfb70910b049436c82142422d3
    entry_hash 544363aae39b0e74855b179f16b6ada8123ba6a661eff70a0c43737b4b781ddd
  seq 1, action.decision:
  {"action":{"access":"write","agent_id":"a_billing_bot","chain":[],"channel":"mcp","data_classes":[],"llm":null,"on_behalf_of":null,"params":{"title":"Refund job failed"},"server_or_service":"github","session_id":"s_7f3a","target":"acme/payments","tool_or_operation":"create_issue","trace":null,"volume":{"bytes":412,"records":1}},"action_hash":"b693d209eac043f9f31f912a67f1a8a1f550b9c465f88cd1785f6b7e02f3193c","autonomy":"act_on_own","bundle_version":2,"counters_used":{},"mode":"enforce","origin":"gate:g1-4c9e","outcome":"allow","reason":null,"rule_ids":["r-github-issues"],"tenant":"lab1","time":"2026-12-14T15:00:04.217Z","type":"action.decision","v":1}
    body_hash  8f00f65acefb0cdf785454de0e4b3435a6cf9a96026e5dd6a14faef559e9cf34
    entry_hash f132cefc974d0de8710e0573b6de6f0b77a9052104e9204932ae98ebbca07548
  (The domain example-tg.com is a placeholder.)
5.5 Vectors (vectors/entries/): one valid body per Lab type above (each with its
  body_hash); bad: float-number, int-too-large, duplicate-key, lone-surrogate, bad-time,
  missing-common-field, unknown-v (assembler refuses), not-canonical (assembler refuses).
  Known slip: entries/valid-balance-topup (vectors 1.163) has origin "mandate" and
  approval_ref "mandate/88", with no instance; Mandate itself writes "mandate:<instance>"
  (5.1, 3.9). Vectors never change, so it stays; its body_hash is right as given, and a
  verifier hashes it like any other.
5.6 Size limit and stored actions (17 Q16)
  - No entry body exceeds 200 KB (204,800 bytes of JCS). The assembler refuses a bigger one
    (dead-letter and alert, 14.3); writers never send one.
  - When an action.decision body would be bigger because of its action, the Gate stores the
    action in full beside the record and the entry carries its hash and reference instead.
    No call is refused because of size.
      "action": null,
      "action_stored": {"ref": "<tenant>/actions/<action_hash>.json", "bytes": int},
      "action_hash": SHA-256 of the stored bytes, which are the action's JCS (so the hash
                     is the same as if it were inline)
    ref is the object key in the record's S3 Object Lock bucket (plan 6.5), with the same
    retention as the log segments. The Gate's role may write only under that prefix.
  - Order: the Gate writes the S3 object and waits for success, then sends the entry to SQS
    and waits (plan 5.6), then forwards the call. S3 write fails -> deny
    fail_closed_record (as for SQS, plan 11.1).
  - Readers that need the action (Mandate: Explain, dry run, approval page) fetch the
    object and check it is JCS and that SHA-256(bytes) = action_hash; a mismatch raises an
    alert. tg-verify does not need it (V1-V4 never read the action).
  - The hold request (13.3) carries action_stored instead of action in the same case.
  - No other entry type comes near the limit; if one ever would, that is a contract change.
  Sample (shortened):
    {..., "action":null, "action_hash":"<hex32>", "action_stored":{"bytes":482113,
     "ref":"lab1/actions/<hex32>.json"}, ..., "type":"action.decision", "v":1}
  Vectors (vectors/entries/): action-stored-valid (with its stored object); bad:
  oversize-inline (assembler refuses), stored-hash-mismatch, stored-not-canonical,
  action-and-stored-both, neither-action-nor-stored.

======================================================================================
6. THE TWO CHAINS (plan 6.1)
======================================================================================
6.1 Entry chain, for every entry, seq n = 0, 1, 2 ...
    body_hash(n)  = SHA-256(body bytes)
    entry_hash(n) = SHA-256("TG-ENTRY-V1" || 0x00 || u64be(n) || entry_hash(n-1) || body_hash(n))
    entry_hash(-1) = 32 zero bytes. u64be = 8-byte big-endian. Hash inputs are raw bytes,
    not hex.
6.2 Key chain, over key entries only (genesis, key.change, passkey.add, passkey.remove,
  and from 1.17 recovery.start, recovery.verified, recovery.cancel, passkey.recover),
  j = 0, 1, 2 ... in seq order, entry at seq n:
    key_head(j) = SHA-256("TG-KEY-V1" || 0x00 || u64be(n) || key_head(j-1) || body_hash(n))
    key_head(-1) = 32 zero bytes. key_count = number of key entries so far.
6.3 Sample: the two entries in 5.4 give entry_hash(1) = f132cefc...a07548 and, with genesis
  as the only key entry, key_head = 6e3943e07a6c8d2b690a7542133a47d0659b026f4c4e1be8dc4a1051c64035d0,
  key_count = 1.
6.4 Vectors (vectors/chain/): valid-2 (the sample), valid-2500 (crosses checkpoints),
  valid-keys (genesis, passkey.add, passkey.remove, key.change spread through 300 entries);
  bad: flipped-byte, dropped-entry, swapped-entries, extra-entry, wrong-prefix,
  seq-big-endian-wrong (little-endian), key-entry-missing-from-key-chain,
  key-count-wrong. Each bad vector's expected.json names the first bad seq.

======================================================================================
7. CHECKPOINTS (plan 6.4)
======================================================================================
7.1 Body (JCS):
  {"v":1, "tenant": str, "size": int (entries covered: seq 0..size-1),
   "head": hex32 (entry_hash(size-1)), "key_head": hex32, "key_count": int,
   "time": time, "prev": hex32 (SHA-256 of the previous checkpoint body) | null}
7.2 The first checkpoint covers only genesis: size 1, prev null (from plan 12 step 5:
  "signer signs checkpoint 0 -> Witness registers the tenant"). No checkpoint has size 0.
  Each later checkpoint has size > the previous one's.
7.3 Signatures
  Customer: sigs = [sig], each over "TG-CHECKPOINT-V1\n" || body: one per key in force
            (ECDSA-P256, and ML-DSA-65 once added, 20.113).
  Witness:  cosigs = [cosig], each over "TG-COSIGN-V1\n" || body: one per key of the
            Witness in force.
7.4 Keys in force (from plan 6.4, written as a rule):
  - A key is added by a key entry at seq n (genesis: n = 0) and retired by a later
    key.change at seq m.
  - For the first checkpoint: the genesis keys are in force.
  - For any later checkpoint C with previous checkpoint P: a key is in force for C when it
    was added at n < P.size and not retired at m < P.size.
  - So a key.change at seq n is covered by the first checkpoint with size > n, which is still
    signed by the old keys (the handover), and the new keys sign from the next one on.
  - C needs one valid signature from EVERY customer key in force (2.3), and at least
    witness_threshold Witnesses each giving one valid cosignature from every one of its keys
    in force. witness_threshold in force follows the same rule.
7.5 Cadence: every 1,000 entries or every 10 s when there are new entries (tenant setting
  checkpoint_policy). Not part of the format; tests do not depend on it.
7.6 Sample (real; size 2 over the entries in 5.4, signed with the test keys in 15.2; ECDSA
  is deterministic, RFC 6979, 15.2):
  body:
  {"head":"f132cefc974d0de8710e0573b6de6f0b77a9052104e9204932ae98ebbca07548","key_count":1,"key_head":"6e3943e07a6c8d2b690a7542133a47d0659b026f4c4e1be8dc4a1051c64035d0","prev":null,"size":2,"tenant":"lab1","time":"2026-12-14T15:00:10.000Z","v":1}
  SHA-256(body) = d9d823bfa53bb83dfe880f25d653b337abd04106542751f9f5b1a4a074522c57
  sigs:   [{"alg":"ECDSA-P256","kid":"arn:aws:kms:us-east-2:111122223333:key/0b1c2d3e-0000-4000-8000-000000000001","sig":"MEYCIQCg58v8rKtKZ6S7EhNWhdTFMBkYjQ6GAab5ml7D-vJ2PAIhALRXwM_gHg1MOynVIs3glcfOLNsG84vTyHmjRye5B-oj"}]
  cosigs: [{"alg":"ECDSA-P256","kid":"w1-k1","sig":"MEUCIDUdOpLqXrAiMc3Zew-oRU2Gaz7qJKyWqzCqbRbn79Q0AiEA3o-8b5n23iMhjqRpFxwa9-90OkPgJzZVOjC-Z1W527I","wid":"w1"}]
  (This sample is illustrative: a real first checkpoint has size 1, 7.2.)
7.7 Vectors (vectors/checkpoint/): valid-genesis (size 1), valid-chain-of-5,
  valid-key-change-handover; bad: bad-signature, missing-signature (key in force did not
  sign), key-change-signed-by-new-key (plan AT), signed-by-retired-key, unknown-alg
  (bad input), prev-broken, wrong-checkpoint-order (plan AT), size-not-growing,
  head-mismatch, key-head-mismatch, removed-cosignature (plan AT), cosig-wrong-key,
  below-threshold.

======================================================================================
10. EXPORT FILE AND PUBLIC-KEYS FILE (plan 6.6, 6.7; tg-verify/docs/FORMAT.md copies this)
======================================================================================
10.1 Export: one file, JSON Lines, UTF-8, "\n" line ends. Each line is a JSON object
  (not necessarily JCS; only the "body" strings are hashed). Line types:
    {"rec":"header","format":"trugrant-export","v":1,"tenant": str,"from": int,"to": int,
     "created": time}
    {"rec":"key","seq": int,"body": JCS-str}
    {"rec":"checkpoint","body": JCS-str,"sigs":[sig],"cosigs":[cosig]}
    {"rec":"entry","seq": int,"body": JCS-str,"entry_hash": hex32}   (entry_hash: 1.7, 20.1)
    {"rec":"hash","seq": int,"body_hash": hex32,"entry_hash": hex32,"why": "expired"|"erased"}
        (contract 20.68 g, vectors 1.38): an entry whose body is gone (retention or
        erasure), in place of its entry line; never a key entry. Before 1.38 tg-verify
        refused it (hash_rec_not_supported, exit 2). Vectors 1.80 (contract 20.143 e):
        "why" may also be "withheld", an entry an OB-16 privacy access export leaves out
        (another person's); before tg-verify 1.10.0 it is bad_encoding (exit 2).
  Order (plan 6.6, with the two fixes in 17 Q2 and Q3):
    1 header
    2 key prelude: every key entry from genesis up to "to", in seq order
    3 the checkpoint before the start checkpoint, if there is one (17 Q3)
    4 start checkpoint = the last checkpoint with size <= from (omitted when from = 0)
    5 entries from..to, with every checkpoint inside the span placed right after the entry
      at seq size-1
    6 end checkpoint = the first checkpoint with size > to; "to" is raised to its size - 1
  Fix Q2 (PINNED HERE): if the start checkpoint's size is below the requested "from", the
  writer lowers "from" to that size, so the chain can be recomputed from the checkpoint's
  head. The header carries the final from and to.
  tg-verify hashes the UTF-8 bytes of each decoded "body" string as given (plan 6.6).
10.2 Sample (the 5.4 entries; bodies shortened here with "..." for reading only; the vector
  file has them in full):
  {"rec":"header","format":"trugrant-export","v":1,"tenant":"lab1","from":0,"to":1,"created":"2026-12-14T15:05:00.000Z"}
  {"rec":"key","seq":0,"body":"{\"checkpoint_policy\":{...},...,\"type\":\"genesis\",\"v\":1,...}"}
  {"rec":"entry","seq":0,"body":"{\"checkpoint_policy\":{...},...,\"type\":\"genesis\",\"v\":1,...}"}
  {"rec":"entry","seq":1,"body":"{\"action\":{...},...,\"type\":\"action.decision\",\"v\":1}"}
  {"rec":"checkpoint","body":"{\"head\":\"9d41d5df...\",...,\"size\":2,...}","sigs":[...],"cosigs":[...]}
10.3 Public-keys file (one JSON object):
  {"format":"trugrant-public-keys","v":1,          ("format" and "v": PINNED HERE)
   "tenant": str,
   "customer_keys": [{"kid","alg":"ECDSA-P256"|"ML-DSA-65","spki": b64u,
                      "valid_from_seq": int,"valid_from_time": time}],
   "witness_keys":  [{"wid","kid","alg","spki","valid_from_seq","valid_from_time"}],
   "staff_keys": [..]?}      (20.45 h, V-6: only when a recovery.verified names a staff key)
  A listing may also carry "retired_seq" and "retired_time" (20.144 d) and
  "not_trusted_after" (20.211 a).
  valid_from_seq = seq of the key entry that added the key (genesis keys: 0). When a key is
  in force is decided by 7.4 from the log; the file only has to agree with the log's key
  entries (same kid, alg and spki). For an export, retirement comes from the log only; the
  file's "retired_seq" and "retired_time" (20.144 d) are for agent passports.
10.4 Vectors (vectors/export/): full-from-0, mid-range (from > 0, with key prelude, previous
  and start checkpoints), range-with-key-change, range-lowered-from (Q2);
  bad: missing-header, header-not-first, key-prelude-missing-entry, key-prelude-extra,
  end-checkpoint-missing, entry-after-end, hash-rec-in-mvp, not-jsonl,
  public-keys-mismatch (file spki differs from log), public-keys-missing-key.

======================================================================================
11. TG-VERIFY INPUTS AND OUTPUTS (plan 6.8)
======================================================================================
11.1 Command (PINNED HERE): tg-verify <export.jsonl> <public-keys.json> [--report <path>]
  No network, no config, no other input. Default report path: <export.jsonl>.report.json.
  1.37: optional [--tlog <anchors.json>] [--tlog-require] and check V5 (20.145 j).
  1.118: tg-verify passport <passport.json> <public-keys.json> [--status <status.json>]
  [--at <time>] checks an agent passport (20.144).
11.2 Checks, in order, stopping at the first failure: V1 chains (6, 7.1), V2 checkpoint
  signatures and prev links (7.3, 7.4, 10.3), V3 Witness threshold (7.4), V4 passkeys and
  approvals (4.6 for each passkey.add, 4.3 a-e for each approval). Matches plan 6.8 v1.5.
11.3 Exit codes (plan): 0 PASS, 1 FAIL, 2 bad input.
11.4 Standard output: one line.
  "PASS tenant=lab1 entries=0..1 checkpoints=1 approvals=0"
  "FAIL V1 seq=812 hash_mismatch: ..."      "BAD_INPUT line=3 unknown_alg: ..."
11.5 Report file (JSON, PINNED HERE):
  {"format":"tg-verify-report","v":1,"tool_version": str,
   "result":"PASS"|"FAIL"|"BAD_INPUT","tenant": str?,"from": int?,"to": int?,
   "entries_checked": int,"checkpoints_checked": int,"approvals_checked": int,
   "failure": {"check":"V1"|"V2"|"V3"|"V4"|"input","seq": int?,"line": int?,
               "code": str,"message": str} | null,
   "notes": [str]}   (1.7, section 20.2; empty list when there is nothing to note)
11.6 Failure codes (stable; vectors assert them; PINNED HERE):
  V1: hash_mismatch, gap, out_of_order, extra_entry, checkpoint_head_mismatch,
      key_head_mismatch, key_count_mismatch, size_not_growing
  V2: bad_signature, missing_signature, key_not_in_force, key_mismatch, prev_mismatch
  V3: bad_cosignature, below_threshold, break_glass_missing, break_glass_mismatch,
      break_glass_unapproved, break_glass_too_early, break_glass_cancelled (1.253)
  V4: unknown_credential, credential_removed, challenge_mismatch, wrong_type,
      wrong_origin, wrong_rp, flags_missing, bad_signature, wrong_owner,
      binding_missing, bad_binding, binding_mismatch, removal_unapproved,
      recovery_bad_case, recovery_too_early, recovery_not_witnessed, unknown_staff,
      bad_staff_approval (1.17)
  input: not_jsonl, missing_header, bad_order, unknown_rec, unknown_alg,
      unsupported_version, bad_encoding, entry_too_large (1.7); hash_rec_not_supported
      retired in 1.38 (reserved: older verifiers give it)
  V5 (1.37, 20.145 j): tlog_genesis_mismatch, tlog_tag_mismatch, tlog_not_in_export,
      tlog_leaf_mismatch, tlog_bad_batch_proof, tlog_bad_batch_sig, tlog_entry_mismatch,
      tlog_bad_log_proof, tlog_bad_log_sig, tlog_none; input: tlog_bad_input
11.7 Vectors (vectors/verify/): every export vector in 10.4 and every chain, checkpoint and
  approval vector as a whole export, each with expected.json {exit, result, check, seq,
  code}. The plan's AT list maps to: flipped-byte, dropped-entry, swapped-key
  (public-keys-mismatch), removed-cosignature, forged-approval, key-change-signed-by-new-key,
  wrong-checkpoint-order.

19.1 No Witness in the lab. Lab genesis has "witnesses": [] and "witness_threshold": 0.
  Section 9 is not built for the lab. tg-verify passes V3 when the threshold in force is 0
  and prints the V3 note of 20.23 in the report. V3 applies as written
  from the first key.change that adds a Witness. Generator adds vector export/lab-no-witness.

20.1 Which failure tg-verify reports
  - Every export entry line carries "entry_hash" (10.1), the entry's hash from 6.1.
    tg-verify recomputes it from the body and the previous entry_hash. A changed body whose
    entry_hash was left as it was: V1 hash_mismatch at that entry's seq (the requirements
    say FAIL names the entry). A changed body whose entry_hash and every later entry_hash
    were recomputed: caught at the covering checkpoint as V1 checkpoint_head_mismatch,
    since only the customer's key can sign a new head.
  - An entry over the 200 KB limit (5.6): input entry_too_large (exit 2).
  - Stored actions (5.6) stay outside tg-verify: the export does not carry them and
    tg-verify does not check them (the requirements keep it to four checks). Mandate
    checks them as 5.6 says. No bad_stored_action code.
  - Every other rule in docs/vector-rules.md (which check, which seq) stands as written.
20.2 Report notes. The report (11.5) gains "notes": [str], for facts that are not failures,
  such as the lab's "V3 not applicable: no Witness" (19.1). Readers of v1 reports ignore it.
20.23 V3 note wording (Mo, Dec 17; vectors 1.11). tg-verify prints at most one V3 note.
  N is the size of the first checkpoint in the export with a Witness in force (threshold
  above 0). If some checkpoints have no Witness in force and all of them come before N:
  "V3 not applicable before checkpoint N (no Witness in force)". If no checkpoint has a
  Witness in force: "V3 not applicable: no Witness in force". If one without comes after one
  with (amended, contract 1.333): "V3 not applicable at K of M checkpoints (no Witness in
  force)", K the checkpoints checked without a Witness in force and M all the checkpoints
  checked, so the note never says the Witness does not apply when later checkpoints were
  checked (before 1.333 this case printed "no Witness in force"). If every checkpoint has a
  Witness in force: no note. Vectors: checkpoint/witness-added-by-key-change (before
  checkpoint 18), export/lab-no-witness, checkpoint/witness-removed-by-key-change (1 of 4;
  vectors 1.203).
20.61 Key custody (FN-17 sign-up paths; contract 1.41, vectors 1.34). a) Key objects in a
  genesis customer_keys[] and a key.change change.add_customer_keys[] may carry "custody":
  "free" | "managed" | "customer" (absent = not stated, as in older records). A Free key's
  kid is "tgfree:<tenant>:<n>". b) Once V2 passes, the report gets one note per run of
  consecutive checkpoints (V2's list and order) whose customer keys in force (7.4) all say
  the same custody: "free" gives "Not for production: checkpoints N1..N2 signed with Free
  keys", "managed" gives "TruGrant-managed keys: checkpoints N1..N2", where N1 and N2 are the
  sizes of the run's first and last checkpoints (equal for a run of one). "customer", absent,
  any other value or a mix gives no note and ends a run. Custody is reported, never checked:
  it never changes PASS or FAIL, and a value that is not one of the three is read as not
  stated. These notes come before the V3 note. Vectors: export/custody-*.
20.30 V4 flags line (step 11; wording DEFAULT, Mo to confirm). One note per approval
  checked, in seq order: "V4 seq=S: UV=u BE=b BS=s". No new
  failure; vectors pin only the V3 note, so no vector changes.

20.144 Agent passports, as a verifier needs them (contract 1.118; vectors 1.85; tg-verify
  1.11.0; requirement ID-24).
  a) Document (one JSON object, JCS, one line): {"format": "trugrant-passport", "v": 1,
     "body": str (JCS text of the body), "sigs": [{"kid", "alg", "sig"}]}. Each signature is
     over "TG-PASSPORT-V1\n" || body bytes, by a customer key (3.6 algs).
  b) Passport body: {"v": 1, "kind": "passport", "tenant", "agent_id", "name", "owner"
     (person_id), "purpose", "autonomy", "environment", "mode", "allowed": [{"rule", "hold"
     (bool), "channel", "server", "tools": [str], "targets": [str]}] ("*" = any), "limits":
     [{"id", "kind" (limit | cap), "scope", "measure", "max", "window_s" (int | null),
     "period" (str | null), "on_trip"}], "bundle_version", "bundle_hash" (hex32 of SHA-256 of
     the bundle bytes), "iat", "exp" (times, iat < exp; 24 hours), "key_size" (the size of the
     last signed checkpoint, whose customer keys sign)}.
  c) Status list body: {"v": 1, "kind": "passport_status", "tenant", "revoked": [{"agent_id",
     "state" (suspended | retired), "since" (time)}], "iat", "exp", "key_size"}.
  d) Public-keys file (10.3) gains, on each customer and Witness key a key.change has since
     retired, "retired_seq" (that entry's seq) and "retired_time" (its time). A key is in force
     at time T when valid_from_time <= T and there is no retired_time <= T (times compare as
     text; 3.3 is fixed width). A kid added again after a retirement is listed again (1.25).
     For an export, keys in force still come from the log (7.4); the export check ignores both.
  e) Command: tg-verify passport <passport.json> <public-keys.json> [--status <status.json>]
     [--at <time>] (default: the computer's clock). One line on stdout, no report file. Exit
     0 PASS, 1 FAIL, 2 bad input; a usage error or an unreadable file goes to stderr, exit 2.
  f) Input (exit 2, stdout "BAD_INPUT <where> <code>: ...", where public-keys, passport or
     status), in order: the public-keys file as 11.6 (bad_encoding, unsupported_version,
     unknown_alg); then the passport, then the status list: a JSON object (bad_encoding);
     format and v (unsupported_version); body a string that is JCS and holds every field of
     (b) or (c) with v 1 and its kind (bad_encoding); sigs a list whose items have an alg of
     3.6 (unknown_alg), a kid and a b64u sig (bad_encoding).
  g) Checks (exit 1, stdout "FAIL <where> <code>: ..."), stopping at the first failure; for
     the passport, then the status list: tenant_mismatch (the body's tenant is not the
     public-keys file's); key_not_in_force (a signature's kid is not a customer key in force
     at the body's iat, d); bad_signature (it does not check, or its alg is not the key's);
     missing_signature (no signature at all, or a key in force at iat did not sign); expired
     (the time checked is at or after exp); not_yet_valid (it is more than 5 minutes before
     iat). Then revoked (where status): the status list names the passport's agent_id.
  h) PASS: "PASS passport tenant=<t> agent=<agent_id> bundle=<bundle_version> exp=<exp>",
     and " status=<the status list's iat>" when one was checked.
  i) What a passport is not: it describes what the agent may do when it was issued; the
     tenant's Gate still decides every call. A passport is not reissued for a suspended or
     retired agent; relying parties that need revocation sooner than the 24 hours check the
     status list.
20.211 a A key not trusted after a time, as a verifier needs it (contract 1.198; vectors 1.145).
  a) A key.change "change" may carry "distrust": [{"kid", "after" (time), "reason": "lost" |
     "stolen" | "suspected"}] (absent or [] = none). Well formed when it is a list of objects
     with exactly those three members, each kid once and in the same change's
     retire_customer_kids, each after a 3.3 time not later than the entry's time; otherwise
     V2 fails bad_distrust at the key.change's seq (after the key_mismatch checks, before the
     checkpoints).
  b) Keys that sign a checkpoint C (7.4 amended): the keys in force by 7.4, less every kid a
     distrust names in a key.change at P.size <= seq < C.size, plus the keys added by each of
     those changes (P the checkpoint before C; for the first checkpoint P.size = 1). So the
     checkpoint covering a distrusting change is signed by the new keys, not by the
     distrusted key.
  c) Not counted: for a distrust (kid D, after T) in a key.change at seq n, a checkpoint C
     with C.size <= n whose time is later than T and for which D is in (b)'s set does not
     need D: D leaves the set and a signature by D on C is skipped (neither checked nor
     counted). Such a checkpoint is still covered by the later checkpoints that chain to it;
     an export that holds the change holds the checkpoint covering it.
  d) Notes: after the custody notes (20.61 b), one per distrust in key.change order: "Not
     trusted after <T>: <kid> (<reason>, key.change seq=<n>); checkpoints not counted: <k>".
  e) Passports (20.144 d): a customer key in the public-keys file may carry
     "not_trusted_after" (time); the key is in force at T only when also T <=
     not_trusted_after.
20.145 Public transparency log, as a verifier needs it (contract 1.37, o 1.146; parts e, f, g, l,
  m and n are about TruGrant's services and are left out here).
  a) Hashes (all SHA-256; "||" is byte concatenation; hour and times are 3.3 text bytes):
     salt     = SHA-256("TG-TLOG-SALT-V1" 0x00 || the genesis entry's body bytes)
     tag_h    = HMAC-SHA256(key = salt, "TG-TLOG-TAG-V1" 0x00 || hour)       (RFC 2104)
     cp_hash  = SHA-256(checkpoint body bytes)   (the hash 7.1's "prev" uses)
     commit_h = SHA-256("TG-TLOG-LEAF-V1" 0x00 || tag_h || cp_hash)          (raw 32-byte
                values, not hex)
     leaf     = SHA-256(0x00 || tag_h || commit_h); node = SHA-256(0x01 || left || right)
     hour: the batch hour, a 3.3 time whose minutes, seconds and milliseconds are 0, e.g.
     "2026-12-19T13:00:00.000Z". The tree is RFC 9162 2.1.1's MTH over the leaves in pair
     order (sizes need not be powers of two); an inclusion path is RFC 9162 2.1.3.1's
     PATH(m, D[n]) and is checked by 2.1.3.2's algorithm. The same routine checks the log's
     own proofs (d). Pairs: one (tag_h, commit_h) per tenant, then random pairs (32 random
     bytes each half) until the count is a multiple of 64 (at least 64), then all sorted by
     tag_h bytes ascending (padding sorts in with the rest, so it cannot be told apart).
  b) Batch body (JCS): {"v":1, "type":"trugrant-tlog-batch", "env":"prod"|"staging"|"lab",
     "seq": int (1, 2, ... per env; DEFAULT first is 1), "hour": time, "cut": time (when the
     Witness read its state), "size": int (leaves, padding included), "root": hex32, "prev":
     hex32 (SHA-256 of the previous batch's body bytes) | null (seq 1 only), "wid": str,
     "kid": str (the transparency key, 3.8 Witness kid rules)}. Signature: ECDSA-P256 DER
     over "TG-TLOG-BATCH-V1" 0x0A || body bytes (3.4; high and low S both accepted). The
     log entry's digest is SHA-256 of those same bytes, so the log checks the signature as
     a hashedrekord over that digest.
     Batch file (what the Witness and Mandate serve; also kept in the Witness archive):
     {"format":"trugrant-tlog-batch-file", "v":1, "body": JCS-str (the batch body), "sig":
     b64u, "pairs": [[tag_h hex32, commit_h hex32], ...] (leaf order), "log_entry":
     log entry | null (null until a receipt is accepted)}.
     Log entry (the log's answer, normalised): {"log_index": int, "body": b64u (the log's
     canonicalized entry bytes, as returned), "proof": [hex32, ...] (the inclusion path,
     leaf to root), "checkpoint": str (the log's signed note, exactly as returned)}.
     From a Rekor v2 answer (POST /api/v2/log/entries, TransparencyLogEntry JSON):
     log_index = logIndex; body = canonicalizedBody (base64 decoded, then b64u);
     proof = inclusionProof.hashes (base64 decoded, then hex); checkpoint =
     inclusionProof.checkpoint.envelope. Every other field is ignored.
  c) Log keys: {"origin": str, "alg": "Ed25519"|"ECDSA-P256", "key": b64u (DER
     SubjectPublicKeyInfo)}. Batch keys: {"wid", "kid", "alg": "ECDSA-P256", "spki": b64u}.
  d) Log entry check (the Witness's receipt check, V5 e, tg tlog check), for a batch body
     B, its signature S (DER bytes) and the batch key K (SPKI DER bytes); stops at the
     first failure:
     1. entry: body decodes to strict JSON (3.2 parse, not required to be JCS) equal in
        these members, others refused: {"apiVersion":"0.0.2", "kind":"hashedrekord",
        "spec":{"hashedRekordV002":{"data":{"algorithm":"SHA2_256", "digest": base64 of
        SHA-256("TG-TLOG-BATCH-V1\n" || B)}, "signature":{"content": base64 of S,
        "verifier":{"keyDetails":"PKIX_ECDSA_P256_SHA_256", "publicKey":{"rawBytes": base64
        of K}}}}}}. base64 here is RFC 4648 section 4 with padding (the log's encoding); the
        decoded bytes are compared.
     2. note: the checkpoint text is "<origin>\n<size>\n<root base64>\n" then any
        extension lines, then "\n", then one or more signature lines "— <name>
        <base64(key id 4 bytes || signature)>\n" ("—" is U+2014). The signed text is
        everything before the empty line, its last "\n" included. One line must check with
        a pinned log key whose origin equals both the first line and <name>: Ed25519 key
        id = SHA-256(origin || 0x0A || 0x01 || 32-byte public key)[0..4], signature 64
        bytes over the signed text; ECDSA-P256 key id = SHA-256(SPKI DER)[0..4], signature
        DER ECDSA-SHA256 over the signed text. Other lines (witness cosignatures) are
        ignored. size is decimal; root decodes to 32 bytes.
     3. proof: log_index < size; leaf = SHA-256(0x00 || entry body bytes); the proof
        checks (a, RFC 9162 2.1.3.2) from log_index in size to root.
     Codes: entry_mismatch (1), bad_log_sig (2, also an unknown origin or an unreadable
     note), bad_log_proof (3).
  h) Public-keys file (10.3) optional "tlog": {"genesis_body_hash": hex32 (SHA-256 of the
     genesis body bytes), "batch_keys": [batch key], "logs": [log key]}. Readers without V5
     ignore it. tg export --tlog fills it from the export's genesis and GET /tlog/v1/info;
     the tenant keeps its own copy from onboarding and compares (DEFAULT, runbook).
  i) Anchors file (tg export --tlog writes <export>.tlog.json): {"format":
     "trugrant-tlog-anchors", "v":1, "env": str, "anchors": [{"batch": JCS-str (batch
     body), "sig": b64u, "leaf_index": int, "tag": hex32, "cp_hash": hex32, "path":
     [hex32, ...] (leaf to batch root), "log_entry": log entry}]}, one per batch whose leaf
     for this tenant is a checkpoint in the export, in seq order. DEFAULT: the export's
     end is not extended to the next anchored checkpoint; later checkpoints are V5's note.
  j) tg-verify (11.1): tg-verify <export.jsonl> <public-keys.json> [--report <path>]
     [--tlog <anchors.json>] [--tlog-require]. Still no network and no config. V5 runs
     after V4 only with --tlog: (a) the public-keys file has "tlog" and SHA-256 of the
     export's genesis body equals genesis_body_hash (tlog_genesis_mismatch; no "tlog" or
     no genesis in the export (from > 0 without the seq 0 key line cannot happen: 10.1's
     key prelude always holds genesis) -> tlog_bad_input); per anchor in file order: (b)
     tag recomputed from the genesis and the batch's hour (tlog_tag_mismatch); (c) cp_hash
     is SHA-256 of a checkpoint body in the export (tlog_not_in_export); (d) commit_h and
     the leaf recomputed, the path checks from leaf_index in the batch's size to its root
     (tlog_leaf_mismatch for a bad index or path length, tlog_bad_batch_proof for a path
     that does not reach the root); (e) the batch's wid and kid name a pinned batch key
     and the signature checks (tlog_bad_batch_sig); (f) d 1 (tlog_entry_mismatch), d 2
     (tlog_bad_log_sig), d 3 (tlog_bad_log_proof). With --tlog-require and no anchor:
     tlog_none. A malformed anchors file or tlog object: tlog_bad_input (exit 2, check
     "input"). Report and stdout: the PASS line gains " anchors=N" with --tlog; the report
     gains "anchors_checked": int with --tlog (DEFAULT; absent without it); failure check
     "V5". Coverage note (PASS): "V5 covered through checkpoint size N; M later
     checkpoints not yet anchored" (M > 0), or "V5 covered every checkpoint" (DEFAULT
     wording), or with no anchors and no --tlog-require "V5: no anchored checkpoint".
     11.6 gains V5: tlog_genesis_mismatch, tlog_tag_mismatch, tlog_not_in_export,
     tlog_leaf_mismatch, tlog_bad_batch_proof, tlog_bad_batch_sig, tlog_entry_mismatch,
     tlog_bad_log_proof, tlog_bad_log_sig, tlog_none; input: tlog_bad_input.
  k) tg tlog check --keys <public-keys.json> --export <file>... [--batches <dir>]
     [--url <base>] [--from-seq N]: each export must pass V1 to V4 first (tg-core's
     verify). Batch files come from <dir> (files <seq>.json, a mirror) or GET <base>/tlog/
     v1/batches/<env>/<seq> (base default TG_URL; env from the public-keys tlog object's
     use, DEFAULT: from /tlog/v1/info or the first batch file read). It checks: every
     batch's log_entry (d) and batch signature, its pairs rebuild its root, and the
     batches form one prev chain (broken_chain); then for each hour from the first to the
     last checkpoint time the exports cover: the tenant's tag must appear exactly once
     (duplicate_tag: a fork) and its commit_h must match a checkpoint of the tenant's own
     history (foreign_leaf: a fork) whose time is at or before the batch cut; an hour with
     no batch is missing_hour (a gap); hours before the exports' first are "not checked";
     the hours after their last checkpoint up to the check's end: o. Output one line per
     finding with the batch seq, the log index and the hour; exit 0 clean, 1 a finding, 2
     bad input.
  o) The export's tail (1.146; before it, an export with its last hours cut off was
     CLEAN). tg tlog check gains [--at <time>] [--until <time>] (3.3
     times). End: --until if given, else --at (DEFAULT the time of the check); --at or
     --until before the exports' last checkpoint, or --until after --at: bad input (exit
     2). Batches are read up to the end. Tail hours: each hour after the last
     checkpoint's hour up to the end's hour. In a tail hour the rules of k hold, except:
     1. a single leaf under the tag whose commit_h matches no checkpoint of the exports
        (time at or before the cut) is not foreign_leaf; all such hours make one finding
        export_truncated: seq and log index of the first such batch, hour the first,
        last_hour the last, message naming the exports' last checkpoint time (and the
        --until time when given);
     2. an hour with no logged batch whose start is at least 3 h (DEFAULT, the Witness's
        receipt-overdue time) before --at is missing; each run of consecutive missing
        hours is one finding missing_hours (seq and log index null, hour the first,
        last_hour the last); newer hours are a note, not checked;
     3. with --until, a tail batch cut after --until is not checked (a note).
     DEFAULT: the export header's to and created are not an end (Mandate writes them);
     only --until states an earlier end. Finding lines gain " last_hour=<hour>" when set.
     Result line (DEFAULT wording): "CLEAN|FINDINGS <n> hours checked, <b> batches read,
     <f> findings, through <last hour checked, or ->", and with --until "; export ends at
     <until> (--until): later hours not checked". hours_checked counts every covered or
     tail hour checked, missing ones included. Vectors (vector rules 21): check cases gain
     expected "at", "until" (null or a time) and "through"; findings may carry
     "last_hour"; new cases tail-full, tail-cut-1h, tail-cut-3h, tail-cut-24h, tail-idle,
     tail-fresh, tail-withheld, tail-until-end, tail-until-late.
```

# Verification details (contract 1.7)

The same text as trugrant/docs/vector-rules.md, sections 1 to 7 and 9.

## V-1. Order and stopping

1. **Input pass** (exit 2, `check: "input"`), then **V1** over the whole export, then **V2**,
   **V3**, **V4**, each over the whole export. The first failure stops everything (contract 11.2).
2. `seq` in a FAIL names:
   - V1 entry problems: the entry's seq (`gap`: the first missing seq; `hash_mismatch`: the
     first entry whose `entry_hash` does not recompute, contract 20.1).
   - Checkpoint problems (V1 head, key head and size; V2; V3): `size - 1` of the failing
     checkpoint, which is the last entry it covers.
   - V2 `key_mismatch`: the seq of the key entry that added the key.
   - V4: the seq of the passkey.add, approval, passkey.remove or recovery entry.
3. BAD_INPUT reports `line` (1-based) and no `seq`. A problem with the public-keys file reports
   `line: null`.

## V-2. Input pass

| Problem | Code |
|---|---|
| Not newline-terminated, a line that is not a JSON object | `not_jsonl` |
| First line is not the header (also when the header is elsewhere) | `missing_header` |
| Header `format`/`v`, body `v` ≠ 1, public-keys `format`/`v` | `unsupported_version` |
| `rec: "hash"` without a valid `seq`, `body_hash` or `entry_hash` (hex32), or `why` other than "expired", "erased" or (1.80) "withheld" (1.38) | `bad_encoding` |
| Unknown `rec` | `unknown_rec` |
| A signature or cosignature `alg` other than `ECDSA-P256` or `ML-DSA-65` (20.113) | `unknown_alg` |
| A body over 204,800 bytes (contract 5.6, 20.1) | `entry_too_large` |
| Strict-JSON failures inside a body (float, exponent, int out of range, duplicate key, lone surrogate), bad `created` time, bad signature encoding, an entry line without a valid `entry_hash` | `bad_encoding` |
| Layout (below) | `bad_order` |

Layout (`bad_order`):
- Key records come straight after the header, their seqs rise and are ≤ `to`, and each is a
  key entry type.
- When `from` = 0, no checkpoint comes before the first entry. When `from` > 0, one or two
  come first. The last of them is the start checkpoint, and its size equals `from`. If there
  is only one, its `prev` is null.
- The last line is a checkpoint (the end checkpoint). So `end-checkpoint-missing` and
  `entry-after-end` are `bad_order`.
- The prelude and the range agree: every key-type entry in from..to has a prelude record with
  the same seq and identical body, and every prelude record with seq ≥ `from` has a matching
  entry.
- A hash line (1.38) comes only after the start checkpoints or the first entry line, never
  straight after the prelude, and its seq is never a prelude record's ("key entry as hash
  record": key entries never lose their body).

## V-3. V1

- The key chain is computed from the **prelude only**. Each checkpoint's `key_head` and
  `key_count` must equal the key chain over prelude records with seq < size. A prelude record
  missing below `from` therefore shows up as `key_head_mismatch` at the start checkpoint.
- Entry chain: from `from` (head = 32 zero bytes when `from` = 0, else the start checkpoint's
  `head`). For each entry, checks run in this order: seq > `to` gives `extra_entry`, seq <
  expected gives `out_of_order`, and seq > expected gives `gap` (seq = expected). Then the
  entry hash is recomputed (contract 6.1) and compared with the line's `entry_hash`; a
  difference gives `hash_mismatch` at that seq (contract 20.1).
- A changed entry whose `entry_hash` and every later one were recomputed passes the entry
  checks and is caught at the covering checkpoint as `checkpoint_head_mismatch`
  (`chain/flipped-byte-rehashed`), because only the customer's key can sign a new head.
- Each checkpoint in the entry section, in this order: size ≤ previous size gives
  `size_not_growing`. Size ≠ (last entry seq + 1) gives `out_of_order`. Then the `head`
  check (`checkpoint_head_mismatch`), the `key_head` check (`key_head_mismatch`) and the
  `key_count` check (`key_count_mismatch`).
- At the end, if entries stop before `to`, the result is `gap`.
- A hash line (1.38) is checked exactly as an entry line, with its `body_hash` in place of
  the hash of a body. V2 to V4 never see it (approvals and key entries never become
  hash-only). A passing report has one note, `Hash-only entries: <N> expired, <M> erased
  (seqs <ranges>)` (ranges `a-b` or `a`, merged over both kinds, comma-separated; before any
  V2 to V4 note), and the report file gains `"expired"` and `"erased"` (left out when 0).
  With withheld lines (1.80) the note reads `Hash-only entries: <N> expired, <M> erased,
  <K> withheld (seqs <ranges>)` (ranges merged over all three) and the report file gains
  `"withheld"`; without them the wording is unchanged.

## V-4. V2

- First, every customer and Witness key that a genesis or key.change adds must appear in the
  public-keys file with the same `kid`, `alg` and `spki` (and `wid` for Witnesses). If not,
  the result is `key_mismatch` at the seq that added it. A file for another tenant also gives
  `key_mismatch`, seq 0.
- Then every checkpoint is checked except the one before the start checkpoint (contract
  17 Q3), in export order:
  1. `prev`: null for the first checkpoint, otherwise SHA-256 of the checkpoint before it
     in the export. If not, the result is `prev_mismatch`.
  2. Keys in force follow contract 7.4, where the bound is the previous checkpoint's size,
     or 1 for the first checkpoint.
  3. For each signature: a `kid` not in force gives `key_not_in_force`. A signature that
     does not check gives `bad_signature`.
  4. Then, every key in force without a valid signature gives `missing_signature`.
  With a distrust (contract 20.211 a), step 2 uses the keys of 20.211 a (b) and (c): a
  malformed distrust gives `bad_distrust` before any checkpoint is checked.
- Once every checkpoint passes, the custody notes of contract 20.61 b go into `notes`, one
  per run of checkpoints whose customer keys in force all say custody `free` (`Not for
  production: checkpoints N1..N2 signed with Free keys`) or all say `managed`
  (`TruGrant-managed keys: checkpoints N1..N2`), N1 and N2 being checkpoint sizes; then one
  note per distrust (20.211 a d).

## V-5. V3

- The checkpoints are the same as V2's, and the Witness keys and threshold in force follow
  the same 7.4 rule.
- Every cosignature present must come from a (wid, kid) in force and must check. If not, the
  result is `bad_cosignature`.
- A Witness counts when every one of its keys in force has a valid cosignature. Fewer than
  `witness_threshold` Witnesses gives `below_threshold`. So `removed-cosignature` also gives
  `below_threshold`.
- If the threshold in force is 0, V3 passes for that checkpoint. The report then gets one V3
  note in its `notes` list (contract 19.1, 20.2, 20.23): `V3 not applicable before
  checkpoint N (no Witness in force)` when every such checkpoint comes before the first
  checkpoint with a Witness in force, N being that checkpoint's size; `V3 not applicable at
  K of M checkpoints (no Witness in force)` when one comes after a checkpoint with a Witness
  in force (contract 1.333), K those checkpoints and M all the checkpoints checked;
  `V3 not applicable: no Witness in force` when no checkpoint has a Witness in force. No note
  when every checkpoint has a Witness in force.
- Break-glass (contract 1.253, 20.120 g; vectors export/custwitness/): a checkpoint below its
  threshold still passes V3 when the first key.change at or after its span (seq >= the
  previous checkpoint's size, or 1) that carries `"break_glass": {"case_id"}` and only
  retires every key of one Witness W in force (`retire_witness_kids` is exactly W's kids;
  no customer keys added or retired, no Witness added, no distrust; `witness_threshold` one
  less than in force) removes the one Witness it misses (every other Witness in force counts,
  and their number is the threshold minus one), every checkpoint from it to the first one
  whose size is above that key.change's seq misses only W in the same way, and the case
  checks. The case: an entry of type `witness.break_glass` with the same `case_id` before the
  key.change (else `break_glass_missing`), naming W in `wid` and `change_hash` = lowercase hex
  SHA-256 of the JCS of the key.change's `change` (else `break_glass_mismatch`), with a
  non-empty `approved_by` (else `break_glass_unapproved`) equal to the key.change's (else
  `break_glass_mismatch`), `wait_s` at least 259200, and the key.change's `time` at least
  `wait_s` seconds after its own (else `break_glass_too_early`); no `witness.break_glass_cancel`
  with that `case_id` between them (else `break_glass_cancelled`). Otherwise
  `below_threshold` as above.

## V-6. V4

V4 walks the prelude's key entries and the range's `approval` entries in seq order.
A `passkey.recover` counts as a passkey.add of its credential (contract 20.45 j).

**passkey.add** (contract 4.6), checked in this order:
- No `binding` gives `binding_missing`.
- A binding that is not JCS, or whose kind is not `passkey_binding`, gives `bad_binding`.
- A field that differs from the entry gives `binding_mismatch`.
- A signature by a key outside A ∪ B, or one that does not check, gives `bad_binding`.
- The set of signing kids is neither exactly A nor exactly B: `bad_binding`.

Here A = customer keys live at the passkey.add's seq, and B = keys live at the last key.change
below it.

**approval** (contract 4.3). Checks run in the order a, b, **d**, c, e, because the
signature check needs the registered key:
- a: `wrong_type`, `challenge_mismatch`, `wrong_origin`.
- b: `wrong_rp`, `flags_missing`.
- d: not registered by a key entry at a lower seq gives `unknown_credential`, which also
  covers approval-before-passkey-add. Removed at a lower seq gives `credential_removed`.
- c: `bad_signature`.
- e: the statement's or the approval's `person_id` is not the credential's owner:
  `wrong_owner`.

Approvals named by passkey.add `approved_by` are not checked again by V4.

Each approval that passes adds one note to the report's `notes` (contract 20.30; not a
failure): `V4 seq=S: UV=u BE=b BS=s`, S the approval's seq and u, b, s the 0 or 1 of the
authenticator data's UV (0x04), BE (0x08) and BS (0x10) flags. BE=1 means a synced
passkey, which a device-bound approver set refuses.

**passkey.remove** (contract 20.45 g): `approved_by` missing, empty or not all strings gives
`removal_unapproved`. Entry refs cannot be resolved from an export, so V4 checks only that
approvals are named; the signer counts them.

**Recovery entries** (contract 20.45, vectors 1.17), in the same walk:
- `recovery.start`: a missing field, a `person_id` other than genesis `first_admin`, a case
  already open, or `wait_s` below 86400 gives `recovery_bad_case`.
- `recovery.verified`: no open, unverified case with this `case_id` gives
  `recovery_bad_case`. Its `approval` is then checked against the public-keys file's
  `staff_keys`: no entry with this `staff_id` and credential gives `unknown_staff`; a
  statement that is not v 1, kind `recovery_verify`, decision `approve` with this tenant,
  `case_id`, `check_ref` and `person_id` = `staff_id`, or an assertion that fails 4.3 a to
  c under the staff key's own `rp_id` and `origins`, gives `bad_staff_approval`.
- `recovery.cancel`: no open case, a reason other than admin, owner or expired, reason
  admin with no `approved_by`, or owner/expired with a non-empty one, gives
  `recovery_bad_case`. The case closes.
- `passkey.recover`, in this order: no open case, an unverified case, or a field that
  differs from the start (`removed` against `replaces`) gives `recovery_bad_case`; its
  `time` before the `recovery.verified` entry's `time` + `wait_s` gives
  `recovery_too_early`; the checkpoint covering it with Witness threshold 0 in force gives
  `recovery_not_witnessed`; then its binding as passkey.add, with kind `passkey_recover`
  and `case_id`, `removed` compared too. It then registers its credential and removes the
  ones in `removed`; an approval by a removed one gives `credential_removed`.
- Each completed recovery adds a note, after any V3 note:
  `Recoveries: person=<p> case=<c> started=<start time> verified_by=<staff_id>
  completed=<passkey.recover time>` (one line).

## V-7. Results and expected.json

- stdout for PASS is `PASS tenant=<t> entries=<from>..<to> checkpoints=<n> approvals=<n>`,
  where `checkpoints` counts the checkpoints V2 checked.
- For FAIL and BAD_INPUT, `expected.json` gives `stdout_prefix`, the line up to the colon.
  The message after it is free text. For a public-keys problem the prefix is
  `BAD_INPUT public-keys <code>`.

## V-8. V5 (contract 1.37, 20.145 j; vectors/tlog/verify/)

- V5 runs only with `--tlog`, after V4 passed. It first reads the public-keys file's `tlog`
  object and the anchors file (either missing or malformed: BAD_INPUT, check `input`, code
  `tlog_bad_input`, stdout prefix `BAD_INPUT tlog tlog_bad_input`), then compares the
  genesis pin, then checks each anchor in file order in the order of 20.145 j (b) to (f),
  stopping at the first failure.
- A V5 failure is check `V5` with `seq` and `line` null and `failure.anchor` the anchor's
  index in the file (0-based), or null for `tlog_genesis_mismatch` and `tlog_none`. stdout:
  `FAIL V5 anchor=<i> <code>: ...`, or `FAIL V5 <code>: ...` without an anchor. With
  `--tlog`, every failure object carries `anchor` (null when none applies).
- PASS with `--tlog`: stdout gains ` anchors=<n>`, the report gains `anchors_checked`, and
  the coverage note is the last note: `V5 covered every checkpoint`, `V5 covered through
  checkpoint size <N>; <M> later checkpoints not yet anchored` (N the largest size of an
  anchored checkpoint, M the checkpoints in the export above it), or
  `V5: no anchored checkpoint`.
- `expected.json` of a V5 case also holds `args` (the options after `--tlog <anchors.json>`,
  e.g. `["--tlog-require"]`), `anchors_checked` for PASS and `anchor` for a failure.
- The fork check of 20.145 k is not part of tg-verify (it needs the published batch files as
  a third input); its vectors are in `vectors/tlog/check/`, each with `batches/<seq>.json`
  and the findings `tg tlog check` reports. Anyone can write the check from 20.145 k and o.
- Test names: transparency key `witness-tlog-1` (wid `w1`, kid `w1-tlog-1`), test log key
  `rekor-test-log` (Ed25519, origin `rekor.test.example`). `vectors/tlog/log-entry/
  valid-sigstore-staging/answer.json` is one real answer of Sigstore's staging Rekor v2,
  frozen.

## V-10. Agent passports (contract 1.118, 20.144; vectors/passport/verify/)

- Each case is a directory with `passport.json`, `public-keys.json`, `status.json` when
  `expected.json` has `"status": true`, and `expected.json` with `at` (the time to check at,
  passed as `--at`), `exit`, `code`, and `stdout` for PASS or `stdout_prefix` (the line up to
  the colon) otherwise.
- Cases: valid, valid-with-status, valid-ml-dsa (a classic and a post-quantum key, both
  sign), before-key-change and after-key-change (customer-1 retired at 16:06:40.001 by a
  key.change adding customer-2), retired-key (customer-1 signs after its retirement:
  key_not_in_force), unlisted-key, changed-field (bad_signature), missing-signature (two keys
  in force, one signs), distrusted-before and distrusted-after (customer-1 not trusted after
  15:33:20.000: signed before it passes, after it key_not_in_force), other-tenant, expired
  (checked exactly at exp), not-yet-valid,
  revoked, status-bad-signature, status-expired, and the bad inputs not-canonical,
  unknown-alg and unsupported-version.
- vectors/signer/passport-*: /signer/v1/passport (contract 20.144 c) for signer
  implementations, in the signer vectors' shape; not for verifiers.

## V-11. Signed task mandates (contract 1.282, 20.194 h; vectors 1.196, vectors/mandate/verify/)

`tg-verify mandate <mandate.json> <public-keys.json> [--at <time>]` checks one signed task
mandate (20.194 a) and its hand-offs (20.194 c) offline, as `tg mandate verify` does. Exit 0
PASS, 1 FAIL, 2 BAD_INPUT, as V-1; the usage line or a file that cannot be read goes to
stderr with exit 2.

- Order, stopping at the first failure: the public-keys file (10.3; `BAD_INPUT public-keys`);
  the document (`format` "trugrant-mandate", `v` 1, else `BAD_INPUT mandate
  unsupported_version`; `body` the JCS text of kind task_mandate with exactly its 13 keys and
  every field well formed, `proof` an object, `delegations` a list of JCS texts of kind
  task_mandate_delegation with exactly their 13 keys, else `BAD_INPUT mandate|delegation
  bad_encoding`); the tenant (`FAIL mandate tenant_mismatch`); the proof (`FAIL proof`, or
  `BAD_INPUT proof` for a proof field missing or malformed); the time window [iat - 5 min,
  exp) (`FAIL mandate expired | not_yet_valid`); then each hand-off in order (`FAIL
  delegation`).
- Body fields: `mandate_id` "tgm_" and 22 base64url characters; `goal` 1 to 1000 characters;
  `iat` before `exp`, at most 7 days apart; `signer` {kind, id}: person (person_id = signer.id,
  idp_sub and key_size null), service (person_id, idp_sub and key_size null), template
  (person_id and idp_sub strings, key_size an integer). `limits` has exactly task (null or a
  non-empty string), access (read or write), scopes (1 to 50 of {channel (null or a string),
  server_or_service, tools_or_operations (1 to 50 globs), targets (1 to 50 globs or "any")}),
  max_calls and max_records (an integer or "none"), amount_limit ({amount in minor units,
  currency of 3 capital letters} or "none"). "No limit" is always stated, never null or
  absent.
- Proof by signer kind. A passkey assertion is checked as 4.3 a to e with the origin not
  checked (offline nothing pins it), by the credential of `proof.passkey.binding` (4.6: JCS
  of kind passkey_binding or passkey_recover of the tenant, every `binding_sigs` entry by a
  customer key of the public-keys file with `valid_from_time` at or before iat over
  "TG-REGISTER-V1\n" || binding, at least one), the key under the alg its binding states;
  `proof.passkey` null is `binding_missing` (check the mandate with the record export).
  person: the assertion over the body (its challenge base64url SHA-256 of the body) ->
  `binding_bad | bad_signature`. service: the admin's `proof.registration` (statement of kind
  mandate_signer, tenant, decision approve, signer_id = signer.id, its person_id, time at or
  before iat, its assertion by a passkey whose binding gives role admin -> `registration_bad`),
  alg ECDSA-P256, the agent in its `agents` (or agents null/absent: any) -> `signer_mismatch`,
  then the P-256 signature `proof.sig` over "TG-MANDATE-V1\n" || body -> `bad_signature`.
  template: `proof.sigs` as a passport's (V-10: every customer key in force at iat signs
  "TG-MANDATE-V1\n" || body -> `missing_signature | key_not_in_force | bad_signature`), the
  admin's `proof.template` statement (kind mandate_template, template_id = signer.id, as the
  registration -> `registration_bad`), and the body inside it (same goal, agent listed,
  limits narrower as below, exp - iat at most max_s seconds -> `template_exceeded`).
- Each hand-off i (1-based): tenant and mandate_id the body's, `parent_hash` lowercase hex
  SHA-256 of the previous element's text (the body's for the first), `from_agent` the previous
  element's agent (agent_id, then to_agent), `depth` = i (at most 8) -> `broken_link`; its
  limits narrower than or equal to the previous element's, and its exp no later -> `wider`;
  now before its exp -> `expired`.
- Narrower (20.194 c, k): the same task; a read parent allows only read; every child scope
  inside some parent scope (the parent's channel null or equal; server_or_service and each
  tool and target glob covered: the parent glob is "*", equal, matches a child with no "*",
  or both end in their only "*" and the child's prefix starts with the parent's; targets
  "any" only under "any"); max_calls and max_records no higher and never "none" under a
  number; amount_limit never "none" under an amount, else the same currency and no more.
- PASS line: `PASS mandate tenant=<t> id=<mandate_id> signer=<kind>:<id> agent=<agent>
  delegations=<n> exp=<exp>` (agent and exp of the last element). Otherwise `FAIL|BAD_INPUT
  <mandate|proof|delegation> <code>: <message>`.
- Where tg-verify is stricter than tg mandate verify (DEFAULTs, 1.14.0): a signature entry
  with an alg outside 3.6 is `BAD_INPUT proof unknown_alg`; the registration or template
  approval must carry its person_id; a passkey counts only under the alg its binding states.
  No vector depends on these.
- Cases: valid-person, valid-service, valid-template, valid-delegated, amount-within-delegation,
  narrow-equal and narrow-valid pass; tampered-body, bad-signature, unbound-passkey,
  service-bad-signature, registration-not-admin, template-exceeded,
  template-missing-signature, wider-delegation, later-delegation, broken-link, expired,
  other-tenant, unsupported-version, missing-limit, dropped-limit-delegation,
  amount-over-delegation, amount-dropped-delegation, and one hand-off per narrowing rule
  (narrow-task-dropped, -task-other, -access-write, -channel-any, -channel-other,
  -server-glob, -tool-glob, -tool-prefix, -tool-extra, -targets-any, -target-glob,
  -scope-extra, -max-calls-over, -max-records-none, -max-records-over, -amount-currency:
  `FAIL delegation wider`). Each `expected.json` has `at` (passed as `--at`), `exit`, `code`,
  and `stdout` or `stdout_prefix` as V-10.

## V-9. Names and test data the vectors pin

- Test key names in use are customer-1, customer-2, witness-1, witness-2, admin-1 (first
  admin, p_owner), admin-2 (p_dee), approver-1 (p_ana) and approver-2 (p_cy, ES256).
  approver-ed-1 (p_ben) is the Ed25519 passkey (contract 20.4). stranger-1 is an
  unregistered key. admin-1-recovered is p_owner's passkey after a recovery and staff-1 is
  the staff key s_ops1 (rp_id operator.example-tg.com), both from 1.17.
- `credential_id` = the first 16 bytes of SHA-256("tg-test-cred:" ‖ key name) (20.4).
- client_data_json is `{"type":…,"challenge":…,"origin":…,"crossOrigin":false}` in that order.
  authenticator_data is the rp_id hash, flags 0x05 and sign count 0.
- Witness kids are `w<n>-k1`. Customer kids are KMS ARNs ending in the key number.
- Export lines and public-keys files are written as JCS. The contract allows any JSON.
- The 5.4 sample leaves out `hold_id` and `review_id` when they are absent (`str?`). The
  generator does the same.
- `tg-verify/vectors/` is `trugrant/vectors/` without `gen/`, the generator's source (20.3).

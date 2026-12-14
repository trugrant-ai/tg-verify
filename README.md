# tg-verify

Checks a TruGrant record on your own computer. It reads an export file and a public-keys file
and answers PASS or FAIL. A FAIL names the entry and the check that failed. It needs no
network, no configuration and nothing from TruGrant beyond those two files.

```
tg-verify <export.jsonl> <public-keys.json> [--report <path>]
```

Four checks, in order: V1 chain, V2 checkpoint signatures, V3 Witness cosignatures, V4 passkey
approvals. Exit codes: 0 PASS, 1 FAIL, 2 bad input.

- Format: [`docs/FORMAT.md`](docs/FORMAT.md).
- Golden test vectors: [`vectors/`](vectors/README.md). They are a byte-exact copy of the
  TruGrant contract's vectors, and `vectors/MANIFEST.sha256` lists every file.

Build: `cargo build --release` gives `target/release/tg-verify`. `cargo test --release` runs
every vector in `vectors/verify/` and compares the exit code, stdout and report with its
`expected.json`.

The program is in `src/` (Rust, under about 1,500 lines): `json.rs` strict JSON and JCS,
`crypto.rs` hashes and signature checks, `check.rs` the input pass and V1 to V4, `main.rs`
the command line and report. Its only dependencies are `sha2`, `p256`, `ed25519-dalek` and
`base64`. It depends on nothing in the trugrant repo.

The report (`<export.jsonl>.report.json` unless `--report` names another path) is described in
FORMAT.md 11.5.

Licence: to be chosen by Mo before the repo goes public.

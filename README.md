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

## Worked example

Build it (Rust from `rust-toolchain.toml`; no other setup):

```
cargo build --release --locked
```

Check a record that is intact. The vectors include whole exports, so you can try it at once:

```
$ target/release/tg-verify vectors/verify/export--full-from-0/export.jsonl \
                           vectors/verify/export--full-from-0/public-keys.json
PASS tenant=lab1 entries=0..49 checkpoints=6 approvals=4
$ echo $?
0
```

Now one where a single byte of entry 11 was changed after it was recorded:

```
$ target/release/tg-verify vectors/verify/chain--flipped-byte/export.jsonl \
                           vectors/verify/chain--flipped-byte/public-keys.json
FAIL V1 seq=11 hash_mismatch: entry_hash ce6b2d72...3181 recomputes as f6f18927...2602
$ echo $?
1
```

(The hashes are printed in full; they are shortened here.) The FAIL line names the check
(V1), the entry (seq 11) and a code. The same facts are in the report file,
`vectors/verify/chain--flipped-byte/export.jsonl.report.json`:

```json
{
  "v": 1, "format": "tg-verify-report", "tool_version": "1.7.0",
  "result": "FAIL", "tenant": "lab1", "from": 0, "to": 29,
  "entries_checked": 11, "checkpoints_checked": 0, "approvals_checked": 0,
  "failure": {"check": "V1", "code": "hash_mismatch", "seq": 11, "line": null,
              "message": "entry_hash ce6b2d72...3181 recomputes as f6f18927...2602"},
  "notes": []
}
```

Other failures read the same way, for example a forged passkey approval
(`vectors/verify/approval--forged-signature`):

```
FAIL V4 seq=9 bad_signature: passkey signature does not check
```

A file that cannot be read or parsed gives exit code 2 and no verdict:

```
$ target/release/tg-verify nope.jsonl keys.json
cannot read nope.jsonl: No such file or directory (os error 2)
$ echo $?
2
```

To check your own record, export it from TruGrant (an `export.jsonl`) and use the
`public-keys.json` published for your tenant; tg-verify needs nothing else and makes no
network call.

## Build and test

Build: `cargo build --release` gives `target/release/tg-verify`. `cargo test --release` runs
every vector in `vectors/verify/` and compares the exit code, stdout and report with its
`expected.json`.

The program is in `src/` (Rust, under about 1,500 lines): `json.rs` strict JSON and JCS,
`crypto.rs` hashes and signature checks, `check.rs` the input pass and V1 to V4, `main.rs`
the command line and report. Its only dependencies are `sha2`, `p256`, `ed25519-dalek`,
`base64` and `crypto-bigint` (RSA for RS256 passkeys), all from crates.io. It depends on nothing in the trugrant repo.

The report (`<export.jsonl>.report.json` unless `--report` names another path) is described in
FORMAT.md 11.5.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Unless you state otherwise, any contribution you
submit for inclusion in this work, as defined in the Apache-2.0 license, is dual-licensed as
above, without any additional terms or conditions.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

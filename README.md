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

Status: step 0. The format and vectors are in place; the program itself is written next (plan
step 2), in Rust, as one static binary with one dependency set, under about 1,500 lines. It
depends on nothing in the trugrant repo.

Licence: to be chosen by Mo before the repo goes public.

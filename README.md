# tg-verify

Checks a TruGrant record on your own computer. It reads an export file and a public-keys file
and answers PASS or FAIL. A FAIL names the entry and the check that failed. It needs no
network, no configuration and nothing from TruGrant beyond those two files.

```
tg-verify <export.jsonl> <public-keys.json> [--report <path>] [--tlog <anchors.json>] [--tlog-require]
```

Four checks, in order: V1 chain, V2 checkpoint signatures, V3 Witness cosignatures, V4 passkey
approvals. Exit codes: 0 PASS, 1 FAIL, 2 bad input.

Signatures: ECDSA-P256 and ML-DSA-65 (FIPS 204, post-quantum; the RustCrypto `ml-dsa` crate,
pure Rust). A record whose checkpoints carry both is checked for both. A tg-verify older than
1.9.0 reports `unknown_alg` (exit 2) on an ML-DSA-65 signature, never a pass.

Hash-only entries: a record line may stand for an entry whose body is gone, marked
"expired" (retention), "erased" (a privacy erasure) or "withheld" (another person's entry in
a privacy access export, 1.10.0); V1 checks each against the chain. An older tg-verify
refuses "withheld" with exit 2, never a pass.

Optional V5, with `--tlog`: the anchors file (`tg export --tlog` writes it next to the export)
proves offline that each anchored checkpoint is in a batch signed by the Witness and recorded
in a public transparency log (Sigstore's Rekor v2). It needs the `tlog` object in the
public-keys file: the genesis pin, the Witness's batch keys and the log keys. Keep your own
copy of that object from onboarding. `--tlog-require` fails when nothing is anchored.
FORMAT.md 20.145 also describes the fork check (`tg tlog check`), which anyone can write.

A customer-run Witness (1.13.0): a tenant can name its own Witness next to TruGrant's, so a
checkpoint counts only with both cosignatures. If that Witness is lost for good, a recorded
break-glass case (approved by the admin quorum, then a 72-hour wait that any admin can cancel)
removes it; V3 accepts the checkpoints without it only up to the key change that removes it, and
only when the case checks. FORMAT.md V-5.

Keys not trusted after a time (1.12.0): when a signing key is lost or stolen, the key change that
replaces it can say the old key is not trusted after a stated time. The checkpoint covering that
change is signed by the new key, a checkpoint the old key signed after that time is not counted
(the next checkpoint covers its entries), and the report says so in one note per key. FORMAT.md
20.211 a.

Agent passports (1.11.0): a passport is the signed summary of what one agent may do (its
owner, purpose, autonomy, allowed servers, tools, targets and holds, limits, and the rules
bundle it came from), valid for 24 hours. The status list names the agents that are suspended
or retired.

```
tg-verify passport <passport.json> <public-keys.json> [--status <status.json>] [--at <time>]
```

It checks the signatures against the customer keys in force when the passport was issued
(key changes included, from the public-keys file's `valid_from_time`, `retired_time` and
`not_trusted_after`), that
every one of those keys signed, that it has not expired and, with `--status`, that the
status list is signed the same way, current, and does not list the agent. A passport
describes what the agent may do; TruGrant still decides each call. FORMAT.md 20.144.

Signed task mandates (1.14.0): a mandate is one task a person, a registered service or an
approved template gave an agent (goal, limits, time window), and each hand-off to another
agent may only narrow it.

```
tg-verify mandate <mandate.json> <public-keys.json> [--at <time>]
```

It checks the signer's proof (a passkey assertion with its binding, a service signature with
the admin's registration, or a template's customer-key signatures with the admin's template),
the time window, and that each hand-off follows its parent and is no wider than it. FORMAT.md
V-11.

Agent interconnect (tg-interconnect-verify 0.1.0, in `interconnect-verify/`): when an agent of
one company calls a service or an agent of another, the calling side's Gate sends the agent's
passport, its Gate key certificate and a signed request attestation; the answering side signs
an action attestation back, and each period the two sides exchange signed leg files. A company
with no TruGrant tenant checks all of it offline with only the sender's partner card:

```
tg-interconnect-verify request <card.json> <passport.json> <gate-cert.json> <request-attestation.txt> <request.bin>
    --to <your tenant> [--status <status.json>] [--seen <seen.json>] [--at <time>]
tg-interconnect-verify action <card.json> <gate-cert.json> <action.txt> <request-attestation.txt> [--at <time>]
tg-interconnect-verify document <document.json> <card.json> --kind <kind>
tg-interconnect-verify clearing <ours.json> <theirs.json> [--report <path>]
```

`request` checks, in order, the card against its own keys, the Gate key certificate the
attestation names, the attestation's signature, that it is from the card's tenant and to you,
its window, the digest of the request as you received it (`request.bin`: the method, a line
feed, the path and query, a line feed, the body bytes), the passport (as `tg-verify passport`,
against the card's keys) and its agent, and that the nonce is not in `--seen`. `action` checks
the answer to a request you sent. `document` checks an agreement, a Gate key certificate, a leg
file or a clearing report against a card. `clearing` classifies the lines of two leg files
agreed, mismatched, one-sided or unjoined. It is its own small program beside tg-verify (it
reuses tg-verify's JSON reader and signature checks); its vectors are `vectors/interconnect`.
FORMAT.md 20.168.

- Format: [`docs/FORMAT.md`](docs/FORMAT.md).
- Golden test vectors: [`vectors/`](vectors/README.md). They are a byte-exact copy of the
  TruGrant contract's vectors, and `vectors/MANIFEST.sha256` lists every file.

## Download and run

Ready-made binaries are on the [latest release](https://github.com/trugrant-ai/tg-verify/releases/latest):
one file per platform, nothing to install, no Rust needed.

| Platform | File |
|---|---|
| Linux x86-64 (static) | `tg-verify-x86_64-unknown-linux-musl` |
| Linux arm64 (static) | `tg-verify-aarch64-unknown-linux-musl` |
| macOS Intel | `tg-verify-x86_64-apple-darwin` |
| macOS Apple silicon | `tg-verify-aarch64-apple-darwin` |
| Windows x86-64 | `tg-verify-x86_64-pc-windows-msvc.exe` |

Linux and macOS (set `t` to your platform's name from the table):

```sh
t=x86_64-unknown-linux-musl
curl -fsSLo tg-verify "https://github.com/trugrant-ai/tg-verify/releases/latest/download/tg-verify-$t"
chmod +x tg-verify
./tg-verify export.jsonl public-keys.json
```

Windows (PowerShell):

```powershell
Invoke-WebRequest "https://github.com/trugrant-ai/tg-verify/releases/latest/download/tg-verify-x86_64-pc-windows-msvc.exe" -OutFile tg-verify.exe
.\tg-verify.exe export.jsonl public-keys.json
```

macOS may refuse a downloaded file the first time; `xattr -d com.apple.quarantine tg-verify`
clears that. For a fixed version, replace `latest/download` with `download/v<version>`, for
example `https://github.com/trugrant-ai/tg-verify/releases/download/v1.7.0`.

## Check the signature (optional)

Every release also has `SHA256SUMS` and its Sigstore signature (`SHA256SUMS.sigstore.json`,
with `SHA256SUMS.sig` and `SHA256SUMS.pem` beside it). The release workflow,
[`.github/workflows/release.yml`](.github/workflows/release.yml), signs with GitHub's OIDC
identity and records the signature in the public Rekor log: there is no private key to
trust, only this workflow at a `v*` tag of this repository. Checking needs
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.x or later.

Linux and macOS, in the folder where you downloaded the binary (same `t` as above):

```sh
base=https://github.com/trugrant-ai/tg-verify/releases/latest/download
curl -fsSL --remote-name-all "$base/tg-verify-$t" "$base/SHA256SUMS" "$base/SHA256SUMS.sigstore.json"
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/trugrant-ai/tg-verify/\.github/workflows/release\.yml@refs/tags/v'
sha256sum -c --ignore-missing SHA256SUMS     # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
```

`cosign` prints `Verified OK` and `sha256sum` prints `tg-verify-<platform>: OK`; do not run
the binary if either does not. Then `chmod +x "tg-verify-$t"` and, if you like,
`sudo mv "tg-verify-$t" /usr/local/bin/tg-verify`.

Windows (PowerShell):

```powershell
$base = "https://github.com/trugrant-ai/tg-verify/releases/latest/download"
$f = "tg-verify-x86_64-pc-windows-msvc.exe"
foreach ($n in $f, "SHA256SUMS", "SHA256SUMS.sigstore.json") { Invoke-WebRequest "$base/$n" -OutFile $n }
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com `
  --certificate-identity-regexp '^https://github\.com/trugrant-ai/tg-verify/\.github/workflows/release\.yml@refs/tags/v'
$want = ((Select-String -Path SHA256SUMS -SimpleMatch $f).Line -split '\s+')[0]
$got = (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()
if ($got -ne $want) { throw "SHA-256 mismatch: do not run $f" } else { "OK $f" }
Rename-Item $f tg-verify.exe
```

To rebuild a release binary yourself and compare it byte for byte, see
[Rebuild a release binary](#rebuild-a-release-binary).

## Worked example

The examples use the test exports in this repository (`git clone https://github.com/trugrant-ai/tg-verify`)
and the `tg-verify` binary downloaded above. If you built it from source instead
(see [Build from source](#build-from-source)), run `target/release/tg-verify`.

Check a record that is intact. The vectors include whole exports, so you can try it at once:

```
$ tg-verify vectors/verify/export--full-from-0/export.jsonl \
                vectors/verify/export--full-from-0/public-keys.json
PASS tenant=lab1 entries=0..49 checkpoints=6 approvals=4
$ echo $?
0
```

Now one where a single byte of entry 11 was changed after it was recorded:

```
$ tg-verify vectors/verify/chain--flipped-byte/export.jsonl \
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
$ tg-verify nope.jsonl keys.json
cannot read nope.jsonl: No such file or directory (os error 2)
$ echo $?
2
```

To check your own record, export it from TruGrant (an `export.jsonl`) and use the
`public-keys.json` published for your tenant; tg-verify needs nothing else and makes no
network call.

## Build from source

Build (Rust from `rust-toolchain.toml`; no other setup): `cargo build --release --locked` gives `target/release/tg-verify`. `cargo test --release` runs
every vector in `vectors/verify/` (and, with `--tlog`, in `vectors/tlog/verify/`) and compares the exit code, stdout and report with its
`expected.json`.

The program is in `src/` (Rust, under about 2,000 lines): `json.rs` strict JSON and JCS,
`crypto.rs` hashes and signature checks, `check.rs` the input pass and V1 to V4, `tlog.rs` V5, `main.rs`
the command line and report. Its only dependencies are `sha2`, `p256`, `ed25519-dalek`,
`base64` and `crypto-bigint` (RSA for RS256 passkeys), all from crates.io. It depends on nothing in the trugrant repo.

The report (`<export.jsonl>.report.json` unless `--report` names another path) is described in
FORMAT.md 11.5.

### Rebuild a release binary

The Linux release binaries are reproducible: static (musl), linked with the toolchain's own
`rust-lld`, with the build paths replaced by fixed prefixes. With the toolchain from
`rust-toolchain.toml`, on any Linux machine, at the release's tag:

```sh
git clone https://github.com/trugrant-ai/tg-verify && cd tg-verify
git checkout v1.7.0
t=x86_64-unknown-linux-musl    # or aarch64-unknown-linux-musl
rustup target add $t
RUSTFLAGS="-C linker=rust-lld --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$PWD=/src" \
  cargo build --release --locked --target $t
sha256sum target/$t/release/tg-verify
```

The hash equals the `tg-verify-<target>` line of that release's `SHA256SUMS`. The macOS and
Windows binaries are built from the same sources and lock file but linked by the platform's
own linker, so their hashes are not expected to match a local build.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Unless you state otherwise, any contribution you
submit for inclusion in this work, as defined in the Apache-2.0 license, is dual-licensed as
above, without any additional terms or conditions.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

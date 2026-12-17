# Security policy

tg-verify is the tool that tells a TruGrant customer, an auditor or anyone else whether a
record is intact. A bug that lets it answer PASS for a record that should FAIL is the most
serious kind of bug it can have, and we want to hear about it.

## Reporting a vulnerability

Please report privately, by either route:

- GitHub: the **Security** tab of this repository > **Report a vulnerability** (private
  vulnerability reporting).
- Email: security@trugrant.com.

Please do not open a public issue or pull request for a vulnerability.

A useful report includes the tg-verify version (`Cargo.toml`, also `tool_version` in the
report file) or commit, the export and public-keys files that show the problem (or how to make
them), what tg-verify answered and what you expected.

## What happens next

- We acknowledge your report within **3 business days**.
- We confirm or rule out the problem and keep you informed until it is fixed.
- We fix it here, add a test vector that would have caught it, and credit you in the release
  notes unless you ask us not to.

## In scope

- Any input on which tg-verify answers PASS although a check in [`docs/FORMAT.md`](docs/FORMAT.md)
  should fail (V1 chain, V2 checkpoint signatures, V3 Witness cosignatures, V4 passkey
  approvals).
- A FAIL that names the wrong check, entry or code, where that would mislead an auditor.
- Crashes, hangs or unbounded memory use on any input file.
- A golden test vector in `vectors/` that contradicts FORMAT.md.

## Not in scope

- The test keys in `vectors/keys/` and the keys behind the vectors are published on purpose
  (see `vectors/README.md`). Finding them is not a vulnerability.
- TruGrant's hosted services. Report those to security@trugrant.com as well; this policy
  covers only this repository.

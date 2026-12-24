---
title: Verification
description: The five stages, what each one asks, why they are reported separately, and why a skipped one is not a pass.
---

wacz-auth describes verification as four checks. wacz-signer adds a fifth that the spec leaves to the reader — is the signed hash the hash of the data you hold — and reports all five separately rather than collapsing them into one boolean, because the answers mean different things.

```ts file="src/verify.ts#VerifyReport"
```

A signature that verifies against a certificate whose chain reaches no trusted root is **not** "invalid" the way a tampered archive is. The cryptography is intact; only the vouching authority is unknown. Collapsing that into `false` throws away the distinction a reader needs in order to decide what to do next.

## The five stages

| Stage | Question | openssl | Skipped when |
| --- | --- | --- | --- |
| `signature` | Does the signature match the hash under the certificate's key? | `dgst -sha256 -verify` | — |
| `chain` | Does the chain reach a supplied trust anchor? | `verify -CAfile` | no `--root` |
| `domain` | Is the certificate valid for the domain it claims? | `x509 -checkhost` | — |
| `timestamp` | Does the RFC 3161 token cover this signature, under a supplied TSA root? | `ts -verify` | no `--tsa-root`, or no `timeSignature` |
| `binding` | Is `signedData.hash` the hash of the data you hold? | `dgst -sha256` (for `--data`) | no `--data` |

### signature

```ts file="src/verify.ts#signature-stage"
```

The public key comes out of the leaf certificate; the signed bytes are the hash string exactly as it appears in the file, `sha256:` prefix included and no trailing newline.

### chain

`openssl verify -CAfile roots.pem -untrusted untrusted.pem leaf.pem`. The spec stores the whole chain glued into one `domainCert` string, but openssl wants the leaf and its issuers in separate files, so every consumer has to split on `-----BEGIN CERTIFICATE-----`.

**Validity is judged as of the timestamp**, not as of now — once the timestamp stage has passed under a TSA root you supplied. Then `-attime` pins the check to the instant the token asserts, and the report says which instant that was. A signing certificate outlives its window long before anyone verifies; asking whether it is valid *today* answers a question nobody has.

A token that has not passed is not proof of anything: a self-made authority can claim any instant. So without `--tsa-root`, or when the timestamp stage fails, the check stays on the clock, and the detail says so (`as of now (the timestamp did not pass, so its time is not used)`). Before v0.10.0 the token's instant was used whether or not anyone trusted its authority. `--allow-expired` remains for a payload with no token: it asks nothing about time at all.

With no trust roots supplied, this stage is `skipped`. That is deliberate and it is not the same as failing.

### domain

`openssl x509 -checkhost <domain>` rather than comparing the CN by hand. `-checkhost` applies the name-matching rules a TLS client uses, including wildcards and `subjectAltName` — rules that are easy to reimplement subtly wrong.

### timestamp

```ts file="src/verify.ts#timestamp-stage"
```

The anchor is the TSA root you pass with `--tsa-root` (repeatable). The certificates the token carries go in as `-untrusted`: they can complete a path to the root you chose, never stand in for one. Without `--tsa-root`, who issued the token cannot be said — an authority vouching for itself is not a timestamp: anyone can run one — but whether the token covers this signature still can. So the token is checked under its own leaf (`-partial_chain`): a token that does not cover this signature, or will not verify at all, is `failed`; one that does is `skipped`, and `--allow-skipped timestamp` does not let a broken token through. Before v0.10.0 the token's last certificate was taken as the root and a sound token was reported `ok`.

### binding

The signature stage checks the signature against `signedData.hash` as written, so the genuine signature of a *different* file — another archive's `datapackage.json`, another version's `replay.json` — passes it. Only you can say which bytes you mean:

- `--data <file>` hashes the file (sha256, the `sha256:<hex>` form `sign --file` writes) and compares it with `signedData.hash`, and with the digest's own `hash` when `--file` is a whole `datapackage-digest.json`. A match is `ok`.
- Without `--data`, a digest whose own `hash` differs from `signedData.hash` is `failed`: the signature belongs to other data. When the two agree the stage is `skipped` — a digest that agrees with itself says nothing about the file next to it.

For a WACZ, `--data` is the `datapackage.json` you extracted; for a replay bundle, the `replay.json`.

## Three statuses, not two

| Status | Meaning |
| --- | --- |
| `ok` | The check ran and passed. |
| `failed` | The check ran and did not pass. |
| `skipped` | The check could not be asked — no root given, no TSA root, no data, no `timeSignature`. |

`valid` is true only when **every stage is ok**. A skipped stage is not a pass: each of them is a way for a signature somebody else made to get through — a self-made CA (no `--root`), a self-made timestamp authority (no `--tsa-root`), the genuine signature of other data (no `--data`). The CLI exits 1 and names the stages it skipped:

```
not valid (skipped: timestamp, binding)
```

When you know what you are leaving out, name those stages with `--allow-skipped` (comma-separated; `allowSkipped` in the library). They are named one by one, so that leaving out `--root` does not also let a signature of other data through. A failed stage is never allowed. Before v0.10.0 `valid` was true whenever nothing failed.

`POST /verify` answers the same way. It never sees the data, so its binding stage passes only on a `dataHash` you computed and sent; the digest's own `hash` is the file's claim, which can fail the stage but not pass it.

## What openssl said

When a stage fails, the detail line is openssl's own words, not a rewrite:

```
FAILED   chain      error 10 at 0 depth lookup: certificate has expired
```

Picking that line out takes a little care. `openssl verify` prints the reason and then a summary line that repeats none of it, so taking the last line would report `verification failed` and drop `certificate has expired` — the only part worth reading. Some subcommands also open with banners (`Using configuration from …`) that are not the failure, so taking the *first* line reports noise instead.

## Input that cannot be examined

A `domainCert` with no certificate in it produces a report, not an exception:

```
  FAILED   signature  certificate chain contains no PEM certificates
  skipped  chain      certificate chain contains no PEM certificates
  skipped  domain     certificate chain contains no PEM certificates
  skipped  timestamp  certificate chain contains no PEM certificates
  skipped  binding    certificate chain contains no PEM certificates
```

The caller asked whether an archive checks out, and "no, there is no certificate in it" is an answer. One failed stage rather than five, because it is one problem — and throwing instead would make the CLI exit on a stack trace, indistinguishable from openssl being missing.

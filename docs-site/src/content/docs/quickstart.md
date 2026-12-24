---
title: Quickstart
description: Issue an identity, sign a datapackage.json, and verify the result.
---

wacz-signer needs `openssl` on `PATH` and Node 26. Nothing else.

```console
$ openssl version
OpenSSL 3.6.3 9 Jun 2026 (Library: OpenSSL 3.6.3 9 Jun 2026)
```

## 1. Issue an identity

```console
$ wacz-signer init --dir ./id --domain sign.dev.local
identity for sign.dev.local in ./id
  signing certificate  ./id/insecure-dev-signer.crt
  trust root           ./id/insecure-dev-ca.crt
  timestamps           pass --tsa-url to sign; wacz-signer issues none
```

The `insecure-dev-` in every filename is not decoration. These keys are **safe to leak**: the CA reaches no trust store, and the certificates sign nothing anyone trusts. Commit the identity directory, mount it read-only, hand it around. A file called `signer.key` says none of that, and someone who finds one in a repository or a log **starts responding to an incident that did not happen**.

wacz-signer issues no timestamps of its own. It used to, and the stand-in that did restarted its serial number at `01` for every signature — RFC 3161 says serials MUST be unique per authority, so what came out looked like a timestamp and was not one. Timestamping is now somebody else's job, named by `--tsa-url`.

The signing key is ECDSA P-256, matching what the reference implementation uses. The certificate carries `subjectAltName=DNS:<domain>`, because the domain stage checks names the way a TLS client does rather than reading the CN by hand.

## 2. Sign

```console
$ wacz-signer sign --dir ./id --file datapackage.json --out datapackage-digest.json \
    --tsa-url http://localhost:3004/api/v1/timestamp
```

`--file` hashes the file for you. `--hash sha256:…` takes a digest you already have — for example one a capture pipeline computed.

`--tsa-url` is optional. Without it the signature carries no `timeSignature` and no `timestampCert`, and verification reports the timestamp stage as `skipped` rather than failing — wacz-auth makes both members optional, and a signature with no timestamp is weaker rather than broken. Weaker, so not valid either: verification passes it only when you name the stage with `--allow-skipped timestamp`.

The result is the file that belongs at the WACZ root:

```json
{
  "path": "datapackage.json",
  "hash": "sha256:128e81a6…",
  "signedData": {
    "hash": "sha256:128e81a6…",
    "created": "2026-08-01T13:59:39.504Z",
    "software": "wacz-signer/0.3.0",
    "version": "0.1.0",
    "signature": "MEQCIGS0Ydsd…",
    "domain": "sign.dev.local",
    "domainCert": "-----BEGIN CERTIFICATE-----\n…",
    "timeSignature": "MIIJHTADAgEAMIIJFAYJ…",
    "timestampCert": "-----BEGIN CERTIFICATE-----\n…"
  }
}
```

## 3. Verify

```console
$ wacz-signer verify --file datapackage-digest.json --root ./id/insecure-dev-ca.crt \
    --tsa-root ./tsa-root.crt --data datapackage.json
  ok       signature  signature matches the hash under the certificate's key
  ok       chain      chain reaches a supplied trust root, as of the timestamp (…)
  ok       domain     certificate is valid for sign.dev.local
  ok       timestamp  timestamp covers this signature under a supplied TSA root, as of …
  ok       binding    signedData.hash is the hash of the data supplied

valid
```

Three things come from you, not from the file: the root you trust for the signing certificate (`--root`), the root you trust for the timestamp authority (`--tsa-root`), and the data the signature should cover (`--data` — `datapackage.json` for a WACZ). Leave one out and its stage reports `skipped` rather than `failed`, and the verdict is **not valid**: each skipped stage is a way for somebody else's signature to get through.

The signature made in step 2 has no timestamp (no `--tsa-url`), so here the timestamp stage is skipped whatever you pass:

```console
$ wacz-signer verify --file datapackage-digest.json --root ./id/insecure-dev-ca.crt
  ok       signature  signature matches the hash under the certificate's key
  ok       chain      chain reaches a supplied trust root, as of now
  ok       domain     certificate is valid for sign.dev.local
  skipped  timestamp  no timeSignature
  skipped  binding    no data supplied to compare signedData.hash with

not valid (skipped: timestamp, binding)

$ wacz-signer verify --file datapackage-digest.json --root ./id/insecure-dev-ca.crt \
    --data datapackage.json --allow-skipped timestamp
  …
  skipped  timestamp  no timeSignature
  ok       binding    signedData.hash is the hash of the data supplied

valid (allowed to skip: timestamp)
```

`--allow-skipped` names the stages you accept as skipped, one by one, so that leaving out one thing does not let the others go too. A failed stage is never allowed. See [Verification](/verification/).

The exit code is 0 when valid and 1 when not — a stage failed, or one was skipped that you did not allow — so this drops into a script without parsing the output. A file with no `signedData` in it is also 1. It is 2 when verify could not run at all — a file that is not there, a flag it does not know — and the reason is on stderr.

## The failure you should try first

```console
$ wacz-signer init --dir ./expired --domain sign.dev.local --signer-days 0
$ wacz-signer sign --dir ./expired --hash sha256:3dd086a0… --out expired.json
$ wacz-signer verify --file expired.json --root ./expired/insecure-dev-ca.crt --allow-skipped timestamp,binding
  ok       signature  signature matches the hash under the certificate's key
  FAILED   chain      error 10 at 0 depth lookup: certificate has expired (as of now)
  ok       domain     certificate is valid for sign.dev.local
  skipped  timestamp  no timeSignature
  skipped  binding    no data supplied to compare signedData.hash with

not valid
```

`--signer-days 0` issues an identity that is already past its validity. This is not an exotic case: signing certificates are deliberately short-lived, so by the time anyone verifies an archive, expiry is the *normal* state.

**A timestamp answers this on its own — from an authority you trust.** When the payload carries one and it passes under your `--tsa-root`, every certificate is judged as of the instant that token asserts — was it valid *when it signed* — rather than as of now, which it never is. Without `--tsa-root` the token's instant is not used: a self-made authority can claim any time. The identity above has no timestamp, so there is nothing to anchor to and the check stays on the clock.

```console
$ wacz-signer verify --file signed-with-a-token.json --root ./insecure-dev-ca.crt --tsa-root ./tsa-root.crt --data datapackage.json
  ok       chain      chain reaches a supplied trust root, as of the timestamp (2022-01-18T19:00:12.000Z)
```

`--allow-expired` remains for the case with no token: it stops asking about time altogether, which also accepts a certificate that had already expired when it signed. Reach for it only when you have established the signing date some other way.

```console
$ wacz-signer verify --file expired.json --root ./expired/insecure-dev-ca.crt --allow-expired --allow-skipped timestamp,binding
  ok       chain      chain reaches a supplied trust root, validity window not checked
```

## As a service

```console
$ wacz-signer serve --dir ./id --port 8080 --token "$WACZ_SIGNER_TOKEN" \
    --tsa-url http://localhost:3004/api/v1/timestamp --tsa-root ./tsa-root.crt
wacz-signer serving sign.dev.local on http://127.0.0.1:8080
  POST /sign    (bearer token required)
  POST /verify
```

Shaped like [authsign](https://github.com/webrecorder/authsign):

```console
$ curl -s -X POST http://127.0.0.1:8080/sign \
    -H "authorization: Bearer $WACZ_SIGNER_TOKEN" \
    -H 'content-type: application/json' \
    -d '{"hash":"sha256:128e81a6…"}' > signed.json

$ curl -s -X POST http://127.0.0.1:8080/verify \
    -H 'content-type: application/json' \
    -d "{\"signedData\": $(cat signed.json), \"dataHash\": \"sha256:128e81a6…\"}"
{
  "valid": true,
  "stages": { "signature": { "status": "ok", … }, … }
}
```

`/verify` never sees the data, so its binding stage passes only on a `dataHash` you computed yourself — the hash of the file you mean. A whole `datapackage-digest.json` is accepted too, but its own `hash` is the file's claim: it can fail the binding stage, never pass it. `/verify` trusts the server's own CA for the chain and the roots given to `serve --tsa-root` for the timestamp; without `--tsa-root` its timestamp stage is skipped and the answer is not valid.

Only `/sign` takes a bearer token. Verification reveals nothing a holder of the archive does not already have, while signing is the thing that must not be open to anyone who can reach the port.

The reason to run this rather than call the library is to keep the signing key off the machine doing the capturing: the capture process sends a hash and gets a signature back, and never holds anything that could sign a second archive.

---
title: Quickstart
description: 身元を発行し、datapackage.json に署名し、結果を検証する。
---

必要なのは `PATH` 上の `openssl` と Node 26 だけです。

```console
$ openssl version
OpenSSL 3.6.3 9 Jun 2026 (Library: OpenSSL 3.6.3 9 Jun 2026)
```

## 1. 身元を発行する

```console
$ wacz-signer init --dir ./id --domain sign.dev.local
identity for sign.dev.local in ./id
  signing certificate  ./id/insecure-dev-signer.crt
  trust root           ./id/insecure-dev-ca.crt
  timestamps           pass --tsa-url to sign; wacz-signer issues none
```

ファイル名の `insecure-dev-` は飾りではありません。ここで作られる鍵は**漏れても困らない**ものです —— この CA はどの信頼ストアにも入らず、証明書は誰も信用していないものに署名します。identity ディレクトリごとコミットして構いませんし、読み取り専用でマウントして配っても構いません。`signer.key` という名前ではそれが伝わらず、リポジトリやログの中で見つけた人が**起きていない事故の対応を始めてしまいます**。

wacz-signer はタイムスタンプを自分では発行しません。以前は発行していましたが、その代役は**署名のたびにシリアル番号を `01` に戻していました** —— RFC 3161 はシリアルが認証局ごとに一意で**なければならない**と定めているので、出てきたものはタイムスタンプに見えてタイムスタンプではありませんでした。時刻の付与は `--tsa-url` で指す別の当事者の仕事になりました。

署名鍵は ECDSA P-256 で、リファレンス実装と同じです。証明書には `subjectAltName=DNS:<domain>` を入れます。domain 段階は CN を手で読むのではなく、TLS クライアントと同じ規則で名前を照合するからです。

## 2. 署名する

```console
$ wacz-signer sign --dir ./id --file datapackage.json --out datapackage-digest.json \
    --tsa-url http://localhost:3004/api/v1/timestamp
```

`--file` を渡すとファイルのハッシュを計算します。既にダイジェストがあるなら `--hash sha256:…` を使います（キャプチャ側で計算済みの場合など）。

`--tsa-url` は任意です。付けない場合、署名は `timeSignature` も `timestampCert` も持たず、検証では timestamp 段階が失敗ではなく `skipped` になります —— wacz-auth はどちらの項目も任意としており、タイムスタンプの無い署名は**壊れているのではなく弱い**からです。弱いので、valid でもありません。検証が通すのは、`--allow-skipped timestamp` でその段を名指したときだけです。

出力は WACZ のルートに置くファイルそのものです。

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

## 3. 検証する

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

ファイルからではなく、確かめる人が持ち込む物が 3 つあります。署名用証明書について信頼するルート（`--root`）、タイムスタンプ局について信頼するルート（`--tsa-root`）、署名が覆うはずのデータ（`--data`。WACZ なら `datapackage.json`）です。どれかを省くと、その段階は `failed` ではなく `skipped` になり、判定は **not valid** です。skipped の段は、どれも誰かほかの人の署名が通る道だからです。

手順 2 で作った署名はタイムスタンプを持たない（`--tsa-url` 無し）ので、ここでは何を渡しても timestamp の段が skipped です。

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

`--allow-skipped` は、skipped を受け入れる段を 1 つずつ名指します。1 つを省いたことで、ほかまで一緒に通らないようにするためです。failed の段は決して通しません。詳しくは [Verification](/verification/) を参照してください。

終了コードは、valid なら 0、そうでなければ 1 です（落ちた段がある、または許していない段が skipped）。出力を解析しなくてもスクリプトに組み込めます。`signedData` を持たないファイルも 1 です。ファイルが無い・知らないフラグがある、など検証そのものを始められなかったときは 2 で、その訳は標準エラーに出ます。

## 最初に試すべき失敗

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

`--signer-days 0` は、発行時点で既に有効期限を過ぎた身元を作ります。これは特殊なケースではありません。署名用証明書は意図的に短命なので、誰かが検証する頃には期限切れなのが**通常の状態**です。

**タイムスタンプがあれば、これは自動で解決します —— 信頼する局のものなら。** ペイロードがトークンを持ち、それが `--tsa-root` の下で通るとき、証明書はすべて**そのトークンが主張する瞬間**で判定されます —— 「署名したときに有効だったか」であって、「今も有効か」（決してそうではない）ではありません。`--tsa-root` が無ければトークンの時刻は使いません。自作の局は任意の時刻を名乗れるからです。上の身元はタイムスタンプを持たないので、基準にできるものが無く、検査は時計のままです。

```console
$ wacz-signer verify --file signed-with-a-token.json --root ./insecure-dev-ca.crt --tsa-root ./tsa-root.crt --data datapackage.json
  ok       chain      chain reaches a supplied trust root, as of the timestamp (2022-01-18T19:00:12.000Z)
```

`--allow-expired` はトークンの無い場合のために残っています。時刻を一切問わなくなるので、**署名した時点で既に失効していた証明書も通します**。署名日を別の手段で確かめたうえでのみ使ってください。

```console
$ wacz-signer verify --file expired.json --root ./expired/insecure-dev-ca.crt --allow-expired --allow-skipped timestamp,binding
  ok       chain      chain reaches a supplied trust root, validity window not checked
```

## サービスとして動かす

```console
$ wacz-signer serve --dir ./id --port 8080 --token "$WACZ_SIGNER_TOKEN" \
    --tsa-url http://localhost:3004/api/v1/timestamp --tsa-root ./tsa-root.crt
wacz-signer serving sign.dev.local on http://127.0.0.1:8080
  POST /sign    (bearer token required)
  POST /verify
```

[authsign](https://github.com/webrecorder/authsign) と同じ形です。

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

`/verify` はデータを見ないので、binding の段が通るのは、確かめる人が自分で計った `dataHash`（そのファイルのハッシュ）に対してだけです。`datapackage-digest.json` 全体も受けますが、その `hash` はファイルの主張なので、段を落とすことはあっても通すことはありません。`/verify` は、鎖についてはサーバー自身の CA を、タイムスタンプについては `serve --tsa-root` で渡したルートを信頼します。`--tsa-root` が無ければ timestamp の段は skipped で、答えは not valid です。

トークンで守るのは `/sign` だけです。検証は、そのアーカイブを持っている人が既に知っていること以上を明かしません。一方、署名はポートに到達できる誰にでも開いていてはいけないものです。

ライブラリを直接呼ばずにこれを動かす理由は、**署名鍵をキャプチャする機械に置かない**ためです。キャプチャ側はハッシュを送って署名を受け取るだけで、2 本目のアーカイブに署名できるものは何も持ちません。

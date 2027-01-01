---
title: Verification
description: 5 段階が何を問うているか、なぜ分けて報告するのか、なぜ skipped は通過でないのか。
---

wacz-auth は検証を 4 つの確認として記述しています。wacz-signer は、仕様が読み手に任せた 5 つ目 —— 署名されたハッシュは、手元のデータのハッシュか —— を足し、5 つを 1 つの真偽値にまとめず、段階ごとに報告します。答えの意味が違うからです。

```ts file="src/verify.ts#VerifyReport"
```

信頼済みルートに届かない証明書の下で署名が検証できた場合、それは改竄されたアーカイブと同じ意味で「無効」なのでは**ありません**。暗号的には健全で、保証している当事者が分からないだけです。これを `false` に潰すと、読み手が次に何をすべきか決めるための区別が消えます。

## 5 つの段階

| 段階 | 問い | openssl | skipped になるとき |
| --- | --- | --- | --- |
| `signature` | 署名は、証明書の鍵の下でハッシュと一致するか | `dgst -sha256 -verify` | — |
| `chain` | 鎖は、渡された信頼アンカーに届くか | `verify -CAfile` | `--root` が無い |
| `domain` | 証明書は、名乗っているドメインに対して有効か | `x509 -checkhost` | — |
| `timestamp` | RFC 3161 トークンは、渡された TSA のルートの下で、この署名を覆っているか | `ts -verify` | `--tsa-root` が無い・`timeSignature` が無い |
| `binding` | `signedData.hash` は、手元のデータのハッシュか | `dgst -sha256`（`--data` のとき） | `--data` が無い |

### signature

```ts file="src/verify.ts#signature-stage"
```

公開鍵はリーフ証明書から取り出します。署名対象のバイト列は、ファイルに書かれているとおりのハッシュ文字列です。`sha256:` 接頭辞を含み、末尾の改行はありません。

### chain

`openssl verify -CAfile roots.pem -untrusted untrusted.pem leaf.pem` です。仕様は鎖全体を `domainCert` という 1 本の文字列に連結して格納しますが、openssl はリーフと発行者を別ファイルで要求します。したがって、どの実装も `-----BEGIN CERTIFICATE-----` で切り分ける処理を持つことになります。

**有効期間は「今」ではなく「タイムスタンプの時点」で判定します** —— 渡した TSA のルートの下で timestamp の段が通ったときに限ります。そのとき `-attime` が検査をトークンの主張する瞬間に固定し、レポートはそれがいつだったかを述べます。署名用証明書は、誰かが検証するずっと前に有効期間を終えます。それが**今日**有効かを訊くのは、誰も持っていない問いに答えることです。

通っていないトークンは何の証明にもなりません。自作のタイムスタンプ局は任意の時刻を名乗れます。だから `--tsa-root` が無いとき、または timestamp の段が落ちたときは、検査は時計のままで、詳細行がそう言います（`as of now (the timestamp did not pass, so its time is not used)`）。v0.10.0 より前は、局を誰も信頼していなくてもトークンの時刻を使っていました。`--allow-expired` は、トークンの無いペイロードのために残っています。時刻を一切問いません。

信頼ルートが渡されなかった場合、この段階は `skipped` になります。これは意図的で、失敗とは別のことです。

### domain

CN を手で比較するのではなく `openssl x509 -checkhost <domain>` を使います。`-checkhost` は TLS クライアントと同じ名前照合規則を適用します。ワイルドカードと `subjectAltName` を含む、自前で書き直すと微妙に間違えやすい規則です。

### timestamp

```ts file="src/verify.ts#timestamp-stage"
```

アンカーは `--tsa-root`（繰り返し可）で渡した TSA のルートです。トークンが持つ証明書は `-untrusted` として渡します。選んだルートへの道を補うことはできても、ルートの代わりにはなりません。`--tsa-root` が無いとき、誰がトークンを出したかは言えません（自分で自分を保証する局はタイムスタンプではありません。局は誰でも立てられます）が、トークンがこの署名を覆うかは言えます。そこでトークンをその葉で照らします（`-partial_chain`）。この署名を覆わない・そもそも検められないトークンは `failed`、覆うトークンは `skipped` です。`--allow-skipped timestamp` でも、壊れたトークンは通りません。v0.10.0 より前は、トークンの最後の証明書を根として扱い、健全なトークンを `ok` と報告していました。

### binding

signature の段は、書かれたとおりの `signedData.hash` に対して署名を検めます。だから**別の**ファイル —— 別のアーカイブの `datapackage.json`、別のバージョンの `replay.json` —— の本物の署名も、そこは通ります。どのバイト列のことかを言えるのは、確かめる人だけです。

- `--data <file>` は、そのファイルのハッシュ（sha256。`sign --file` が書く `sha256:<hex>` の形）を計り、`signedData.hash` と照らします。`--file` が `datapackage-digest.json` 全体なら、その digest 自身の `hash` とも照らします。一致すれば `ok`。
- `--data` が無いとき、digest 自身の `hash` が `signedData.hash` と違えば `failed` です。署名は別のデータのものです。2 つが同じなら `skipped` です。自分と辻褄の合う digest は、隣のファイルについて何も言いません。

WACZ なら、`--data` は取り出した `datapackage.json`、合本なら `replay.json` です。

## 状態は 2 つではなく 3 つ

| 状態 | 意味 |
| --- | --- |
| `ok` | 確認を実行し、通った |
| `failed` | 確認を実行し、通らなかった |
| `skipped` | 問えなかった（ルート・TSA のルート・データの未指定、`timeSignature` 不在） |

`valid` は、**どの段階も ok** のときだけ真になります。skipped は通過ではありません。どれも、誰かほかの人が作った署名が通る道だからです。自作の CA（`--root` 無し）、自作のタイムスタンプ局（`--tsa-root` 無し）、別のデータの本物の署名（`--data` 無し）。CLI は 1 で終わり、飛ばした段の名を言います。

```
not valid (skipped: timestamp, binding)
```

何を外すかが分かっているなら、その段を `--allow-skipped` で名指します（カンマ区切り。library では `allowSkipped`）。1 つずつ名指すのは、`--root` を外したことで、別のデータの署名まで一緒に通らないようにするためです。failed の段は決して通しません。v0.10.0 より前は、failed が無ければ `valid` は真でした。

`POST /verify` も同じように答えます。`/verify` はデータを見ないので、binding の段が通るのは、確かめる人が計って送った `dataHash` に対してだけです。digest 自身の `hash` はファイルの主張なので、段を落とすことはあっても、通すことはありません。

## openssl が言ったこと

段階が落ちたとき、詳細行は openssl 自身の言葉であって、書き直したものではありません。

```
FAILED   chain      error 10 at 0 depth lookup: certificate has expired
```

この行を取り出すには少し注意が要ります。`openssl verify` は理由を印字したあと、その内容を一切含まない要約行を続けます。したがって最終行を採ると `verification failed` を報告し、唯一読む価値のある `certificate has expired` を捨てることになります。一方、サブコマンドによっては失敗ではない前置き（`Using configuration from …`）から始まるので、**最初の**行を採るとノイズを報告することになります。

## そもそも調べられない入力

証明書が 1 つも入っていない `domainCert` は、例外ではなく報告を返します。

```
  FAILED   signature  certificate chain contains no PEM certificates
  skipped  chain      certificate chain contains no PEM certificates
  skipped  domain     certificate chain contains no PEM certificates
  skipped  timestamp  certificate chain contains no PEM certificates
  skipped  binding    certificate chain contains no PEM certificates
```

呼び出し側が訊いたのは「このアーカイブは通るか」であり、「いいえ、証明書が入っていません」はその答えです。5 つではなく 1 つを failed にするのは、問題が 1 つだからです。そして例外を投げれば CLI はスタックトレースで落ち、openssl が無いときと見分けがつかなくなります。

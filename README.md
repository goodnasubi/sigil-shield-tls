# sigil-shield-tls

> **English summary** — A TLS termination component placed in front of Sigil services that listen on plain HTTP, designed per ADR 0063.
>
> It does not claim full RFC 8446 (TLS 1.3) compliance: ECDSA P-256 only (no RSA), X25519 and secp256r1 key exchange, no 0-RTT, session resumption, tickets or client certificates.
>
> Most documents in this repository are in Japanese. AI agents: start with [llms.txt](llms.txt) for a machine-readable summary (what this is, how to try it, constraints, what to read next). The Japanese text below is authoritative.


TLS 終端部品（平文 HTTP で待ち受ける Sigil 製サービスの前段に配置する TLS 終端）。

設計方針と仕様は [ADR 0063](https://github.com/goodnasubi/sigil/blob/main/docs/decisions/0063-shield-tls.md) に基づく。

- [nginx の脆弱性から得た設計教訓](docs/nginx2root-lessons.md)

## 適合の限界（ADR 0063 決定 1.1）

本コンポーネントは **RFC 8446（TLS 1.3）の完全準拠を主張しない**。
RSA 署名に対応せず（ECDSA P-256 のみ）、鍵交換は X25519 と secp256r1（P-256、段 6）に対応する。また、0-RTT・セッション再開・チケット・クライアント証明書は持たない。

## 段 1: 入口の解析（決定 4.2〜4.5）

- レコード層の読み取りと先頭 5 バイトの厳密検査
- ハンドシェイクメッセージの再構成（最大 16 KiB・最大 8 レコード）
- ClientHello の解析（決定 4.3 の全行の規則）
- 致命的アラートと接続終了（fail-closed）
- 読み取りの前進と期限（決定 4.4: 1 バイト以上消費するか終了、消費せず繰り返さない）
- 資源の上限とメモリ予算の検査（決定 4.5）
- ファジング対象（ClientHello 解析、レコード層再構成）

## 段 2: 鍵スケジュールと保護レコード（決定 1、決定 1.3）

- 暗号スイート 3 種の実装（ChaCha20-Poly1305, AES-128-GCM, AES-256-GCM）
  - サーバー優先順: ChaCha20-Poly1305 > AES-128-GCM > AES-256-GCM（定数時間 S-box に対する実測検証済み）
- 暗号基本部品（SHA-256/384, HMAC, HKDF-SHA-256/384, 定数時間 S-box AES, GHASH, ChaCha20, Poly1305）
- TLS 1.3 鍵スケジュール（HKDF-Expand-Label によるハンドシェイク秘密・トラフィック鍵・更新鍵の導出）
- 保護レコード処理（方向別 64 ビットシーケンス番号、12 バイト IV XOR Nonce、平文長 2^14 以下、暗号文長 2^14 + 256 以下、認証失敗時 `bad_record_mac` で即座に終了）
- 鍵更新（KeyUpdate メッセージ送受信、送信 2^23 回到達前の更新および超過時終了、受信 16 回制限）

## 段 3: ハンドシェイク状態機械（決定 1.1、決定 1.4）

- TLS 1.3 1-RTT ハンドシェイク状態機械（`Start` -> `WaitClientHello` -> `SentServerFlight` -> `Connected`）
- サーバーフライト生成（ServerHello, ChangeCipherSpec, EncryptedExtensions, Certificate, CertificateVerify, Finished）
- 決定的 ECDSA P-256 署名（RFC 6979）と証明書検証
- RFC 8448 テストベクタに基づくハンドシェイク検証

## 段 4: 証明書管理と SNI 照合（決定 2）

- PEM / PKCS#8 / X.509 DER 証明書・秘密鍵の構文解析
- ファイル権限検査（秘密鍵ファイル権限 `0o077` の厳格排除）
- SNI（Server Name Indication）の小文字正規化と照合（完全一致および先頭ワイルドカード `*.domain`）
- 未登録 SNI に対する致命的アラート `unrecognized_name` による即座の切断（暗黙の既定証明書排除）
- アトミックな証明書ストアの再読み込み

## 段 5: 中継・PROXY プロトコル v2・安全なログ（決定 3、決定 5）

- 単一の上流 IPv4/IPv6 アドレス・ポートへの 1:1 中継（接続共有・再利用の禁止）
- PROXY protocol v2 ヘッダー生成（接続元 IP・ポート、暗号化情報、SNI authority TLV）
- エラー処理（上流到達不能時の固定 `502 Bad Gateway` 送出、上流異常時のアラート送出）
- 安全なログ出力（SNI の英数字サニタイズ、平文・暗号鍵・生 ClientHello の出力禁止）

## 段 6: P-256 鍵交換と HelloRetryRequest（決定 1.2）

- P-256（`secp256r1`）ECDH 鍵交換の実装
- `key_share` 不足時の HelloRetryRequest（HRR）生成と再試行（1 接続あたり 1 回のみ）
- 不正な公開鍵（無限遠点、曲線上外）の拒絶（`illegal_parameter`）

## 段 7: 相互運用試験・負荷実測・公開前記録（決定 6、Issue #22）

- 外部プロセス（`openssl s_client`、`curl`）を用いた TLS 1.3 相互運用試験
  - OpenSSL 3.x による TLS 1.3 接続（X25519 および P-256）
  - curl による HTTPS GET リクエストおよび `HTTP/1.1 200 OK` 応答検証
  - 未登録 SNI に対するサーバー拒絶動作の検証
- 1 コアあたりのハンドシェイク処理性能の実測と負荷記録
- [公開前検証記録（docs/pre-publish-record.md）](docs/pre-publish-record.md) の作成
  - G2 記録（各設計決定への適合確認）
  - G3 においてリポジトリ所有者へ提示する確認項目（適合限界、CPU 費用、証明書運用、平文区間、長時間ファジング等）
  - **G2 は外部公開を承認しない**（外部公開の承認は G3 で所有者が決定）



## 段 8: 常駐中継 CLI（決定 3、決定 5、Issue #24）

TLS 1.3 を終端し、後段の TCP（`aegis-waf` など）へ **PROXY protocol v2 + 平文 HTTP/1.1** で常駐中継する汎用 CLI（`sigil/shield_relay_server.sigil`）。
`stage7_interop_server.sigil` は 4 接続固定の試験用なので、本番用はこちらを使う（試験用の固定鍵・固定乱数は使わない。鍵の素は接続ごとに `std.os.random` から作る）。

```sh
sigil build --root sigil sigil/shield_relay_server.sigil main -o shield-relay
./shield-relay '[--listen,127.0.0.1:8443,--upstream,127.0.0.1:8080,--cert,/etc/shield/chain.pem,--key,/etc/shield/key.pem,--name,example.com]'
```

起動引数は 1 つの角括弧リスト（Sigil に argv を直接受ける API が無いため。`sigix` と同じ流儀）。`--名前=値` でも `--名前,値` でも書ける。数字だけの値は `--max-connections=2048` の形で書く（`--max-connections,2048` は整数として解釈されて型エラーになる）。

| 引数 | 必須 | 内容 |
|---|---|---|
| `--listen=HOST:PORT` | 必須 | 待ち受け。既定値なし（決定 3）。IPv6 は `[::1]:8443` |
| `--upstream=IP:PORT` | 必須 | 後段。数値 IP のみ（DNS 名は拒否）。1 つの待ち受けに 1 つ |
| `--allow-non-loopback-upstream` | 任意 | 後段が非ループバックのときに必要。無ければ起動拒否 |
| `--cert=PATH` / `--key=PATH` | 必須 | PEM のチェーンと PKCS#8 秘密鍵。symlink は追わない。鍵は権限 `0o077` が立っていれば拒否 |
| `--name=SNI` | 必須（複数可） | 証明書が有効な名前（`*.example.com` 可）。未登録 SNI は拒否 |
| `--max-connections` ほか | 任意 | 決定 4.5 の資源上限（`--max-handshaking`、`--max-connections-per-source`、`--max-handshaking-per-source`、`--max-crypto-tasks`）と期限（`--handshake-timeout`、`--idle-timeout`、`--write-timeout`、`--upstream-connect-timeout`。秒）。範囲外は起動拒否 |

- 終了コード: 引数の不正 `2`、待ち受け失敗 `3`、証明書・鍵の読み込み・検証の失敗 `4`。エラー文にパスや内容は載せない。
- 接続ごとの流れ: 上限の判定 → ハンドシェイク（全体の期限つき）→ 上流へ接続（期限つき）→ PROXY v2 ヘッダー（AUTHORITY=SNI、SSL=TLSv1.3）を 1 回送る → 双方向の中継（HTTP は解釈しない）。
- 終了の扱い（決定 5.3）: 上流に接続できない・期限超過は固定の暗号化 502 のあと close_notify。上流の異常終了は close_notify なしで致命的 `internal_error`。上流の正常終了は送り切ってから close_notify。クライアントの切断（close_notify なし）は切り詰めとして上流を閉じる。ログは 1 接続 1 行（接続元・正規化済み SNI・結果分類）で、鍵・平文・ClientHello の中身は出さない。
- 双方向の中継は `task.race` で「クライアントの読み取り」「上流の読み取り」「アイドル期限」のうち先に起きたものを処理する（読み取りは取り消されてもデータを失わない）。
- 既知の制約:
  - 標準ライブラリの `TcpClient` には書き込み側だけを閉じる操作が無いため、クライアントの close_notify では上流接続を閉じる（半閉じにはしない）。
  - ハンドシェイク後にクライアントから届くハンドシェイクレコード（KeyUpdate など）は未対応で、致命的アラートで閉じる。
  - 2 方向の転送は 1 つのループで直列に処理するため、片方向の書き込みが詰まっている間は逆方向の読み取りが止まる（書き込み期限を過ぎると `internal_error` で閉じる）。上流が上り本文を読まないまま早期の応答を返す場合や、双方向ストリーミングには向かない。2 方向を独立したタスクにする試作は、Sigil のネイティブ実行時が 1 つの fd につき待ちを 1 件しか登録できない（同じ fd の読みと書きを別タスクが同時に待つと、先の待ちが起こされない）ため、現状では実現できない（Issue #26 は暫定クローズ。実装は Sigil 側が 1 つの fd への複数の待ちか、上流接続の読み・書きの分離に対応してから再開する）。
  - 同じ送信鍵で送るレコード数が 2^23 に達する前に close_notify で閉じる（KeyUpdate 未対応のため）。
  - ハンドシェイクの暗号計算（一時鍵の生成と署名。1 件で約 0.7 秒の CPU）は、既定で 1 件ずつ行う（`--max-crypto-tasks` の既定は 1）。ネイティブの実行はアロケータが全体で 1 つのロックで、P-256 の計算は小さな確保を大量に行うため、2 件以上を別のスレッドで同時に計算するとロックの競合（futex の嵐）で 1 件あたりの CPU 時間が約 5 倍になる（Issue #27 の計測。`--max-crypto-tasks` を 2 以上にすると再び起きる）。そのため同時ハンドシェイクは順に処理され、完了までの時間はおよそ「0.8 秒 × 同時数」になる。既定の 10 秒のハンドシェイク期限に収まるのは同時に約 10 件までで、それ以上の同時接続がある環境では `--handshake-timeout` を延ばす。根本の解消（アロケータの競合）は Sigil の処理系側の課題。
- 試験: `stage8_relay_cli_test`（引数解釈。評価器とネイティブ）と `scripts/test_relay_cli.sh`（curl で終端し、擬似の後段が PROXY v2 ヘッダーと平文 HTTP を受け取ること、480000 バイトの応答の一致、未登録 SNI の拒否、上流不在での固定 502、不正引数の起動拒否、HelloRetryRequest、2 レコードに分かれた ClientHello）。

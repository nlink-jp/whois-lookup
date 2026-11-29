# ADR-0002: ツールの作法を nlink-jp/mcptool にする

| 項目 | 値 |
|-------|-----|
| Status | **Accepted**（2026-11-29） |
| Date | 2026-11-29 |
| Binds | whois-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | 組織 ADR-031（MCP のツールの作法を 1 つのモジュールに置き、サーバは写すのをやめる）。issue nlink-jp/whois-lookup#2 |

## Context

ADR-0001 で、プロトコル層を nlink-jp/mcp に移した。その上の作法は、このリポに写したままだった。
- `internal/mcp/server.go` の殻（`toolResult`・`textResult`・ディスパッチ）と `errorResult`・`jsonResult`
- `decodeArgs`・`argNames`
- 起動の差し替え口（`notifyContext`・`mcpStdin`・`mcpStdout`）
- 探り 3 種と管の上のクライアントの試験

whois-lookup は家系 B（構造化されたエラーを持つ lookup）の一員で、参照実装は shodan-lookup（その ADR-0002）である。

## Decision

mcptool の移行の方針（`docs/ja/migration.ja.md`、v0.1.5 まで）に従う。このリポに当てはまる項目は次のとおり。

1. **ツールの登録（方針 §2.1）**:
   - `lookup` は、引数の構造体を `mcptool.Add` で登録する。
   - `get_usage`・`cache_status` は `AddNoArgs` で登録する。いまのスキーマは空の `properties: {}` を持つので、そのまま残す。
   - スキーマと構造体の名前の集合は一致していた（登録が確かめる）。
2. **ハンドラとエラー（方針 §2.2）**: 引数の誤りは、いまの `invalid_input` から mcptool の 2 つのコードにそろえる（利用者の判断、2026-11-28）。

| 失敗 | いまのコード | これからのコード | details |
|---|---|---|---|
| `query` が無い・`null` | `invalid_input` | `missing_argument`（mcptool） | `argument: "query"` |
| `query` が空・IP でも AS 番号でもドメインでもない | `invalid_input` | `invalid_arguments` | `argument: "query"` |
| `type` が `ip`・`domain`・`asn` のどれでもない | `invalid_input` | `invalid_arguments` | `argument: "type"` |
| 未知の名前・型の誤り | `invalid_input` | `invalid_arguments`（mcptool） | `argument: <名前>` |
| 登録が無い | `not_found` | `not_found`（いまのまま） | — |
| RDAP のサービスが無い | `no_rdap_service` | `no_rdap_service`（いまのまま） | — |
| RDAP・WHOIS の問い合わせの失敗 | `network_error` | `network_error`（いまのまま） | — |
| 結果を書き出せない | `network_error` | `internal_error`（mcptool） | — |

   - 文言は、いまの文をそのまま使う（エンジンの検査の文も、そのまま）。`query` の無い呼び出しは mcptool が断るので、文言が mcptool の `missing required argument "query"` になる。
   - `type` の誤りと `query` の誤りを分けるため、`query` に `ErrUnknownType`（`ErrInvalid` も包む）を足す。文言は同じ。
3. **起動（方針 §2.3）**: `cmdMCP` は `mcp.New(e, version)` でサーバを作り、`serve.Run` で動かす。`notifyContext`・`mcpStdin`・`mcpStdout` は消す。信号の試験は `serve.NotifyContext` の差し替え口で行い、入出力は `serve.Options` で渡す。mcptool の既定の選択肢（`Workers` 1、`QueueDepth` 256、Warn 以上を stderr に出すログ）は、いままでの値と同じである（ADR-0001 の決定 2）。
4. **試験（方針 §5）**:
   - ツールの試験は `tooltest` の上に置く。手書きの行で書いた試験は、行を `tooltest` のクライアントの呼び出しに変える土台（`drive`）の上で残す。
   - `tooltest.ProbeMatrix` を 1 本と `tooltest.SchemaContract` を 1 本置く（パスを返すツールは無い）。
   - オブジェクトでない引数の試験は消す（nlink-jp/mcp が試験している）。
   - 移行の前後は `mcpsnap` で突き合わせる（前の記録は v0.3.0。送る呼び出しは、どれも引数の読み取りで断られ、RDAP にも port 43 にも届かない）。
5. **依存**: `github.com/nlink-jp/mcptool` v0.1.5 を足す（下限は v0.1.1。ADR-031 §3）。
6. **版**: minor を上げる（v0.4.0）。

## 外から見える変化（mcptool の詳細設計 §5.1 から）

- 値の JSON が 1 行になる（字下げをやめる）。値は同じ。
- `<`・`>`・`&` が逃がされずに届く。結果の値のうち、登録者や連絡先の文字列、`raw`・`raw_text`（相手の書いた RDAP・WHOIS の応答）、`query` の写しの `<`・`>`・`&` が、`\u003c`・`\u003e`・`\u0026` ではなく、そのまま届く。呼び出し側の文字列を写すエラーの文も同じ。値は同じ。
- 引数の誤りのコードが、上の表のとおりになり、`details.argument` に名前が入る。未知の名前・型の誤りの文言は `unknown argument "…"`・`argument "…" must be …` になる。
- 誤りが重なった呼び出しで、最初に返す誤りが変わりうる（未知 → 必須 → 型の順）。
- 結果を書き出せないとき（いまの結果では起きない）は、`network_error` の `encode result: …` ではなく、mcptool の `internal_error` になる。
- 説明書（`usage.md`）の回復の表を、上のコードで書き直す。

これらの変化は 1 つのコミットにまとめる。どれも殻を mcptool に替えたことから生じ、ほかと切り離しては得られない。

## 見つけた不具合（移行で閉じる）

- 結果を書き出せないときのコードが `network_error` だった（方針 §4 の「結果の書き出しの失敗のコードが誤っている」の 1 本）。
- `type` の誤りが、`query` の誤りと同じ `invalid_input` で返り、どちらの引数か分からなかった（上の 2）。

## Consequences

- `internal/mcp` には、ツール・スキーマ・コードの一覧だけが残る。
- 作法の不具合は mcptool の 1 回の修正で直り、下限を上げれば届く。

## Alternatives considered

| 案 | 採らない理由 |
|---|---|
| いまの殻を残し、中で mcptool を呼ぶ | 写しが残る。ADR-031 §6 の検査（`ToolServer` を mcptool の外で作らない）も通らない |
| `type` の誤りを文言で見分ける | 文言は変わりうる。誤りの型（`ErrUnknownType`）で分ける |

## References

- 組織 ADR-031、ADR-030、ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/ja/migration.ja.md`、`docs/ja/design.ja.md` §5.1
- ADR-0001、shodan-lookup の ADR-0002
- issue nlink-jp/whois-lookup#2

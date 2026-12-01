# keysmith 🔑

[English](README.md) · [![CI](https://github.com/sscodeai/keysmith/actions/workflows/ci.yml/badge.svg)](https://github.com/sscodeai/keysmith/actions/workflows/ci.yml)

**AI エージェントのための key-smith** — シークレットを生成、保護、ローテーションし、平文がエージェントのコンテキストに入らないようにします。

Keysmith は、AI エージェントに安全なシークレット管理を提供する MCP サーバー兼 CLI です。マスキングを最後の防衛線と位置づけつつ、シークレット漏えいを構造的に防ぎます。保存時の暗号化、マスク済みビュー、ハンドル渡し、自己修復ローテーション、短 TTL の動的認証情報を備えています。

マスキングだけでは隙間が残ります。マスク済みの値は**使えない**からです。redemption レイヤーがその隙間を埋めます。エージェントはシークレットではないトークンを扱い、keysmith がこのマシン上で実値をコマンドの環境変数へ差し替えます。値はモデルへのリクエスト、ツール結果、transcript、引数リストのどこにも現れません。詳細は [docs/REDEEM.md](docs/REDEEM.md) と [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) を参照してください。

Go 製です。単一の静的バイナリで、ランタイム依存はありません。

## なぜ必要か

AI エージェントは作業のために、API キー、トークン、DB URL などの認証情報を必要とする場面が増えています。しかし、エージェントが `.env` ファイルを読むたびに、平文はコンテキスト、ログ、セッション履歴に永続的に漏れてしまいます。

Keysmith は、**多層セキュリティモデル**でこれを解決します。

| レイヤー | 仕組み | 防ぐもの |
|---|---|---|
| 暗号化された保存 | 保存時に age (X25519) で暗号化 | ディスク上の平文。コンテキストに漏れても blob は暗号文なので無害 |
| マスク済みビュー | resources/tools が `sk******ij` 形式で返す | 認証情報がエージェントのコンテキストに入ること |
| ハンドル渡し | `put` は transcript ではなくストアの inbox にあるファイルから値を読む | ツール呼び出し transcript 内の平文 |
| 自己修復ローテーション | `scan --rotate` が漏えいを検出し、漏れた値を無効化 | 古い漏えい済み認証情報が使われ続けること |
| 短 TTL (Vault) | 動的 DB 認証情報は 1 時間で期限切れ | 漏えいした認証情報の価値が残ること |
| Redemption | `keysmith run` がトークンをローカルで差し替え、子プロセスの環境変数へ渡す | 認証情報を「使う」必要があるエージェントが平文を出力してしまうこと。`argv`、transcript、ログ内の平文 |
| Target binding | 発行時に `--allow-host` / `--allow-path` / `--allow-header` で結合し、`run --target` で照合 | トークンが攻撃者のエンドポイント宛のコマンドに解決されること |

## インストール

```sh
go install github.com/sscodeai/keysmith/cmd/keysmith@latest
# またはソースからビルド
go build -o bin/keysmith ./cmd/keysmith
```

## 使い方

stdio transport でサーバーを起動します。これは標準的な MCP サーバーモードです。

```sh
keysmith -store ~/.keysmith
# または環境変数で指定:
KEYSMITH_STORE=/path/to/store keysmith
```

リモートエージェント向けに HTTP/SSE で提供します。

```sh
keysmith -store ~/.keysmith -http 127.0.0.1:8080
# endpoint: http://localhost:8080/sse
```

MCP 2025 Streamable HTTP で提供します。単一 POST エンドポイントのステートレス方式です。

```sh
keysmith -store ~/.keysmith -http 127.0.0.1:8080 -streamable
# endpoint: http://localhost:8080/mcp
```

HTTP リスナー自体には認証がないため、keysmith は `-http-token` なしで非ループバックアドレスにバインドしません。トークンを指定した場合、すべてのリクエストに `Authorization: Bearer <token>` が必要です。

```sh
keysmith -store ~/.keysmith -http 192.168.1.10:8080 -http-token "$(openssl rand -hex 16)" -streamable
```

`-http` 単体は平文です。ベアラートークンとすべての MCP リクエストが暗号化されずに流れます。非ループバックで公開する場合は、組み込みの TLS フラグかリバースプロキシで TLS を終端してください。

```sh
keysmith -store ~/.keysmith -http 0.0.0.0:8080 \
  -http-token "$(openssl rand -hex 16)" \
  -http-tls-cert server.crt -http-tls-key server.key
```

HashiCorp Vault をバックエンドとして使用します。短 TTL の動的シークレットに対応します。リモートの Vault は `https` を使用してください。平文 `http` はループバックのみ許可されます。

```sh
export VAULT_TOKEN=<token>
keysmith -store ~/.keysmith -vault http://127.0.0.1:8200
```

MCP クライアント、たとえば Claude Code や Cursor などで設定します。

```json
{
  "mcpServers": {
    "keysmith": {
      "command": "keysmith",
      "args": ["-store", "~/.keysmith"]
    }
  }
}
```

ストアディレクトリは初回実行時に `0700` 権限で作成され、次のファイルを保持します。

- `key.txt` — age 秘密鍵。共有しないでください。`0600` を維持してください
- `secrets.enc` — armor 形式の age 暗号化済みシークレット blob

既存ディレクトリを `-store` に指定する場合、空のディレクトリは `0700` に厳格化されます。空ではなく、まだ keysmith ストアでもないディレクトリは `0700` である必要があります。無関係なディレクトリの権限は変更せず、エラーにします。`chmod 700 DIR` を実行するか、新しいディレクトリを指定してください。

## CLI

MCP サーバーに加えて、`keysmith` は同じストアを共有するスタンドアロン CLI としても動作します。

```sh
keysmith list                        # すべてのキーとマスク済み値
keysmith get API_KEY                 # マスク済み値
keysmith get API_KEY --unsafe        # 平文。最後の手段
keysmith set API_KEY < value.txt     # stdin から値を読み、shell history に残さない
keysmith rotate API_KEY 32           # 強力な新しいシークレットを生成して保存
keysmith delete API_KEY              # キーを削除
keysmith scan [--rotate] [repo-dir]  # git 履歴から漏えいしたシークレットをスキャン
keysmith inbox                       # MCP の put が値ファイルを受け取るディレクトリ
keysmith token API_KEY               # セッションに紐づくプレースホルダートークンを発行
keysmith token API_KEY --allow-host api.example.test --allow-path /v1/
                                     # ...宛先に結合する（下記参照）
keysmith run --target https://api.example.test/v1/me --env AUTH="Bearer <token>" -- sh -c 'curl -H "Authorization: $AUTH" https://api.example.test/v1/me'
```

## 値を読まずに認証情報を使う

エージェントは平文を知らなくても認証情報を「使う」ことができます。

```sh
TOKEN=$(keysmith token API_KEY)                 # stdout にトークン、stderr にセッション情報
keysmith run --env AUTH="Bearer $TOKEN" -- sh -c 'curl -s -H "Authorization: $AUTH" https://api.example.test/me'
```

- `TOKEN` はシークレットではなく参照です (`[[keysmith:v1:API_KEY:8f3a2b1c]]`)。解決できるのはローカル、発行セッションが有効な間、そしてそのセッションで発行されたキー名だけです。
- 実値はこのマシン上で差し替えられ、子プロセスの環境変数に入ります。モデルへのリクエスト、transcript、`argv` のどこにも入りません。
- コマンド引数内のトークンは拒否されます。`argv` は `ps` で全ユーザーから見えるためです。`--env` に置き、子プロセスの shell に展開させてください。
- `--allow-host` / `--allow-path` / `--allow-header` 付きで発行したトークンは**宛先に結合**されます。その場合 `run` は `--target` が一致する URL（https、または loopback の http）を宣言しない限りトークンの解決を拒否します。結合のないトークンは従来どおり動作しますが警告が出ます。
- redemption は fail-closed です。未知または期限切れのセッション、そのセッションで発行されていないキー名、値の欠落、不正なトークン、audit log の書き込み失敗。いずれもコマンド起動前に中止します。トークンをそのまま転送するフォールバックも、平文を転送するフォールバックもありません。
- `<store>/audit.log` にはキー**名**、コマンドの basename、引数の個数だけを記録します。値も引数リスト全体も記録しません。

トークンの文法と fail-closed の一覧は [docs/REDEEM.md](docs/REDEEM.md) にあります。

Vault バックエンドのコマンドです。`-vault` と一緒に使います。

```sh
keysmith -vault http://127.0.0.1:8200 vault-kv-set API_KEY < value.txt
keysmith -vault http://127.0.0.1:8200 vault-kv-get API_KEY          # マスク済み
keysmith -vault http://127.0.0.1:8200 vault-kv-list
keysmith -vault http://127.0.0.1:8200 vault-db-creds app-role       # 短 TTL の動的 DB 認証情報
```

## Tools

| Tool | 説明 | セキュリティ特性 |
|---|---|---|
| `list` | すべてのキーとマスク済み値 | 値は平文にならない |
| `get` | 1 つのキーのマスク済み値 | 値は平文にならない |
| `put` | シークレットを保存 | `value_file` はストアの inbox 内のみ受け付け、読み取り後に削除 |
| `rotate` | 強力なランダムシークレットを生成して保存 | マスク済み値のみを返す |
| `delete` | キーを削除 | - |

## Resources

| URI | 説明 |
|---|---|
| `secret://secrets` | すべてのシークレットのマスク済みビュー。コンテキストに読ませても安全 |

## Agent skills

同梱の `SKILL.md` (`skill/` 内) は、すべてのシークレット操作をこのサーバー経由にするようエージェントへ教えます。`.env` を `cat` しない、トークンを echo しない、というルールです。リポジトリルートの `AGENTS.md` も、このコードベース上で作業するエージェント向けに同じルールを記述しています。

## Capability map

各部品の関係です。中核プリミティブと、その上に構築される自動化/transport レイヤーを示します。

```mermaid
flowchart TB
    subgraph Core["Core primitives"]
        STORE[age encrypted store<br/>internal/store]
        MASK[masking rules<br/>internal/mask]
        SCAN[leak-scan + self-healing<br/>keysmith scan --rotate]
        VAULT[Vault short-TTL creds<br/>internal/vault]
        REDEEM[local redemption<br/>internal/redeem]
    end

    subgraph Auto["Automation"]
        CRON[scheduled leak-scan<br/>scripts/scan-cron.sh]
    end

    subgraph Access["Access"]
        STDIO[stdio]
        SSE[SSE -http]
        STREAM[Streamable -streamable]
    end

    SCAN -->|scheduled| CRON
    STORE --> SCAN
    MASK --> STORE
    VAULT -.->|optional backend| STORE
    STDIO -.-> SSE
    SSE -.-> STREAM
```

| レイヤー | Capability | 関係 |
|---|---|---|
| Core | age store + mask + rotate + scan + redeem | 基盤となるプリミティブ |
| Automation | `scripts/scan-cron.sh` | `scan --rotate` をスケジュール実行 |
| Access | stdio / SSE / Streamable | 3 つの transport、1 つのサーバー |

**一言で言うと**: 中核プリミティブが力を提供し、自動化がそれを継続実行し、transport がエージェントの接続方法を決めます。

## セキュリティモデル

- **保存時**: ストアのシークレットデータは常に age (X25519) で暗号化され、armor 形式です。`secrets.enc` に平文の鍵素材は含まれません。atomic write (temp + rename) と `0600` 権限を使います。`key.txt` は age の秘密鍵であり `0600` を維持する必要があります。`put` の inbox は読み取り後に削除される一時的な平文ステージングファイルです。
- **コンテキスト内**: マスク済み値のみです。マスキングは先頭/末尾 2 文字を残し (`sk******ij`)、認証情報を識別できるが露出しない形にします。4 文字以下の値は完全にマスクされます (`***`)。
- **Transcript 内**: `put` は平文を引数として受け取りません。ファイルパスを読み、ストアの inbox (`keysmith inbox`) 内のパスのみ受け付け、読み取り後にファイルを削除します。inbox の外は拒否されるため、任意ファイルの読み取りや削除には使えません。
- **使用時**: `keysmith run` はセッションに紐づくトークンをローカルで解決し、値を子プロセスの環境変数へ渡します。値は `argv`、audit log、モデルへのリクエストに到達しません。失敗時はコマンド起動前に中止し、平文フォールバックもトークンのそのまま転送も行いません。結合済みトークンは `--target` も満たす必要があり、宣言された宛先は audit 行に記録されます。
- **マスキング規則**: キー名マーカー (SECRET/TOKEN/PASSWORD/API_KEY/DSN...)、既知の値プレフィックス (sk-, ghp_, glpat-, xoxb-, JWT...)、高エントロピーな英数字列 (英字と数字が混在する 20 文字以上、Shannon entropy 3.5 以上) を使います。キー名が認証情報を示す場合は、値がヒューリスティックに一致しなくても必ずマスクします (数字を含まないパスフレーズもシークレットです)。機密でないキー (DEBUG, PORT) の設定値は人間向け CLI (`keysmith get`/`list`) ではそのまま読めます。MCP の tool と resource は常にマスクし、値をそのまま返しません。URL 形状の値はセグメントごとにマスクされます。userinfo のパスワードは常にマスクされ、高エントロピーな path/query はマスクされ、host/port は残ります。timeout や retry などの純数字値はマスクされません。

## 開発

```sh
go test ./...            # unit tests (mask + store + vault + leakscan + redeem)
go vet ./...             # static checks
python3 e2e_test.py      # MCP protocol の完全な round-trip
python3 verify_redeem.py # redemption の end-to-end 検証 (実プロセスの /proc 比較、fail-closed、audit log)
```

## 境界 (Boundaries)

keysmith は認証情報が取りうる経路を狭めますが、信頼できないマシンを安全にはしません。

- 同じユーザーで動くプロセスは `key.txt` を読み、ストアを復号できます。`0600`/`0700` は同一 UID のプロセスを隔離しません。
- 同梱の agent skill は**guidance であり、アクセス制御ではありません**。ストアに無いファイルをエージェントが `cat` することを止められません。強制される経路は store API、マスク済みビュー、redemption レイヤーです。
- マスキングは値の先頭と末尾 2 文字 (`sk******ij`) を残し、認証情報を見分けられるようにします。これは意図的な小さな開示です。
- マスク済みビューと leak-scanner は best-effort の検出であり、証明ではありません。マッチしなかった値はマスクされません。

想定する攻撃者と、明示的に範囲外とする項目は [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) にあります。

## 定期 leak-scan (cron self-healing)

同梱の `scripts/scan-cron.sh` は、1 つ以上のリポジトリに対して `keysmith scan --rotate` を実行します。漏えいが見つかり、ローテーションされた場合だけ 1 行を出力し、問題がなければ沈黙します。任意の cron に組み込めます。

```sh
# 6 時間ごとに 2 つの repo をスキャン。漏えい検出+ローテーション時だけ通知
0 */6 * * * /path/to/keysmith/scripts/scan-cron.sh ~/.keysmith /repo1 /repo2
```

## Roadmap

- [x] Vault backend (短 TTL の動的シークレット。漏えいした認証情報は期限切れになる)
- [x] HTTP/SSE transport (リモートエージェント向け)
- [x] CLI subcommands (MCP なしで add/get/rotate/scan)
- [x] Streamable HTTP transport (MCP 2025 標準、単一 POST エンドポイント)
- [x] Scheduled leak-scan watchdog script (cron 駆動の自己修復)
- [x] Redemption layer (セッションに紐づくトークンをローカルで実値に差し替え。fail-closed、値を持たない audit log)
- [ ] Multi-tenant / team mode (audit log 付きでストアをエージェント間共有)
- [ ] Cloud credentials (AWS STS / GCP の短命認証情報)

## License

Apache-2.0

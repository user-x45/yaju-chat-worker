# 野獣チャット Cloudflare Workers サーバー (`yaju-chat-worker`)

`yaju-countdown-2027` の「野獣チャット」用バックエンドです。  
Cloudflare Workers と **SQLite Durable Objects（WebSocket Hibernation API 対応）** を使い、リアルタイム配信（WebSocket）と HTTP ポーリングの両方に対応しています。

## ファイル構成

- `wrangler.toml`: Workers・Durable Objects・CORS 許可オリジン・レート制限の設定
- `package.json`: `dev` / `deploy` / `test` スクリプト
- `src/index.js`: Workers 本体と `YajuChatRoom` Durable Object 実装
- `test/worker.test.mjs`: Node.js 標準テストランナーによる自動検証テスト
- `.gitignore`: `node_modules` / `.wrangler` / `.dev.vars` 除外

## デプロイ手順（Cloudflare Workers）

事前に Node.js 24 以上と npm を用意してください。

1. このフォルダへ移動して依存関係を入れます。

```bash
cd yaju-chat-worker
npm install
```

2. Cloudflare にログインします。

```bash
npx wrangler login
```

3. デプロイします。

```bash
npm run deploy
```

4. 表示された Workers の URL（例: `https://yaju-chat-worker.<あなたのサブドメイン>.workers.dev`）を控えます。

5. `yaju-countdown-2027/index.html` の `YAJU_CHAT_CONFIG.workerUrl` に URL を貼り付けます（末尾の `/` は不要）。

```js
const YAJU_CHAT_CONFIG = {
  workerUrl: 'https://yaju-chat-worker.<あなたのサブドメイン>.workers.dev',
  pollIntervalMs: 4000,
  maxDisplayMessages: 120,
};
```

6. 更新した `yaju-countdown-2027`（または再生成した ZIP）を Cloudflare Pages にアップロードすれば反映完了です。

## 公開先ドメインを変更する場合

`wrangler.toml` の `ALLOWED_ORIGINS` に許可したいオリジン（カンマ区切り）を追加し、再デプロイしてください。

```toml
ALLOWED_ORIGINS = "https://yaju-2027.pages.dev,https://*.yaju-2027.pages.dev,https://example.com"
```

## API 仕様

| メソッド / パス | 用途 |
| --- | --- |
| `GET /` または `GET /api/health` | 稼働確認（オンライン人数・制限値） |
| `GET /api/messages?after=<id>&afterDeleted=<seq>&limit=<n>` | 履歴・差分メッセージおよび削除ID取得（最大100件、昇順） |
| `POST /api/messages` | メッセージ投稿（JSON: `{ name, text, clientId?, deleteToken? }`） |
| `DELETE /api/messages/:id` | 本人のみメッセージ削除（ヘッダ `X-Yaju-Delete-Token` 必須） |
| `GET /ws` | リアルタイムチャット用 WebSocket（切断時はフロント側で HTTP ポーリングへ自動切替） |

### WebSocket メッセージ形式

- サーバー → クライアント
  - `{ type: "init", messages, online, latestId, deletedSeq, serverTime }`
  - `{ type: "message", message, online }`
  - `{ type: "delete", id, deletedSeq, online }`
  - `{ type: "presence", online }`
  - `{ type: "error", code, message, retryAfterSec }`
  - テキスト `"ping"` を送ると `"pong"` が返ります（Hibernation 自動応答）
- クライアント → サーバー
  - `{ type: "message", name, text, clientId }`

## 実装している安全対策

- **CORS / Origin 検証**: `ALLOWED_ORIGINS` の完全一致・サブドメインワイルドカード検証。未許可オリジンは HTTP / WebSocket ともに `403` で拒否（`Vary: Origin` 付き）。
- **XSS 対策**: サーバーはプレーンテキストのまま SQLite に保存して JSON で返し（制御文字・双方向制御文字・BOM を除去）、フロントエンドは `textContent` / DOM API のみで描画（`innerHTML` 不使用）。
- **SQL インジェクション対策**: すべての SQLite クエリでパラメータバインドを使用。
- **本人のみ削除可能（サーバー側検証）**: ブラウザが生成した 256bit 相当のランダムな `deleteToken`（表示用 `clientId` や `senderTag` とは別管理）を投稿時に受け取り、サーバー側では SHA-256 ハッシュのみを SQLite に保存します。削除要求（`DELETE /api/messages/:id`）では `X-Yaju-Delete-Token` ヘッダのハッシュを定数時間比較で照合し、トークン未指定は `401`、不一致・無効形式・トークン未設定の旧投稿は `403` で拒否します。トークンおよびハッシュは GET / POST / WebSocket のいずれにも返却しません。削除は WebSocket の `delete` イベントと HTTP ポーリングの `deletedIds` で全クライアントに反映されます。
- **レート制限・スパム対策**: 送信元 IP を SHA-256 ハッシュ化したキーごとに、最小投稿間隔（デフォルト 1.5 秒）・スライディングウィンドウ（10 秒あたり 5 件）・同一内容連投防止（10 秒以内）を実施。外部からの `X-Yaju-Client-Key` 偽装ヘッダは必ず上書き。
- **削除レート制限**: 同一IP（ハッシュキー）あたり 10 秒間に最大 15 回までに制限し、超過時は `429`（`Retry-After` 付き）を返却します。
- **制限状態の保持**: 制限情報は Durable Object の SQLite に保存するため、休止・再起動後も短時間の制限が継続します。期限切れの制限情報は後続投稿時に削除されます。同じネットワークの利用者は同じ IP 単位の制限を共有します。
- **IP の取扱い**: 生の IP アドレスはこのアプリでは保存・返却せず、制限用にハッシュ化したキーを一時保存します。ハッシュは匿名化を保証するものではありません。推測を難しくするには `npx wrangler secret put IP_HASH_SALT` で十分ランダムな秘密値を設定してください。表示タグは本人認証ではなく、なりすましは防げません。
- **サイズ / 保持件数制限**: リクエスト・WebSocket フレーム最大 4KB、名前 20 文字以内、本文 200 文字以内、保存履歴最大 200 件（自動ローテーション）、同時 WebSocket 上限 200 接続。
- **セキュリティヘッダ**: `X-Content-Type-Options: nosniff` / `Cache-Control: no-store` / `Referrer-Policy: no-referrer` / `X-Frame-Options: DENY`。

公開チャットにはアカウントログイン・通報・管理者による個別削除や自動モデレーション機能がありません（削除できるのは投稿したブラウザのトークンを持つ本人のみです）。CORS はブラウザでの利用元を制限するもので、直接 API にアクセスする第三者を認証・排除する仕組みではありません。公開運用の前に必要なモデレーションや Cloudflare 側での追加レート制限をご検討ください。

## テスト実行

```bash
npm test
```

Node.js 標準テストランナーで CORS・バリデーション・XSS 文字列の安全な保持・レート制限・履歴取得・件数上限トリミング・WebSocket ブロードキャスト・本人限定削除（成功 / 401・403 拒否 / トークン未公開 / 旧DBマイグレーション / ポーリング削除同期）などを検証します。

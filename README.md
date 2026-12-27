# Tailscale Agent Lab — Muse × Tailscale 4層隔離と 1Password ゼロ露出中継 API リファレンスコード集

日本語 · [English](README.en.md)

Meta の AI エージェント「Muse」を Tailscale（tailnet）に接続して開発やテスト用認証情報の登録を任せる際、**「Tailscale の ACL を書く」だけでは塞げない経路と認証情報露出リスク** を防ぐためのリファレンス設定例・最小コア実装コード集です。

![Muse × Tailscale 4層隔離と 1Password ゼロ露出中継 API リファレンス構成](assets/architecture.svg)

## 収録ファイル

| ファイル | 内容 |
|---|---|
| [examples/policy.example.json](examples/policy.example.json) | 既定全通の削除、役割別 `grants` 分割、端末別名（`grants.src`）とユーザー（`ssh.src`）の分離、および `tests` / `sshTests` による過剰開放ブロックの設定例 |
| [relay_api.py](relay_api.py) | パスワード生成をサーバー内（`secrets.token_urlsafe`）へ閉じ込め、AI 専用保管庫アダプタ（`VaultStore`）へ保存して、登録・更新時は `item`・`item_id`・`version` の3項目のみ（有無確認 `exists` は `item`・`exists` の2項目のみ）を返すゼロ露出中継 API のコア参照実装 |
| [test_reference.py](test_reference.py) | ポリシー例の120経路・`sshTests` 6条件の整合および中継 API の秘密値非露出・`read` 拒否・`request_id` 冪等性・`create` / `rotate` 権限分離を検証する単体テスト |

## 設計の4つの要点

1. **Tailscale `grants` の役割分割と拒否テスト**：初期の全許可（`* -> *:*`）を削除し、`tag:muse` の通信先を開発作業機（`tag:worker` の `tcp:22`）と中継 API（`tag:vault-relay` の `tcp:443`）へ個別に分けます（新規・再連携時の無承認参加を防ぐため端末承認 Device Approval を有効にして `tag:muse` を付与し、`owner-pc -> tag:vault-relay:443` は管理者の稼働確認用とします）。1件の `grant` にまとめると直積（2×2）で中継機の `tcp:22` まで開くため、`tests` の `deny` で保存時に防止します。また同じアカウントのスマホを除外するため、`grants.src` は端末別名（`owner-pc`）、`ssh.src` は本人アカウントで指定します。
2. **外側境界での家庭内 LAN / IPv6 遮断**：SSH 先の作業機上で動くコードは送信元が「作業機」に変わり、自宅 NAS の家庭内 LAN アドレス（特に IPv6）への直接通信は Tailscale ACL を通りません。分離した仮想スイッチや VLAN・上流ルーター境界など、必ず作業機の外側で IPv4・IPv6 の新規接続を遮断します。
3. **メイン PC 始点の SFTP 送受信**：素材の投入も成果物の回収も常に `owner-pc` 側から `tag:worker` へ SFTP 接続を開始します。回収データは確立済み接続の応答として戻るため、メイン PC 側に受信ポートを開ける必要はありません（本番の `.env` や秘密鍵は作業機へ持ち込みません）。
4. **1Password ゼロ露出中継 API（`create` と `rotate` の分離）**：1Password サービスアカウントの書き込み権限（`write_items`）は対象保管庫の読み出し権限（`read_items`）を伴うため、トークン自体を作業機や Muse に渡すと読み出し制限を迂回されます。個人保管庫と分離した AI 専用保管庫のトークンは中継機内だけに保持し、乱数生成と保存をサーバー側で完結させて、登録・更新時はメタデータ3項目（`item` / `item_id` / `version`）のみを返します。さらに「値を読めなくても更新（`rotate`）で既存項目を上書き破壊できる」リスクを防ぐため、既定では新規作成（`create`）のみを許可します。

## 単体テストの実行（Python 3.10+ 標準ライブラリのみ）

```sh
python -B -X utf8 -m unittest discover -v
```

## 検証済みの範囲と対象外（Verified Scope）

本リポジトリは設計パターンと最小コア実装を提示するリファレンスであり、利用者の実環境を診断・保証するツールではありません。

- **本リポジトリで検証済みの範囲**：
  - `examples/policy.example.json` における 6 ノード間の通信 120 経路（許可 4・拒否 116）、`sshTests` 6 条件の論理整合、および `grants.src` と `ssh.src` のセレクタ仕様整合。
  - `relay_api.py`（`InMemoryVaultStore` 使用時・同一プロセス内メモリ保持）における CSPRNG 乱数生成、レスポンスへの秘密値非混入、`read` 拒否、`request_id` 冪等性（再送時に保管庫の秘密値を上書きしないこと）、および `create` と `rotate` の権限分離。
- **対象外（各運用者の環境で実装・確認する範囲）**：
  - 実機の仮想スイッチ・VLAN・ルーター・ホスト側ファイアウォールにおける LAN（IPv4 / IPv6）遮断の実測疎通確認。
  - 本番 tailnet 適用時の管理者用復旧経路の確保（`examples/policy.example.json` は RFC 5737 の架空アドレス `192.0.2.x` を用いた抜粋例のため、そのまま本番へ貼り付けないでください）。
  - `relay_api.py` を実運用する際の HTTPS サーバー層・Tailscale Peer（WhoIs）認証・永続的な冪等キー保管・監査ログ・および実 1Password SDK / CLI アダプタ（`VaultStore` 実装）の組み込み。

セキュリティ上の注意事項と Issue 報告時のルールは [SECURITY.md](SECURITY.md) を参照してください。

## ライセンス

このリポジトリのコード、設定例、文書、構成図には [MIT License](LICENSE) を適用します。

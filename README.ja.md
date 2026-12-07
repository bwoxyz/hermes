# Hermes

Publish without permission.

[English](README.md)

Hermes は、Web サイトを自分のパソコンから Tor の onion サービスとして公開するアプリです。
ホスティング会社に頼む必要も、ドメインを取る必要も、アカウントを作る必要もありません。

公開する前に、ファイルからメタデータを取り除き、外部のサイトから読み込む記述を知らせ、
残ったものに署名します。公開中は、その検証済みのファイルだけをメモリから配信します。

## できること

- **静的サイト、ビルドするサイト、アプリ。** HTML のフォルダ、`npm run build` などで
  作るサイト、手元で動いているアプリを公開できます。
- **公開前の掃除。** JPEG と PNG からメタデータを消し、HTML・CSS・JavaScript の中の
  CDN、Web フォント、解析タグ、手元のパスを見つけます。
- **自分のアドレス。** 鍵は自分のパソコンで作り、パスフレーズで暗号化して保管します。
  先頭の文字を指定してアドレスを探すこともできます。
- **招待制のサイト。** 読む人ごとに招待キーを渡せます。キーのない人には、サイトが
  あることも分かりません。入口で閲覧パスワードを聞くこともできます。
- **キルスイッチ。** 入力すると鍵を消す、もう 1 つのパスフレーズです。
- **デスクトップアプリとコマンドライン版。** どちらも同じライブラリで動きます。

## 使う前に

Hermes は、外部の第三者による監査を受けていません。身の安全がかかる用途には、
まだ使わないでください。

Hermes が隠すのは、サイトをどこから配信しているかです。書いた内容からあなたが
誰かは隠せません。文章、写真、パソコンが動いている時間帯から特定される場合があります。

## インストール

このリポジトリの Releases から、使っている OS のインストーラをダウンロードします。

インストーラにはまだコード署名がないため、OS が警告を出します。

- **Windows：** SmartScreen が「Windows によって PC が保護されました」と表示します。
  「詳細情報」から「実行」を選びます。
- **macOS：** Gatekeeper が開くのを止めます。「システム設定」の「プライバシーと
  セキュリティ」で「このまま開く」を選びます。
- **Linux：** `.deb` は、依存として `tor` を一緒に入れます。

ダウンロードしたものは、同じリリースの `SHA256SUMS` と照らし合わせてください。

```sh
sha256sum -c SHA256SUMS --ignore-missing          # Linux
shasum -a 256 -c SHA256SUMS --ignore-missing      # macOS
certutil -hashfile Hermes-windows-x64-setup.exe SHA256   # Windows（目で見比べる）
```

チェックサムが合っても、わかるのはファイルが壊れずに届いたことだけです。このリポジトリの
リリース用ワークフローが、タグのソースからビルドしたものかどうかは GitHub CLI で確かめられます。

```sh
gh attestation verify Hermes-linux-x64.deb --repo bwoxyz/hermes
```

## コマンドライン版

```sh
hermes init            # 鍵を作る
hermes build ./site    # 掃除して、署名して、取り込む
hermes serve           # 公開する
```

## ソースからビルドする

Rust 1.94 以降と tor 0.4.7 以降が必要です。Debian や Ubuntu では
`libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev` も入れてください。

```sh
cargo build --release                  # コマンドライン版
cargo build --release -p hermes-gui    # デスクトップアプリ
```

## 文書

使い方、しくみ、守れるものと守れないものは、Hermes のダウンロードページにあります。
このページ自体も、Hermes で onion サイトとして公開しています。

## ライセンス

Hermes は GNU General Public License バージョン 3（またはそれ以降のバージョン）の
フリーソフトウェアです。全文は [LICENSE](LICENSE) にあります。

Windows 版と macOS 版のインストーラには、Tor Expert Bundle の tor が入っています。
tor は The Tor Project が BSD ライセンスで配布しているものです（`gui/licenses/tor.txt`）。
同梱のフォントは IBM Plex Sans と IBM Plex Mono で、SIL Open Font License です。
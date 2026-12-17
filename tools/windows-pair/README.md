# Windows pairing helper for MuseDive

Macなしで MuseDive for iPhone の初回ペアリングを行うための Windows 用補助。
作者の macOS 用補助（Scripts/muse-pair.swift）を Python に移植したもの。
暗号プロトコルは公式テストベクトル（link_pairing_v5）で照合済み。
BLE の実機確認は未実施。

## 使い方

1. gadgets.muse.ai で SDK トークン（mgst_...）を取得し、このフォルダに
   `sdk-token.txt` として保存する（トークンは誰にも見せない）。
2. `run-pair.bat` を実行する。READY と表示されたら受付中。
3. iPhone の Muse アプリ: 設定 > デバイス > 開発者モード >
   コミュニティデバイスを許可 > デバイスを追加 > この PC を選ぶ。
4. 成功すると `muse-pairing.json` ができる。
5. MuseDive アプリの Import 欄に、その JSON の中身を貼り付ける。
6. 貼り付けたら `muse-pairing.json` と `sdk-token.txt` は削除する。

注意: ペアリング JSON にはアクセストークンが含まれる。公開リポジトリや
チャットに貼らないこと。

# Windows pairing helper for MuseDive

Macなしで MuseDive for iPhone の初回ペアリングを行うための Windows 用補助。
作者の macOS 用補助（Scripts/muse-pair.swift）を Python に移植したもの。
暗号プロトコルは公式テストベクトル（link_pairing_v5）で照合済み。
2026-12-17、Windows PCとiPhone 16 Pro（iOS 27.2.1）で実機ペアリング成功を確認済み。

## 使い方

1. gadgets.muse.ai で SDK トークン（mgst_...）を取得し、このフォルダに
   `sdk-token.txt` として保存する（トークンは誰にも見せない）。
2. Python 3.12（Microsoft Store版で確認）を入れてから、`run-pair.bat` を**右クリック→管理者として実行**する。READY と表示されたら受付中。
   iPhone側にPCが出てこない場合は、Bluetoothを一度オフ→オンしてから実行し直す（広告名の変更を反映させるため）。
3. iPhone の Muse アプリ: 設定 > デバイス > 開発者モード >
   コミュニティデバイスを許可 > デバイスを追加 > この PC を選ぶ。
4. 成功すると `muse-pairing.json` ができる。
5. MuseDive アプリの Import 欄に、その JSON の中身を貼り付ける。
6. 貼り付けたら `muse-pairing.json` と `sdk-token.txt` は削除する。

注意: ペアリング JSON にはアクセストークンが含まれる。公開リポジトリや
チャットに貼らないこと。

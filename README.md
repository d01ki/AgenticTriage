# AgenticTriage

決定木で抽出した案件をCSVまたはExcelからまとめ、一次判定と共有案をブラウザでレビューするローカル版。既定では通信しない。サンプルはすべて架空。

## WSLで試す（Python 3.11以上を推奨）

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest -v
python triage.py examples/demo.csv -o output/demo.csv
python review.py output/demo.csv
explorer.exe output
```

demo.html を開く。緊急確認・要確認・静観候補の順に3件が並ぶ。共有案を編集し、レビュー結果をJSON保存する。画面を閉じると編集内容は消える。再実行時は出力名を変更する。

## Claudeを使う

承認された環境で ANTHROPIC_API_KEY と ANTHROPIC_MODEL を環境変数に設定する。キーをリポジトリに保存しない。実行にはAPI利用料が発生する。

```bash
python triage.py examples/demo.csv --claude -o output/ai.csv
python review.py output/ai.csv
```

指定時だけ案件ごとに下表の列と4つの [Skills](.claude/skills) をAnthropic Messages APIへ送信する。1案件1回、直列実行。原文や出典に社内情報・契約情報が含まれる場合は送信許可を確認する。モデル出力の引用と最低優先度をPythonで検査する。AI処理失敗時は対象を要確認以上に残し、CSV保存後に終了コード2を返す。通信を伴う実環境テストは未実施。

## 入力仕様

UTF-8 CSV または .xlsx のアクティブシート。先頭行は [サンプル](examples/demo.csv) と同じ列名を使う。信頼できる作成元の値のみの表を使用する。

| 列 | 意味 |
|---|---|
| id / product / summary / source | 必須。識別子、製品、根拠原文、出典。識別子は大文字に統一して統合 |
| impact | rce / bypass / dos / other / unknown |
| auth | 認証が必要なら yes |
| exposed | 対象機能が外部公開なら yes |
| exploited | 実悪用が確認されたら yes |
| usage | 顧客で利用中は yes、未使用を確認済みなら no |
| alias | 通称。話題性共有の候補 |

真偽列は yes / no / unknown。空欄は unknown。no は否定の根拠がある場合に限る。出力先や入力原本は private/ または output/ に置く。レビューJSONも公開しない。

[基本設計](docs/design.md) に判断条件と今後の構成を記載。ルールは暫定。現行の社内決定木、各社のExcel固有列、外部情報の自動収集、Teams投稿、定期実行、顧客別永続化は未接続。

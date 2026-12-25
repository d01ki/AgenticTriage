# AgenticTriage

Teamsの投稿やベンダーの発表文から一次判定と共有案を作るローカルWebアプリ。ファイルの準備は不要。

## WSLで起動

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest -v
python app.py
```

[レビュー画面](http://127.0.0.1:8765) で「サンプル入力」→「一次判定する」を選ぶ。架空の公開ゲートウェイの例では「緊急確認」となる。

## 日々の利用

1. 本文を1案件ずつ貼る。製品名と出典は任意。異なるCVEを複数含む場合は分ける。
2. 判明済みの条件だけを追加する。不明な項目は不明のまま残す。
3. 本文をAIで分析する場合は「Claudeで本文を分析する」を選択。オフでは本文からCVE番号を抽出し、確認済み条件のみで優先度を決定する。
4. 根拠・共有案を確認し、必要に応じて編集する。レビュー結果を選択しJSONで保存する。入力変更・再読み込みで未保存の結果は消える。JSONには入力原文も含まれるため公開しない。

## Claudeの利用

起動前にサーバー環境の ANTHROPIC_API_KEY と ANTHROPIC_MODEL に利用可能なキーとモデルIDを設定する。画面で明示した場合だけ、入力と [4つのSkills](.claude/skills) をAnthropic Messages APIへ送信する。1件1回の有料API呼び出し。外部送信が許可された情報のみを使用する。モデルの引用が原文にない場合や処理失敗時は要確認以上に残す。APIはモックで検証。

[基本設計](docs/design.md) を参照。ローカル単独利用を想定。自動収集、Teams投稿、永続保存、既存の決定木は未接続。Excelは将来の承認済み成果物の出力に限定する。

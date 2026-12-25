"""Generate a self-contained local review page from a triage CSV."""
import csv
import sys
from pathlib import Path
from html import escape


def render(rows):
    page = (Path(__file__).parent/'review.html').read_text()
    cards = []
    for row in rows:
        r = {k:escape(v) for k,v in row.items()}
        cards.append(f"""<article data-id="{r['id']}" data-level="{r['priority']}">
<header><b>{r['priority']}</b> {r['id']}　{r['product']}</header>
<small>{r['status']}　／　{r['topic']}</small>
<p>{r['reason']}</p><p>確認事項　{r['check']}</p>
<details><summary>出典と原文</summary><p>{r['source']}</p><p>{r['summary']}</p>
<p>AI引用　{r['quote']}</p></details>
<label>共有案<textarea rows="5">{r['report']}</textarea></label>
<label>レビュー結果 <select><option>未確認</option><option>承認</option><option>再調査</option><option>修正済み</option></select></label>
<input placeholder="修正理由・申し送り" aria-label="修正理由"></article>""")
    return page.replace('<!--cases-->', ''.join(cards))


if __name__ == '__main__':
    path = Path(sys.argv[1])
    with path.open(encoding='utf-8-sig',newline='') as f:
        page = render(csv.DictReader(f))
    with path.with_suffix('.html').open('x',encoding='utf8') as f:
        f.write(page)

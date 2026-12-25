import csv
import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path
from openpyxl import Workbook
import triage as t
import review

SAMPLE = t.ROOT/'examples/demo.csv'


class Tests(unittest.TestCase):
    def setUp(self):
        self.a,self.b,self.c = t.load_rows(SAMPLE).values()

    def test_demo(self):
        self.assertEqual([r['priority'] for r in t.run(SAMPLE)],t.LEVELS[::-1])

    def test_conflict(self):
        self.assertEqual(t.policy(self.c+self.b)[0],1)

    def test_exploitation(self):
        self.assertEqual(t.policy([dict(self.c[0],exploited='yes')])[0],2)

    def test_no_downgrade(self):
        def model(rows):
            return dict(level='静観候補',quote='認証不要',reason='例',check='例')
        self.assertEqual(t.assess(self.a,model)['priority'],'緊急確認')

    def test_bad_quote(self):
        r=t.assess(self.c,lambda _:dict(level='静観候補',quote='存在しない',reason='例',check='例'))
        self.assertEqual(r['priority'],'要確認')

    def test_timeout(self):
        def fail(_):
            raise TimeoutError
        self.assertEqual(t.assess(self.c,fail)['priority'],'要確認')

    def test_model(self):
        with patch.dict('os.environ',ANTHROPIC_API_KEY='mock',ANTHROPIC_MODEL='mock'), patch('urllib.request.urlopen') as call:
            payload=dict(level='要確認',quote='管理画面',reason='条件不明',check='台帳')
            call.return_value.__enter__.return_value.read.return_value=t.json.dumps(
                dict(stop_reason='end_turn',content=[dict(text=t.json.dumps(payload))])).encode()
            self.assertEqual(t.assess(self.b,t.claude)['quote'],'管理画面')

    def test_excel(self):
        with TemporaryDirectory() as folder:
            path=Path(folder)/'demo.xlsx'
            book=Workbook()
            with SAMPLE.open(encoding='utf8') as f:
                for row in csv.reader(f):
                    book.active.append(row)
            book.active.append(row)
            book.save(path)
            self.assertEqual(t.run(path),t.run(SAMPLE))

    def test_escape(self):
        page=review.render([dict(t.assess(self.a),report='</textarea><script>bad()')])
        self.assertNotIn('<script>bad()',page)

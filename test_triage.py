import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from app import Advisory, app
import triage as t

client = TestClient(app)


class Tests(unittest.TestCase):
    def setUp(self):
        self.a = [Advisory(summary="認証不要", impact="rce", auth="no", exposed="yes").evidence()]
        self.b = [Advisory(summary="管理画面").evidence()]
        self.c = [Advisory(summary="台帳で確認",usage="no",exposed="no",exploited="no",impact="dos").evidence()]

    def test_cve(self):
        with patch('triage.claude') as model:
            response = client.post('/api/triage',json={'summary':'脆弱性CVE-2026-12345の発表'})
            self.assertEqual(response.json()['id'],'CVE-2026-12345')
            self.assertEqual(response.json()['priority'],'要確認')
            model.assert_not_called()

    def test_missing(self):
        for msg in ['   ', 'CVE-2026-1234 CVE-2026-1235']:
            self.assertEqual(client.post('/api/triage',json={'summary':msg}).status_code,422)

    def test_no_key(self):
        with patch.dict('os.environ',{},clear=True):
            self.assertEqual(client.post('/api/triage',json={'summary':'test','use_ai':True}).status_code,409)

    def test_origin(self):
        self.assertEqual(client.post('/api/triage',json={'summary':'a'},headers={'Origin':'https://example.org'}).status_code,403)

    def test_priority(self):
        self.assertEqual([t.policy(x)[0] for x in [self.a,self.b,self.c]],[2,1,0])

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


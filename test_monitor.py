import os
import unittest
from unittest.mock import patch
from datetime import datetime

import httpx
from fastapi.testclient import TestClient

import app
import monitor

POST = {'id':'12345', 'text':'CVE-2026-12345 対象製品で問題を確認'}
KEYS = {'X_BEARER_TOKEN':'mock-token','ANTHROPIC_API_KEY':'mock-claude'}


@patch.dict(os.environ, KEYS, clear=True)
class Tests(unittest.TestCase):
    def test_status(self):
        response = TestClient(app.app).get('/api/feed')
        self.assertTrue(response.json()['ai'])
        for secret in KEYS.values():
            self.assertNotIn(secret, response.text)

    def test_missing(self):
        del os.environ['X_BEARER_TOKEN']
        self.assertEqual(TestClient(app.app).post('/api/feed',json={}).status_code,409)

    @patch('monitor.httpx.get')
    def test_request(self, get):
        get.return_value.json.return_value={'data':[POST]}
        self.assertEqual(monitor.recent(), [POST])
        self.assertEqual(get.call_args.kwargs['headers']['Authorization'],'Bearer mock-token')
        self.assertEqual(get.call_args.kwargs['params']['max_results'],10)

    @patch('monitor.recent',return_value=[POST,POST,dict(POST,id='12346')])
    @patch('triage.claude',return_value=dict(level='要確認',reason='製品確認',quote='対象製品',check='確認'))
    def test_limit_and_duplicate(self, model, recent):
        os.environ['X_MAX_ANALYSES']='1'
        feed=monitor.Feed()
        for expected in [1,2,2]:
            feed.run(app.analyze_post)
            self.assertEqual(model.call_count,expected)
        self.assertEqual(feed.snapshot()['rows'][0]['source'],'https://x.com/i/web/status/12346')

    @patch('monitor.now', return_value=datetime(2026,12,26,8,30,tzinfo=monitor.JST))
    def test_daily(self, clock):
        feed=monitor.Feed()
        with patch.object(feed,'start',return_value=True) as start:
            feed.tick(None)
            start.assert_not_called()
            os.environ['X_DAILY_JST']='08:30'
            feed.tick(None)
            feed.tick(None)
            start.assert_called_once()

    def test_multiple(self):
        self.assertEqual(app.analyze_post('CVE-2026-12345 CVE-2026-12346','x')['status'],'未分析')

    def test_api_error(self):
        feed=monitor.Feed()
        with patch('monitor.httpx.get',return_value=httpx.Response(401,request=httpx.Request('GET','https://example.org'))):
            feed.run(None)
        self.assertIn('401',feed.message)
        self.assertFalse(feed.busy)

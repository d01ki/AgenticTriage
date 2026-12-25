import os
import unittest
from unittest.mock import Mock, patch
from datetime import datetime,timezone
import nvd
import app

CVE=dict(id='CVE-2026-12345',published='2026-12-25T16:00:00.000',lastModified='2026-12-25T17:00:00.000',
         descriptions=[dict(lang='en',value='Example advisory')])
OLD=dict(CVE,id='CVE-2025-12345',published='2025-01-01T00:00:00.000',cisaExploitAdd='2026-12-25',
         metrics={'cvssMetricV31':[{'cvssData':{'version':'3.1','baseScore':9.8}}]})


def response(*items,total=1):
    r=Mock()
    r.json.return_value=dict(totalResults=total,vulnerabilities=[dict(cve=c) for c in items])
    return r


@patch.dict(os.environ,{},clear=True)
@patch('nvd.now',return_value=datetime(2026,12,26,tzinfo=timezone.utc))
class TestNVD(unittest.TestCase):
    @patch('nvd.time.sleep')
    @patch('nvd.httpx.get')
    def test_pages(self,get,sleep,clock):
        os.environ['NVD_API_KEY']='fake'
        get.side_effect=[response(CVE,total=2),response(OLD,total=2)]
        a,b=nvd.recent()
        self.assertEqual(get.call_args.kwargs['headers'],{'apiKey':'fake'})
        self.assertEqual(get.call_args.kwargs['params']['startIndex'],1)
        self.assertEqual((a['score'],a['kind'],b['score'],b['kind']),(9.8,'更新',None,'新規'))
        with patch('triage.claude',side_effect=TimeoutError):
            self.assertEqual(app.analyze_cve(a)['priority'],'緊急確認')

    @patch('nvd.httpx.get')
    def test_optional(self,get,clock):
        get.return_value=response(CVE,dict(OLD,vulnStatus='Rejected'),total=2)
        f=nvd.Feed()
        analyze=Mock()
        f.run(analyze)
        analyze.assert_not_called()
        self.assertEqual(get.call_args.kwargs['headers'],{})
        self.assertEqual(f.snapshot(0)['total'],1)

    @patch('nvd.httpx.get')
    def test_cache(self,get,clock):
        os.environ.update(NVD_MAX_ANALYSES='1',ANTHROPIC_API_KEY='test')
        get.return_value=response(CVE)
        f=nvd.Feed()
        analyze=Mock(return_value={'priority':'要確認'})
        f.run(analyze)
        f.run(analyze)
        analyze.assert_called_once()
        get.return_value=response(dict(CVE,lastModified='2026-12-25T19:00:00.000'))
        f.run(analyze)
        self.assertEqual(analyze.call_count,2)

    def test_tick(self,clock):
        f=nvd.Feed()
        with patch.object(f,'start',return_value=True) as start:
            f.tick(None)
            start.assert_not_called()
            os.environ['NVD_DAILY_JST']='00:00'
            f.tick(None)
            f.tick(None)
            start.assert_called_once()

import io
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import nvd
import triage


def demo(i):
    score = [9.8, None, 3.1][i % 3]
    vector = ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N','','CVSS:3.1/AV:L/AC:H/PR:L/UI:R'][i % 3]
    return dict(id=f'CVE-2099-{1000+i}',kev=False,kind='新規',modified='2026-01-01',score=score,
                summary='Test\nExample local read issue',source='fixture',vector=vector,label=str(score))


class Dashboard(unittest.TestCase):
    def test_classification(self):
        self.assertEqual([triage.nvd_policy(demo(i))[0] for i in range(3)],[2,1,0])
        self.assertEqual(triage.nvd_policy(dict(demo(2),kev=True))[0],2)
        self.assertEqual(triage.nvd_policy(dict(demo(1),summary='unauthenticated remote code execution'))[0],2)

    @patch.dict('os.environ',{'NVD_MAX_ANALYSES':'0'})
    def test_pages(self):
        feed=nvd.Feed()
        with patch('nvd.recent',return_value=[demo(i) for i in range(723)]):
            feed.run(nvd.analyze_cve)
        self.assertEqual(feed.snapshot(0)['counts'],dict(優先=241,要確認=241,静観=241))
        self.assertEqual(feed.snapshot(1,priority='優先')['total'],241)
        self.assertEqual(feed.snapshot(0,q='2099-1722')['total'],1)
        self.assertEqual(feed.snapshot(0,ai='未実行')['total'],723)

    @patch.dict('os.environ',{'NVD_MAX_ANALYSES':'5','ANTHROPIC_API_KEY':'fake'})
    def test_400(self):
        error=HTTPError('test',400,'bad',{},io.BytesIO(b'{"error":{"message":"credit balance secret"}}'))
        feed=nvd.Feed()
        with patch('nvd.recent',return_value=[demo(i) for i in range(6)]),patch('triage.claude',side_effect=error):
            feed.run(nvd.analyze_cve)
        result=feed.snapshot(0)
        self.assertEqual(result['states'],dict(成功=0,失敗=1,未実行=5))
        self.assertIn('残高',result['error'])
        self.assertNotIn('secret',str(result))

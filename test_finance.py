from unittest import TestCase
from unittest.mock import patch
import os
import nvd
import triage
from test_dashboard import demo


@patch.dict(os.environ, {'FINANCE_UNUSED':'acme:widget','FINANCE_LOW':'acme:tiny'}, clear=True)
class Finance(TestCase):
    def test_source_not_enough(self):
        r=dict(demo(1),summary='Little known OSS product made in China')
        self.assertEqual(triage.nvd_policy(r)[0],1)
        self.assertEqual(triage.finance_scope(r)[0],'標準')

    def test_unused(self):
        row=dict(demo(1),products=['acme:widget'])
        self.assertEqual(triage.nvd_policy(row)[0],0)
        self.assertEqual(triage.nvd_policy(dict(row,products=['acme:widget','other:tool']))[0],1)
        self.assertEqual(triage.nvd_policy(dict(row,kev=True))[0],2)
        self.assertEqual(triage.nvd_policy(dict(row,summary='Unauthenticated RCE'))[0],2)
        os.environ['FINANCE_WATCH']='acme:widget'
        self.assertEqual(triage.nvd_policy(row)[0],1)

    def test_product(self):
        node={'cpeMatch':[dict(vulnerable=True,criteria='cpe:2.3:a:acme:tiny:*:*:*:*:*:*:*:*'),
                          dict(vulnerable=False,criteria='cpe:2.3:o:vendor:os:*:*:*:*:*:*:*:*')]}
        keys=triage.products({'configurations':[{'nodes':[node]}]})
        self.assertEqual(keys,['acme:tiny'])
        self.assertEqual(triage.finance_scope(dict(demo(1),products=keys))[0],'低関連')

    def test_focus(self):
        f=nvd.Feed()
        with patch('nvd.recent',return_value=[demo(0),dict(demo(1),summary='Argo CD'),
                     dict(demo(4),summary='TastyIgniter'),demo(7)]):
            f.run(nvd.analyze_cve)
        self.assertEqual(f.snapshot(0,scope='重点')['counts'],{'静観':0,'優先':1,'要確認':1})
        self.assertEqual(f.snapshot(0,scope='低関連')['total'],1)
        self.assertEqual(f.snapshot(0)['total'],4)

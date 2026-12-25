"""Bounded, local NVD CVE 2.0 monitor."""
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
import triage

from monitor import now

API = 'https://services.nvd.nist.gov/rest/json/cves/2.0'


def settings():
    try:
        limit = max(0, min(20, int(os.getenv('NVD_MAX_ANALYSES') or '0')))
    except ValueError:
        limit = 0
    return dict(key=bool(os.getenv('NVD_API_KEY','').strip()),
                daily=os.getenv('NVD_DAILY_JST',''), limit=limit,
                ai=bool(os.getenv('ANTHROPIC_API_KEY','').strip()))


def recent():
    end = now().astimezone(timezone.utc)
    start = end - timedelta(days=1)
    key = os.getenv('NVD_API_KEY','').strip()
    params = dict(lastModStartDate=start.isoformat(timespec='milliseconds'),
                  lastModEndDate=end.isoformat(timespec='milliseconds'), resultsPerPage=2000)
    rows = {}
    offset = 0
    while True:
        if offset:
            time.sleep(6.2)
        response = httpx.get(API, params=dict(params,startIndex=offset),
                             headers={'apiKey':key} if key else {}, timeout=60)
        response.raise_for_status()
        data = response.json()
        batch = data['vulnerabilities']
        for entry in batch:
            c = entry['cve']
            cid = c['id']
            if c.get('vulnStatus') == 'Rejected' or not re.fullmatch(r'CVE-\d{4}-\d{4,}',cid):
                continue
            desc = next((x['value'] for x in c['descriptions'] if x['lang']=='en'), '')
            metrics = c.get('metrics',{})
            score, version, vector = None, '', ''
            for field in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'):
                values = metrics.get(field,[])
                if values:
                    metric = next((v for v in values if v.get('type')=='Primary'),values[0])['cvssData']
                    vector = metric.get('vectorString','')
                    score, version = metric.get('baseScore'), metric.get('version','')
                    if score is not None:
                        break
            published = c['published']
            date = datetime.fromisoformat(published).replace(tzinfo=timezone.utc)
            kev = bool(c.get('cisaExploitAdd'))
            label = f'CVSS {version} 基本値 {score}' if score is not None else 'CVSS 未評価'
            rows[cid] = dict(id=cid, products=triage.products(c), vector=vector, modified=c['lastModified'], published=published,
                kind='新規' if date >= start else '更新', score=score, kev=kev,
                summary=f"{cid}　{label}" + ('　CISA KEV掲載' if kev else '') + '\n' + desc,
                source='https://nvd.nist.gov/vuln/detail/'+cid, label=label)
        offset += len(batch)
        if offset >= data['totalResults']:
            break
        if not batch or offset >= 20000:
            raise ValueError('Incomplete NVD data')
    return sorted(rows.values(), key=lambda r:(r['kev'], r['score'] if r['score'] is not None else -1,r['modified']), reverse=True)


def analyze_cve(row, use_ai=True):
    evidence = dict(summary=row['summary'],source=row['source'],product='製品未指定',alias='',
                    auth='unknown',usage='unknown',impact='unknown',exposed='unknown',
                    exploited='yes' if row['kev'] else 'unknown')
    evidence['id']=row['id']
    level, reason = triage.nvd_policy(row)
    evidence.update(rule_level=triage.LEVELS[level], rule_reason=reason)
    return triage.assess([evidence],triage.claude if use_ai else None)


class Feed:
    def __init__(self):
        self.lock = threading.Lock()
        self.busy = False
        self.rows = []
        self.message = ''
        self.day = None
        self.revision = 0

    def tick(self, analyze):
        dt = now()
        if settings()['daily']==dt.strftime('%H:%M') and self.day!=dt.date() and self.start(analyze):
            self.day=dt.date()

    def start(self, analyze):
        with self.lock:
            if self.busy:
                return False
            self.busy=True
            self.message='NVD取得中…'
        threading.Thread(target=self.run,args=(analyze,),daemon=True).start()
        return True

    def snapshot(self, page, q='', priority='', ai='', kind='', scope=''):
        with self.lock:
            counts = dict.fromkeys(triage.LEVELS, 0)
            states = dict.fromkeys(['成功','失敗','未実行'],0)
            matches = []
            scopes = dict.fromkeys(['重点','標準','低関連','対象外確認済'],0)
            error = ''
            for row in self.rows:
                result = row['result']
                label = result['priority']
                state = result.get('ai_state','未実行')
                bucket = '重点' if label=='優先' or state=='失敗' else row['scope']
                scopes[bucket]+=1
                if not scope or bucket==scope:
                    counts[label] += 1
                states[state] += 1
                if state=='失敗' and not error:
                    error = result['status']
                if ((not scope or bucket==scope) and (not priority or label==priority) and (not ai or state==ai)
                        and (not kind or row['kind']==kind)
                        and (not q or q.lower() in row['id'].lower() or q.lower() in row['summary'].lower() or q.lower() in ' '.join(row.get('products',[])))):
                    matches.append(dict(row,scope=bucket))
            matches.sort(key=lambda r: -triage.LEVELS.index(r['result']['priority']))
            return dict(**settings(),busy=self.busy,message=self.message,revision=self.revision,
                        scopes=scopes,counts=counts,states=states,error=error,total=len(matches),
                        rows=matches[page*25:page*25+25])

    def run(self, analyze):
        message='NVD取得失敗。直前の一覧を保持しています。'
        try:
            config=settings()
            limit=config['limit'] if config['ai'] else 0
            rows=recent()
            order = ['重点','標準','低関連','対象外確認済']
            for row in rows:
                row['scope'],row['scope_reason']=triage.finance_scope(row)
            rows.sort(key=lambda r: (-triage.nvd_policy(r)[0],order.index(r['scope'])))
            prior={(r['id'],r['modified']):r['result'] for r in self.rows
                   if r['result'].get('ai_state','成功')=='成功'}
            count=0
            for row in rows:
                row['result']=prior.get((row['id'],row['modified'])) or analyze_cve(row,False)
            with self.lock:
                self.rows=rows
                self.revision+=1
            for row in rows:
                if count>=limit:
                    break
                if row['result'].get('ai_state','成功')=='成功':
                    continue
                self.message=f'{len(rows)}件取得 ／ Claude判定中 {count+1}件目'
                result=analyze(row)
                with self.lock:
                    row['result']=result
                    self.revision+=1
                count+=1
                if result.get('status','').startswith(('Claude HTTP 400','Claude HTTP 401','Claude HTTP 403','Claude HTTP 429')):
                    break
            message=f'{now():%m/%d %H:%M} JST　{len(rows)}件 ／ 今回のAI試行 {count}件'
            if config['limit'] and not config['ai']:
                message+='（Claudeキー未設定）'
        except httpx.HTTPStatusError as error:
            message=f'NVD HTTP {error.response.status_code}　キーと利用制限を確認してください。'
        except (httpx.HTTPError,ValueError,TypeError,KeyError,AttributeError):
            pass
        finally:
            with self.lock:
                self.busy=False
                self.message=message

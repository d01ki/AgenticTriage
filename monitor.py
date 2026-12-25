"""Recent public posts only. Single process, bounded, in-memory queue."""
import os
import re
import threading
from datetime import datetime, timedelta, timezone

import httpx

JST = timezone(timedelta(hours=9))
DEFAULT_QUERY = '("security advisory" OR "zero-day" OR "actively exploited" OR "脆弱性") -is:retweet'


def now():
    return datetime.now(JST)


def settings():
    return dict(x=bool(os.getenv('X_BEARER_TOKEN','').strip()),
                ai=bool(os.getenv('ANTHROPIC_API_KEY','').strip()),
                query=os.getenv('X_QUERY') or DEFAULT_QUERY,
                daily=os.getenv('X_DAILY_JST', ''),
                limit=max(1, min(10, int(os.getenv('X_MAX_ANALYSES') or '5'))))


def recent():
    response = httpx.get('https://api.x.com/2/tweets/search/recent',
                         params={'query': settings()['query'], 'max_results': 10,
                                 'tweet.fields': 'created_at', 'sort_order': 'recency'},
                         headers={'Authorization': 'Bearer ' + os.environ['X_BEARER_TOKEN'].strip()},
                         timeout=20, follow_redirects=False)
    response.raise_for_status()
    payload = response.json()
    if payload.get('errors') or not ('data' in payload or payload.get('meta',{}).get('result_count') == 0):
        raise ValueError('Incomplete response')
    return payload.get('data', [])


class Feed:
    def __init__(self):
        self.lock = threading.Lock()
        self.rows = {}
        self.busy = False
        self.message = ''
        self.last_day = None

    def snapshot(self):
        with self.lock:
            return dict(**settings(), busy=self.busy, message=self.message,
                        rows=list(reversed(self.rows.values())))

    def start(self, analyze):
        with self.lock:
            if self.busy:
                return False
            self.busy = True
            self.message = 'Xを検索中…'
        threading.Thread(target=self.run, args=(analyze,), daemon=True).start()
        return True

    def tick(self, analyze):
        config = settings()
        dt = now()
        if (config['daily'] == dt.strftime('%H:%M') and self.last_day != dt.date()
                and config['x'] and config['ai'] and self.start(analyze)):
            self.last_day = dt.date()

    def run(self, analyze):
        message = '取得できませんでした。設定と通信環境を確認してください。'
        try:
            posts = recent()
            count = success = failed = 0
            for post in posts:
                pid = post['id']
                if not re.fullmatch('[0-9]+', pid) or not post['text'].strip():
                    continue
                with self.lock:
                    if pid in self.rows:
                        continue
                    self.message = f'Claudeで判定中… {count}件完了'
                source = 'https://x.com/i/web/status/' + pid
                result = analyze(post['text'], source)
                with self.lock:
                    self.rows[pid] = dict(pid=pid, created=post.get('created_at',''), **result)
                    if len(self.rows) > 100:
                        del self.rows[next(iter(self.rows))]
                count += 1
                success += result.get('ai_state') == '成功'
                failed += result.get('ai_state') == '失敗'
                if result.get('status','').startswith(('Claude HTTP 400','Claude HTTP 401','Claude HTTP 403','Claude HTTP 429')):
                    break
                if count >= settings()['limit']:
                    break
            message = f'{now():%m/%d %H:%M} JST　取得 {len(posts)}件 ／ 新規処理 {count}件 ／ Claude成功 {success}件・失敗 {failed}件'
        except httpx.HTTPStatusError as error:
            code = error.response.status_code
            cause = {400:'検索式',401:'Bearer Token',402:'利用残高',403:'検索権限',429:'利用制限'}.get(code,'接続状況')
            message = f'X API HTTP {code}　{cause}を確認してください。'
        except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError):
            pass
        finally:
            with self.lock:
                self.message = message
                self.busy = False

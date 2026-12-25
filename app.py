import os
import re
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

import asyncio
from contextlib import asynccontextmanager
from dotenv import load_dotenv
import monitor
import nvd
import triage

load_dotenv(triage.ROOT / '.env', interpolate=False)
feed = monitor.Feed()
nvd_feed = nvd.Feed()


@asynccontextmanager
async def lifespan(application):
    async def schedule():
        while True:
            feed.tick(analyze_post)
            nvd_feed.tick(analyze_cve)
            await asyncio.sleep(15)
    task = asyncio.create_task(schedule())
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)



app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['localhost', '127.0.0.1', 'testserver'])
Flag = Literal['unknown', 'yes', 'no']


class Advisory(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True, str_max_length=500)
    summary: str = Field(min_length=1, max_length=20000)
    source: str = ''
    product: str = ''
    alias: str = ''
    impact: Literal['unknown', 'rce', 'bypass', 'dos', 'other'] = 'unknown'
    auth: Flag = 'unknown'
    exposed: Flag = 'unknown'
    exploited: Flag = 'unknown'
    usage: Flag = 'unknown'
    use_ai: bool = False

    def evidence(self):
        row = self.model_dump(exclude={'use_ai'})
        ids = set(re.findall(r'\bCVE-\d{4}-\d{4,}\b', self.summary.upper(), re.ASCII))
        if len(ids) > 1:
            raise HTTPException(422, '複数のCVEがあります。1件ずつ入力してください。')
        row['id'] = next(iter(ids), 'CVE未特定')
        row['product'] = self.product or '製品未指定'
        row['source'] = self.source or '貼り付け原文（出典未指定）'
        return row


@app.middleware('http')
async def local_only(request: Request, call_next):
    if request.method == 'POST':
        origin = request.headers.get('origin')
        if (origin and origin != str(request.base_url).rstrip('/')) or request.headers.get('content-type','').split(';')[0] != 'application/json':
            return HTMLResponse('Forbidden', status_code=403)
    response = await call_next(request)
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Content-Security-Policy'] = "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'"
    return response


@app.get('/', response_class=HTMLResponse)
def home():
    return (triage.ROOT/'review.html').read_text()


@app.post('/api/triage')
def classify(item: Advisory):
    row = item.evidence()
    if item.use_ai and not os.getenv('ANTHROPIC_API_KEY'):
        raise HTTPException(409, 'ClaudeのAPIキーをサーバーで設定してください。')
    return triage.assess([row], triage.claude if item.use_ai else None)


def analyze_post(text, source):
    try:
        return classify(Advisory(summary=text, source=source, use_ai=True))
    except (HTTPException, ValueError):
        return dict(summary=text, source=source, id='分割確認', product='', priority='要確認',
                    status='未分析', reason='複数CVEまたは入力条件を確認してください。',
                    check='本文を案件ごとに分けて再判定', quote='', report='')


@app.get('/api/feed')
def get_feed():
    return feed.snapshot()


@app.post('/api/feed')
def start_feed():
    config = monitor.settings()
    if not config['x'] or not config['ai']:
        raise HTTPException(409, 'XとClaudeのキーを設定し再起動してください。')
    if not feed.start(analyze_post):
        raise HTTPException(409, '処理中です。')
    return {'started': True}


def analyze_cve(row):
    evidence = Advisory(summary=row['summary'], source=row['source'],
                        exploited='yes' if row['kev'] else 'unknown').model_dump(exclude={'use_ai'})
    evidence['id']=row['id']
    return triage.assess([evidence],triage.claude)


@app.get('/api/nvd')
def nvd_status(page: int=0):
    return nvd_feed.snapshot(max(0,page))


@app.post('/api/nvd')
def fetch_nvd():
    if not nvd_feed.start(analyze_cve):
        raise HTTPException(409,'NVD処理中')
    return {'started':True}


if __name__ == '__main__':
    import uvicorn
    uvicorn.run(app, host='127.0.0.1', port=8765, proxy_headers=False)

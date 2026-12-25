import os
import re
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

import triage

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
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
    if item.use_ai and not all(os.getenv(k) for k in ['ANTHROPIC_API_KEY','ANTHROPIC_MODEL']):
        raise HTTPException(409, 'ClaudeのAPIキーとモデルをサーバーで設定してください。')
    return triage.assess([row], triage.claude if item.use_ai else None)


if __name__ == '__main__':
    import uvicorn
    uvicorn.run(app, host='127.0.0.1', port=8765, proxy_headers=False)

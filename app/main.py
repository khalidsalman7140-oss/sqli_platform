import os,json,time,secrets,threading
from collections import OrderedDict,deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from fastapi import FastAPI,HTTPException,Request,Depends
from fastapi.responses import FileResponse,JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel,Field,ConfigDict
from starlette.concurrency import run_in_threadpool
from engine import Detector
from input_formats import extract

ROOT=Path(__file__).resolve().parents[1]
@asynccontextmanager
async def lifespan(app):
    app.state.detector=Detector(ROOT)
    app.state.detector.analyze([('warmup','hello world')])
    yield
app=FastAPI(title='Khaled AI | SQL Injection Detection',version='1.0.0',lifespan=lifespan,description='Locally trained ML inference. Detection only; never executes inputs.')
origins=[x.strip() for x in os.getenv('ALLOWED_ORIGINS','').split(',') if x.strip()]
if origins:app.add_middleware(CORSMiddleware,allow_origins=origins,allow_methods=['POST','GET'],allow_headers=['Content-Type','X-API-Key'],allow_credentials=False)

class BodyLimit:
    def __init__(self,app,limit=65536):self.app=app;self.limit=limit
    async def __call__(self,scope,receive,send):
        if scope['type']!='http':return await self.app(scope,receive,send)
        # Bound streamed/chunked bodies as well as Content-Length.
        chunks=[];size=0
        while True:
            msg=await receive()
            if msg['type']=='http.disconnect':return
            if msg['type']!='http.request':continue
            body=msg.get('body',b'');size+=len(body)
            if size>self.limit:
                return await JSONResponse({'detail':'Request exceeds 64 KiB'},status_code=413)(scope,receive,send)
            chunks.append(body)
            if not msg.get('more_body',False):break
        supplied=False
        async def replay():
            nonlocal supplied
            if not supplied:
                supplied=True;return {'type':'http.request','body':b''.join(chunks),'more_body':False}
            return await receive()
        await self.app(scope,replay,send)
app.add_middleware(BodyLimit)

buckets=OrderedDict();bucket_lock=threading.Lock()
RATE=int(os.getenv('RATE_LIMIT_PER_MINUTE','60'))

def authorize(request:Request):
    key=os.getenv('API_KEY','')
    if key and not secrets.compare_digest(request.headers.get('X-API-Key',''),key):raise HTTPException(401,'Valid X-API-Key required')
    # Trust socket peer only; do NOT trust caller-controlled X-Forwarded-For.
    peer=request.client.host if request.client else 'unknown'
    now=time.monotonic()
    with bucket_lock:
        q=buckets.setdefault(peer,deque());buckets.move_to_end(peer)
        while q and q[0]<now-60:q.popleft()
        if len(q)>=RATE:raise HTTPException(429,'Rate limit reached. Try again later.',headers={'Retry-After':'60'})
        q.append(now)
        while len(buckets)>2048:buckets.popitem(last=False)

@app.middleware('http')
async def security_headers(request,call_next):
    response=await call_next(request)
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Referrer-Policy']='no-referrer'
    response.headers['Permissions-Policy']='camera=(), microphone=(), geolocation=()'
    if request.url.path in ['/','/engineer']:
        response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    if request.url.path.startswith('/api/') or request.url.path=='/health':response.headers['Cache-Control']='no-store'
    return response

class AnalyzeRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    mode:Literal['text','json','http','form']='text'
    content:str=Field(min_length=1,max_length=20000)

@app.post('/api/analyze',dependencies=[Depends(authorize)])
def analyze(payload:AnalyzeRequest,request:Request):
    skipped=[]
    try:fields=extract(payload.mode,payload.content,skipped)
    except ValueError as e:raise HTTPException(422,str(e)) from e
    # Synchronous endpoint runs in FastAPI's thread pool.
    result=request.app.state.detector.analyze(fields)
    result['skipped_fields']=skipped
    result['input_scope']='JSON string values only; typed numeric/boolean/null values are skipped, not declared safe. Plain text/form values remain model inputs.'
    return result

@app.get('/api/model')
def model_info(request:Request):
    return request.app.state.detector.metadata

@app.get('/health')
def health(request:Request):
    d=request.app.state.detector
    return {'status':'ok','model_loaded':True,'model_version':d.version,'model_sha256':d.metadata['model_sha256']}

@app.get('/',include_in_schema=False)
def index():return FileResponse(ROOT/'app/static/index.html')

@app.get('/engineer',include_in_schema=False)
def engineer():return FileResponse(ROOT/'app/static/engineer.html')

app.mount('/static',StaticFiles(directory=ROOT/'app/static'),name='static')

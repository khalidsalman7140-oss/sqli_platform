import json,os,hashlib
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from app.main import app,buckets
from input_formats import extract
from sqli_ml import normalize,fingerprint
from engine import Detector
ROOT=Path(__file__).resolve().parents[1]

@pytest.fixture(scope='module')
def client():
    with TestClient(app) as c:yield c

@pytest.mark.parametrize('source,expected',[
 ('Hello  World','hello world'),('%2527%2520OR%25201%253D1',"' or 1=1"),('＇ ＯＲ １＝１',"' or 1=1"),('&apos; OR 1=1',"' or 1=1"),('C++','c++'),('a\x00b','ab')])
def test_normalize(source,expected):assert normalize(source)==expected

def test_grouping():
 assert fingerprint("id = 'Alice' and x=12")==fingerprint("id='Bob' and x=987")

@pytest.mark.parametrize('mode,content,n',[
 ('text','hello',1),('json','{"q":"test","page":2}',1),('json','["hello",true,null]',1),('json','"hello"',1),('form','q=hello+world&page=1',2),('form','q=1&q=2',2),('http','GET /search?q=hello HTTP/1.1\nHost: localhost\n\n',2),('http','POST /login HTTP/1.1\nContent-Type: application/json\n\n{"username":"test"}',2),('http','POST /login HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nq=test',2)])
def test_extract(mode,content,n):assert len(extract(mode,content))==n

@pytest.mark.parametrize('mode,content',[
 ('text',' '),('json','{bad}'),('json','{}'),('json','[]'),('json','null'),('json','{"a":1,"a":2}'),('json','{"a":NaN}'),('http','bad request'),('http','GET / HTTP/1.1\nBadHeader\n'),('http','GET / HTTP/1.1\nX-A:1\nX-A:2\n'),('form','a='),('json',json.dumps({'a':['x']*65})),('text','a'*20001),('json','['*12+'1'+']'*12)])
def test_extract_rejects_invalid(mode,content):
 with pytest.raises(ValueError):extract(mode,content)

def test_excludes_auth_headers():
 fields=extract('http','GET / HTTP/1.1\nAuthorization: Bearer secret\nCookie: session=secret\n\n')
 assert fields==[('http.path','/')]

def test_json_scalar_scope(client):
 r=client.post('/api/analyze',json={'mode':'json','content':'{"q":"book","page":1,"enabled":true,"value":null}'})
 assert r.status_code==200;d=r.json();assert d['fields_analyzed']==1;assert len(d['skipped_fields'])==3
 assert client.post('/api/analyze',json={'mode':'json','content':'{"page":1}'}).status_code==422
 # A textual numeral still goes to the model; no hard-coded normal shortcut.
 s=client.post('/api/analyze',json={'content':'1'}).json()
 assert s['attack_probability']==client.app.state.detector.analyze([('text','1')])['attack_probability']

def test_form_plus_decoding():assert extract('form','q=a+b')[0][1]=='a b'

def test_health(client):
 r=client.get('/health');assert r.status_code==200;d=r.json();assert d['model_loaded'];assert d['model_version']=='sqli-1.1.0'
 assert d['model_sha256']==hashlib.sha256((ROOT/'artifacts/model.joblib').read_bytes()).hexdigest()

@pytest.mark.parametrize('path',['/','/engineer','/static/app.js','/static/styles.css','/static/engineer-original.jpg','/docs','/openapi.json','/api/model'])
def test_routes(client,path):assert client.get(path).status_code==200

@pytest.mark.parametrize('mode,content',[
 ('text',"' OR 1=1 --"),('json',json.dumps({'q':"' OR 1=1 --",'page':1})),('form','q=%27+OR+1%3D1+--'),('http','GET /search?q=%27+OR+1%3D1+-- HTTP/1.1\nHost: local.test\n\n')])
def test_real_inference_all_formats(client,mode,content):
 r=client.post('/api/analyze',json={'mode':mode,'content':content});assert r.status_code==200;d=r.json();assert d['label']=='SQL Injection';assert d['attack_probability']>=d['threshold'];assert d['model_version']=='sqli-1.1.0';assert len(d['results'])==d['fields_analyzed']

def test_not_static_model(client):
 a=client.post('/api/analyze',json={'content':'wireless headphones'}).json();b=client.post('/api/analyze',json={'content':"' OR 1=1 --"}).json()
 assert a['label']=='Normal';assert b['label']=='SQL Injection';assert a['attack_probability']<b['attack_probability']

def test_direct_model_matches_http(client):
 text='book shop search';actual=client.app.state.detector.analyze([('text',text)])
 response=client.post('/api/analyze',json={'content':text}).json()
 assert response['attack_probability']==actual['attack_probability'];assert response['label']==actual['label']

def test_deterministic(client):
 req={'content':"1 UNION SELECT version()--"}
 a=client.post('/api/analyze',json=req).json();b=client.post('/api/analyze',json=req).json();assert a['attack_probability']==b['attack_probability']

def test_arabic_warning(client):
 d=client.post('/api/analyze',json={'content':'مرحبا أريد كتابا'}).json()
 assert 'NON_LATIN_DISTRIBUTION_SHIFT' in d['results'][0]['warnings']

def test_empty_features_warning(client):
 d=client.post('/api/analyze',json={'content':'😀😀😀'}).json();assert 'NO_KNOWN_FEATURES' in d['results'][0]['warnings']

@pytest.mark.parametrize('payload',[{}, {'content':''},{'content':' '},{'mode':'xml','content':'a'},{'mode':'json','content':'{broken}'},{'content':'a'*20001},{'content':'a','extra':'not allowed'}])
def test_api_validation(client,payload):assert client.post('/api/analyze',json=payload).status_code==422

def test_body_limit(client):
 r=client.post('/api/analyze',content=b'a'*65537,headers={'Content-Type':'application/json'});assert r.status_code==413

def test_security_headers(client):
 r=client.get('/');assert r.headers['X-Frame-Options']=='DENY';assert 'Content-Security-Policy' in r.headers;assert r.headers['X-Content-Type-Options']=='nosniff'

def test_no_payload_echo(client):
 content='private-value-unique-193732';r=client.post('/api/analyze',json={'content':content});assert content not in r.text

def test_api_key(client,monkeypatch):
 monkeypatch.setenv('API_KEY','unit-test-key')
 assert client.post('/api/analyze',json={'content':'hello'}).status_code==401
 assert client.post('/api/analyze',json={'content':'hello'},headers={'X-API-Key':'wrong'}).status_code==401
 assert client.post('/api/analyze',json={'content':'hello'},headers={'X-API-Key':'unit-test-key'}).status_code==200

def test_rate_limit(client):
 from app import main
 with main.bucket_lock:main.buckets.clear()
 old=main.RATE;main.RATE=2
 try:
  for _ in range(2):assert client.post('/api/analyze',json={'content':'hello'}).status_code==200
  r=client.post('/api/analyze',json={'content':'hello'});assert r.status_code==429;assert r.headers['Retry-After']=='60'
 finally:
  main.RATE=old
  with main.bucket_lock:main.buckets.clear()

def test_artifact_tamper_detection(tmp_path):
 import shutil
 (tmp_path/'artifacts').mkdir();shutil.copy(ROOT/'artifacts/metadata.json',tmp_path/'artifacts/metadata.json');(tmp_path/'artifacts/model.joblib').write_bytes(b'not the model')
 with pytest.raises(RuntimeError,match='integrity'):Detector(tmp_path)

def test_dataset_separation():
 import pandas as pd
 p=pd.read_csv(ROOT/'data/training_clean.csv.gz');d=pd.read_csv(ROOT/'data/external_superviz_sample.csv.gz');c=pd.read_csv(ROOT/'data/external_confirmation.csv.gz')
 for a,b in [('train','validation'),('train','test'),('validation','test')]:
  for key in ['normalized','group']:assert not set(p[p.split==a][key])&set(p[p.split==b][key])
 for other in [p,d]:
  for key in ['normalized','group']:assert not set(c[key])&set(other[key])

def test_metric_recalculation():
 import pandas as pd
 from train import metrics
 m=json.loads((ROOT/'artifacts/metadata.json').read_text());d=pd.read_csv(ROOT/'reports/confirmation_predictions.csv.gz');actual=metrics(d.label,d.attack_probability,m['threshold'])
 for key in ['accuracy','precision','recall','f1','false_positive_rate','tn','fp','fn','tp']:assert actual[key]==pytest.approx(m['external_test'][key])

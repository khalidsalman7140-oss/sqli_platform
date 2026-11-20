"""External process -> real detector HTTP API. No SQL execution."""
import argparse,json,os,requests
p=argparse.ArgumentParser();p.add_argument('--url',default='http://127.0.0.1:8000');p.add_argument('--text',default='wireless headphones');p.add_argument('--mode',choices=['text','json','form','http'],default='text');a=p.parse_args()
headers={}
if os.getenv('API_KEY'):headers['X-API-Key']=os.environ['API_KEY']
r=requests.post(a.url.rstrip('/')+'/api/analyze',json={'mode':a.mode,'content':a.text},headers=headers,timeout=90);r.raise_for_status();print(json.dumps(r.json(),ensure_ascii=False,indent=2))

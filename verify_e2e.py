"""Local real-process HTTP/browser/restart verification. Requires dev dependencies + Chromium."""
import os,sys,json,time,subprocess,statistics
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import requests,psutil
from playwright.sync_api import sync_playwright,expect
R=Path(__file__).resolve().parent;URL='http://127.0.0.1:8010';OUT=R/'reports';SHOTS=OUT/'screenshots';SHOTS.mkdir(exist_ok=True)
results=[]
def record(name,**kw):results.append({'test':name,'passed':True,**kw})
def start():
 env=dict(os.environ,OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',RATE_LIMIT_PER_MINUTE='120');env.pop('API_KEY',None)
 log=open(OUT/'verification_server.log','a');begin=time.perf_counter()
 p=subprocess.Popen([sys.executable,'-m','uvicorn','app.main:app','--host','127.0.0.1','--port','8010','--workers','1','--no-proxy-headers'],cwd=R,env=env,stdout=log,stderr=log)
 for _ in range(200):
  if p.poll() is not None:raise RuntimeError('Server failed; inspect verification_server.log')
  try:
   h=requests.get(URL+'/health',timeout=1)
   if h.ok:return p,log,h.json(),(time.perf_counter()-begin)*1000
  except requests.RequestException:pass
  time.sleep(.1)
 raise RuntimeError('Startup timeout')
def stop(p,log):
 p.terminate()
 try:p.wait(timeout=10)
 except subprocess.TimeoutExpired:p.kill();p.wait()
 log.close()
def analyze(content,mode='text'):
 r=requests.post(URL+'/api/analyze',json={'mode':mode,'content':content},timeout=20);r.raise_for_status();return r.json()

def main():
 process,log,h,cold=start()
 try:
  assert h['model_version']=='sqli-1.1.0';record('cold startup',ms=cold,model=h)
  a=analyze('wireless headphones');b=analyze("' OR '1'='1' --");assert a['label']=='Normal' and b['label']=='SQL Injection';record('real HTTP normal/attack',normal_score=a['attack_probability'],attack_score=b['attack_probability'])
  # An entirely different Python process calls the service over HTTP.
  r=subprocess.run([sys.executable,'examples/client.py','--url',URL,'--text',"' OR '1'='1' --"],cwd=R,capture_output=True,text=True,check=True)
  external=json.loads(r.stdout);assert external['attack_probability']==b['attack_probability'];(OUT/'external_client_result.json').write_text(r.stdout,encoding='utf-8');record('external Python process API integration')
  safe=subprocess.run([sys.executable,'examples/parameterized_queries.py'],cwd=R,capture_output=True,text=True,check=True);record('parameterized query prevention demo',output=safe.stdout.strip())
  with sync_playwright() as p:
   browser=p.chromium.launch(headless=True,args=['--no-sandbox']);page=browser.new_page(viewport={'width':1440,'height':1000},device_scale_factor=1)
   errors=[];page.on('pageerror',lambda e:errors.append(str(e)));page.goto(URL,wait_until='networkidle')
   expect(page.locator('#hero-version')).to_have_text('sqli-1.1.0');expect(page.locator('#external-metrics')).to_contain_text('92.85%')
   page.locator('#example-attack').click();page.locator('#analyze').click();expect(page.locator('#decision')).to_contain_text('SQL Injection');record('browser text inference Arabic')
   with page.expect_download() as download_info:page.locator('#download-result').click()
   downloaded=download_info.value;downloaded.save_as(OUT/'browser_downloaded_analysis.json');record('browser JSON download')
   page.screenshot(path=str(SHOTS/'desktop_ar.png'),full_page=True)
   page.locator('#language').click();expect(page.locator('html')).to_have_attribute('lang','en');expect(page.locator('#decision')).to_have_text('Possible SQL Injection');record('English switch preserves result')
   page.locator('[data-mode=json]').click();page.locator('#payload').fill('{"q":"wireless headphones","page":1}');page.locator('#analyze').click();expect(page.locator('#decision')).to_have_text('Normal input');expect(page.locator('#field-count')).to_have_text('1');expect(page.locator('#field-results')).to_contain_text('Skipped non-text JSON');record('browser JSON string-value mode with explicit skipped numeric field')
   page.locator('#payload').fill('{broken');page.locator('#analyze').click();expect(page.locator('#error')).to_be_visible();record('browser handles validation failure')
   page.locator('[data-mode=form]').click();page.locator('#example-attack').click();page.locator('#analyze').click();expect(page.locator('#decision')).to_have_text('Possible SQL Injection');record('browser form mode')
   page.locator('[data-mode=http]').click();page.locator('#example-attack').click();page.locator('#analyze').click();expect(page.locator('#decision')).to_have_text('Possible SQL Injection');record('browser raw HTTP mode')
   # XSS must remain inert even when used as a field name.
   page.locator('[data-mode=json]').click();page.locator('#payload').fill(json.dumps({'<img src=x onerror="window.sqliPwned=1">':"' OR 1=1 --"}));page.locator('#analyze').click();expect(page.locator('#decision')).to_have_text('Possible SQL Injection');assert page.evaluate('window.sqliPwned || 0')==0;assert page.locator('#field-results img').count()==0;record('browser XSS-safe field rendering')
   page.screenshot(path=str(SHOTS/'desktop_en.png'),full_page=True)
   page.goto(URL+'/engineer',wait_until='networkidle');expect(page.locator('h1')).to_contain_text('Khaled');assert page.locator('.portrait img').evaluate('(e)=>e.complete && e.naturalWidth>0');page.screenshot(path=str(SHOTS/'engineer_en.png'),full_page=True);record('engineer profile original local image')
   mobile=browser.new_page(viewport={'width':390,'height':844},device_scale_factor=1,is_mobile=True,has_touch=True)
   mobile.on('pageerror',lambda e:errors.append(str(e)));mobile.goto(URL,wait_until='networkidle');assert mobile.evaluate('document.documentElement.scrollWidth <= window.innerWidth'), 'Mobile horizontal overflow'
   mobile.locator('#example-attack').click();mobile.locator('#analyze').click();expect(mobile.locator('#decision')).to_contain_text('SQL Injection');mobile.screenshot(path=str(SHOTS/'mobile_ar.png'),full_page=True);record('mobile 390px responsive inference')
   mobile.goto(URL+'/engineer',wait_until='networkidle');assert mobile.evaluate('document.documentElement.scrollWidth <= window.innerWidth');record('mobile profile layout')
   assert not errors,errors;record('no browser JavaScript runtime errors',errors=errors);browser.close()
  # Small bounded concurrent load, not a production capacity benchmark.
  begin=time.perf_counter()
  with ThreadPoolExecutor(max_workers=5) as pool:data=list(pool.map(lambda i:analyze('book search '+str(i)),range(20)))
  assert all(d['model_version']=='sqli-1.1.0' for d in data);record('20 real requests / 5 clients',elapsed_ms=(time.perf_counter()-begin)*1000)
  memory=psutil.Process(process.pid).memory_info().rss/(1024**2);record('measured local API resident memory',rss_mb=memory,note='Local Linux, one worker, not a Render measurement or guarantee.')
  old_score=b['attack_probability'];old_hash=h['model_sha256']
 finally:stop(process,log)
 process,log,h2,cold2=start()
 try:
  new=analyze("' OR '1'='1' --");assert new['attack_probability']==old_score;assert h2['model_sha256']==old_hash;record('real process restart loads same bundled model',restart_ms=cold2,score_identical=True,hash_identical=True)
 finally:stop(process,log)
 summary={'passed':len(results),'failed':0,'scope':'Local Linux / Python 3.12.3 / real Uvicorn + Chromium. Render and Google Colab were NOT remotely deployed or account-tested.','tests':results}
 (OUT/'verification.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(summary,ensure_ascii=False,indent=2))
if __name__=='__main__':main()

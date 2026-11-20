"""Owned local Linux integration: real TLS central, model proxy, website, nginx, Apache and browser.
Run from repository root: python tests/integration_run.py. Dependencies: requirements-integration,
Chromium via playwright install, openssl, nginx and apache2. Never targets third-party sites.
"""
from pathlib import Path
import sys,os,subprocess,time,json,secrets,sqlite3,hashlib,traceback,shutil,ssl
from datetime import datetime,timezone
import requests
R=Path(__file__).resolve().parents[1];sys.path.insert(0,str(R));os.chdir(R)
OUT=R/'reports/integration';OUT.mkdir(parents=True,exist_ok=True)
RUN=R/'runtime/integration';RUN.mkdir(parents=True,exist_ok=True)
# A fresh run never deletes any user production database.
for f in RUN.glob('*'):
    if f.is_file():f.unlink()
ENV={**os.environ,'OPENBLAS_NUM_THREADS':'1','OMP_NUM_THREADS':'1','MKL_NUM_THREADS':'1','PYTHONPATH':str(R)}
PASSWORD=secrets.token_urlsafe(24);DEMO_PASSWORD=secrets.token_urlsafe(20)
BASE='https://127.0.0.1:18080';DIRECT='http://127.0.0.1:18100';NG='http://127.0.0.1:18081';AP='http://127.0.0.1:18082';UN='http://127.0.0.1:18101'
CA=RUN/'test-cert.pem';KEY=RUN/'test-key.pem'
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(KEY),'-out',str(CA),'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
os.chmod(KEY,0o600)
processes={};files=[];checks=[];observations=[];csrf='';token='';site_id=''
client=requests.Session();client.trust_env=False;client.verify=str(CA)

def check(name,condition,detail=''):
    checks.append({'name':name,'passed':bool(condition),'detail':detail})
    print(('PASS ' if condition else 'FAIL ')+name,flush=True)
    if not condition:raise AssertionError(name+': '+detail)

def spawn(name,cmd,extra=None):
    f=open(RUN/(name+'.log'),'ab');files.append(f)
    p=subprocess.Popen(cmd,cwd=R,env={**ENV,**(extra or {})},stdout=f,stderr=f,start_new_session=True);processes[name]=p;return p

def stop(name):
    p=processes.pop(name,None)
    if p and p.poll() is None:
        p.terminate()
        try:p.wait(timeout=8)
        except subprocess.TimeoutExpired:p.kill();p.wait()

def wait_url(url,seconds=25,session=None):
    end=time.time()+seconds
    while time.time()<end:
        try:
            resp=(session or client).get(url,timeout=2)
            if resp.status_code<500:return resp
        except requests.RequestException:pass
        time.sleep(.2)
    raise RuntimeError('Service startup timeout: '+url)

def central():
    spawn('central',[sys.executable,'-m','uvicorn','monitor.central:app','--host','127.0.0.1','--port','18080','--no-access-log','--no-proxy-headers','--ssl-keyfile',str(KEY),'--ssl-certfile',str(CA)],{'ADMIN_PASSWORD':PASSWORD,'ADMIN_USER':'khaled','CENTRAL_DB':str(RUN/'central.db'),'COOKIE_SECURE':'true'})
    wait_url(BASE+'/health')

def agent(name='agent',port=18100,trusted='127.0.0.1/32'):
    spawn(name,[sys.executable,'-m','uvicorn','monitor.agent:app','--host','127.0.0.1','--port',str(port),'--no-access-log','--no-proxy-headers'],{'CENTRAL_URL':BASE,'CENTRAL_CA_FILE':str(CA),'AGENT_TOKEN':token,'AGENT_DB':str(RUN/(name+'.db')),'UPSTREAM_URL':'http://127.0.0.1:19000','TRUSTED_PROXY_CIDRS':trusted,'HEARTBEAT_SECONDS':'1'})
    wait_url('http://127.0.0.1:'+str(port)+'/')

def req(method,path,body=None):return client.request(method,BASE+path,json=body,headers={'X-CSRF-Token':csrf},timeout=8)
def alerts():return req('GET','/api/alerts?limit=500').json()
def wait_count(n,timeout=30):
    end=time.time()+timeout
    while time.time()<end:
        rows=alerts()
        if isinstance(rows,list) and len(rows)>=n:return rows
        time.sleep(.2)
    raise AssertionError('Alert delivery timeout: expected '+str(n))

def query_attack(url,payload="' OR 1=1 --",headers=None):return client.get(url+'/search',params={'q':payload},headers=headers or {},timeout=10)

def raw_forward(url,ip):
    with requests.Session() as s:
        s.trust_env=False
        from requests.adapters import HTTPAdapter
        class Bound(HTTPAdapter):
            def init_poolmanager(self,*a,**kw):kw['source_address']=(ip,0);return super().init_poolmanager(*a,**kw)
        s.mount('http://',Bound());return s.get(url+'/search',params={'q':"' OR 1=1 --"},headers={'X-Forwarded-For':'203.0.113.250','Forwarded':'for=203.0.113.250'},timeout=10)

error=None
try:
    central()
    check('Central startup: real HTTPS with verified certificate',req('GET','/health').json()['status']=='ok')
    check('Unauthenticated dashboard data rejected',req('GET','/api/alerts').status_code==401)
    login=req('POST','/api/login',{'username':'khaled','password':PASSWORD})
    check('Owner login creates HttpOnly Secure SameSite session',login.status_code==200 and all(x in login.headers.get('Set-Cookie','') for x in ['HttpOnly','Secure','SameSite=strict']))
    csrf=login.json()['csrf']
    check('No seeded alerts',alerts()==[])
    no_csrf=client.post(BASE+'/api/sites',json={'name':'forbidden'},timeout=8)
    check('CSRF write without token rejected',no_csrf.status_code==403)
    d=req('POST','/api/sites',{'name':'Khaled Local Website'}).json();token=d['token'];site_id=d['id']
    check('Per-site token provisioned once and not listed','token' not in json.dumps(req('GET','/api/sites').json()))
    check('Invalid agent bearer rejected',client.post(BASE+'/api/agent/alerts',json={},headers={'Authorization':'Bearer invalid'},timeout=8).status_code==401)
    spawn('demo',[sys.executable,'-m','uvicorn','monitor.demo:app','--host','127.0.0.1','--port','19000','--no-access-log','--no-proxy-headers'],{'DEMO_PASSWORD':DEMO_PASSWORD,'DEMO_DB':str(RUN/'demo.db')});wait_url('http://127.0.0.1:19000/')
    agent();agent('untrusted',18101,'')
    check('Real website login succeeds through gateway',client.post(DIRECT+'/login',data={'username':'khaled','password':DEMO_PASSWORD},timeout=10).json()['ok'])
    check('Ordinary search actually analyzed',client.get(DIRECT+'/search',params={'q':'wireless headphones'},timeout=10).headers.get('X-Khaled-Inspection')=='analyzed')
    time.sleep(2);check('Normal login and search produce no alerts',alerts()==[])
    # Owned Nginx and Apache instances, independent of system services.
    ng=RUN/'nginx.conf';ng.write_text(f'''pid {RUN}/nginx.pid;
error_log {RUN}/nginx-error.log error;
events {{ worker_connections 128; }}
http {{ access_log off; client_body_temp_path {RUN}/nginx-body; proxy_temp_path {RUN}/nginx-proxy; fastcgi_temp_path {RUN}/nginx-fastcgi; uwsgi_temp_path {RUN}/nginx-uwsgi; scgi_temp_path {RUN}/nginx-scgi; server {{ listen 127.0.0.1:18081; server_name localhost;
location / {{ proxy_pass {DIRECT}; proxy_http_version 1.1; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $remote_addr; proxy_set_header Forwarded ""; proxy_set_header Connection ""; }} }} }}
''')
    subprocess.run(['nginx','-t','-c',str(ng)],check=True)
    spawn('nginx',['nginx','-c',str(ng),'-g','daemon off;']);wait_url(NG+'/')
    apache=shutil.which('apache2') or shutil.which('httpd')
    module=Path('/usr/lib/apache2/modules')
    ac=RUN/'apache.conf';ac.write_text(f'''ServerRoot "{RUN}"
PidFile "{RUN}/apache.pid"
Listen 127.0.0.1:18082
ServerName localhost
LoadModule mpm_event_module {module}/mod_mpm_event.so
LoadModule authz_core_module {module}/mod_authz_core.so
LoadModule proxy_module {module}/mod_proxy.so
LoadModule proxy_http_module {module}/mod_proxy_http.so
LoadModule headers_module {module}/mod_headers.so
User www-data
Group www-data
ErrorLog "{RUN}/apache-error.log"
LogLevel error
ProxyRequests Off
ProxyPreserveHost On
ProxyAddHeaders Off
RequestHeader unset Forwarded
RequestHeader set X-Forwarded-For "expr=%{{REMOTE_ADDR}}"
ProxyPass / {DIRECT}/
ProxyPassReverse / {DIRECT}/
''')
    subprocess.run([apache,'-t','-f',str(ac)],check=True)
    spawn('apache',[apache,'-f',str(ac),'-DFOREGROUND']);wait_url(AP+'/')
    n=0
    for title,url in [('Direct',DIRECT),('Nginx',NG),('Apache',AP)]:
        good=client.post(url+'/login',data={'username':'khaled','password':DEMO_PASSWORD},timeout=10)
        check(title+': real form login normal',good.status_code==200 and good.json()['ok'])
        bad=client.post(url+'/login',data={'username':"' OR 1=1 --",'password':'private-password-sentinel-219'},headers={'Cookie':'private-cookie-sentinel-219','Authorization':'Bearer private-auth-sentinel-219'},timeout=10)
        check(title+': injected login reaches parameterized backend but fails login',bad.status_code==401 and bad.headers.get('X-Khaled-Inspection')=='analyzed')
        n+=1;wait_count(n)
        attack=query_attack(url,'1 UNION SELECT version()--');n+=1;rows=wait_count(n)
        check(title+': UNION real HTTP classified by ML and delivered over TLS',attack.status_code==200 and rows[0]['score']>=rows[0]['threshold'])
        observations.append({'transport':title,'alerts':2,'source_ip':rows[0]['source_ip'],'model_version':rows[0]['model_version'],'score':rows[0]['score']})
    # Known real source 127.0.0.2; malicious supplied headers must not win.
    for title,url in [('Nginx',NG),('Apache',AP),('DirectUntrusted',UN)]:
        rr=raw_forward(url,'127.0.0.2');n+=1;rows=wait_count(n)
        check(title+': socket source wins spoofed XFF and Forwarded',rr.status_code==200 and rows[0]['source_ip']=='127.0.0.2')
    j=client.post(DIRECT+'/login',json={'username':"1 AND SLEEP(5)--",'password':'private-password-sentinel-219'},timeout=10);n+=1;rows=wait_count(n)
    check('JSON input model inference and alert field source',j.status_code==401 and rows[0]['field']=='json')
    # Double-encoding remains handled by the original normalization, no inference rules.
    query_attack(DIRECT,'%2527%2520OR%25201%253D1%2520--');n+=1;wait_count(n);check('Encoded SQLi detected with unchanged normalizer',len(alerts())==n)
    private=client.get(DIRECT+'/customer/private-person-219',params={'q':"' OR 1=1 --"},timeout=10);n+=1;rows=wait_count(n)
    check('Unregistered path masked before leaving site',rows[0]['endpoint']=='/{unregistered}')
    check('API does not include raw secrets or personal path',not any(s in json.dumps(rows) for s in ['private-password-sentinel-219','private-cookie-sentinel-219','private-auth-sentinel-219','private-person-219']))
    check('All event inputs withheld at source',all(r['redacted_input']=='[REDACTED: input values withheld at source]' for r in rows))
    # Idempotent replay uses a real event, not a fabricated detection.
    first=rows[0].copy()
    for k in ['status','received_at','site_id']:first.pop(k,None)
    head={'Authorization':'Bearer '+token}
    replay=client.post(BASE+'/api/agent/alerts',json=first,headers=head,timeout=8)
    check('Idempotent API delivery does not duplicate alerts',replay.status_code==200 and replay.json()['duplicate'] and len(alerts())==n)
    forged=dict(first,site_id='another-site');denied=client.post(BASE+'/api/agent/alerts',json=forged,headers=head,timeout=8)
    check('Agent cannot override authenticated site identity',denied.status_code==422)
    outside=requests.get(BASE+'/api/alerts',headers=head,verify=str(CA),timeout=8)
    check('Agent-only credential rejected by owner endpoint',outside.status_code==401)
    malformed=client.post(DIRECT+'/login',data='{"username":',headers={'Content-Type':'application/json'},timeout=8)
    check('Malformed JSON forwarded without false detection',malformed.status_code==400 and malformed.headers['X-Khaled-Inspection']=='unparseable-skipped')
    large=client.post(DIRECT+'/upload',data=b'x'*100000,timeout=10)
    check('Large body passes unchanged with explicit inspection gap',large.status_code==200 and large.json()['bytes']==100000 and large.headers['X-Khaled-Inspection']=='large-body-skipped')
    def chunked():
        for _ in range(20):yield b'y'*8192
    large=client.post(DIRECT+'/upload',data=chunked(),timeout=10)
    check('Chunked large request streams unchanged',large.status_code==200 and large.json()['bytes']==163840)
    sensitive=query_attack(DIRECT,'wireless headphones',headers={'Cookie':'private-cookie-sentinel-219'})
    raw=client.post(DIRECT+'/login',data={'password':"' OR 1=1 --"},timeout=10)
    check('Sensitive-only inputs excluded, not declared safe',raw.headers['X-Khaled-Inspection']=='no-configured-fields')
    unsupported=client.post(DIRECT+'/upload',files={'file':('a.txt',b'not inspected')},timeout=10)
    check('Multipart passes but is explicitly outside model coverage',unsupported.status_code==200 and unsupported.headers['X-Khaled-Inspection']=='no-configured-fields')
    ws=client.get(DIRECT+'/',headers={'Upgrade':'websocket','Connection':'Upgrade'},timeout=10)
    check('Unsupported WebSocket upgrade explicitly rejected',ws.status_code==426)
    time.sleep(2);check('Unsupported or normal requests create no invented alerts',len(alerts())==n)
    # Real state and actions.
    aid=alerts()[0]['id'];r=req('PATCH','/api/alerts/'+aid,{'status':'investigating'})
    check('Investigation status persisted and audited',r.status_code==200 and alerts()[0]['status']=='investigating' and any(x['action']=='alert_investigating' for x in req('GET','/api/audit').json()))
    req('PATCH','/api/sites/'+site_id,{'enabled':False});time.sleep(2.5)
    paused=query_attack(DIRECT);time.sleep(1)
    check('Dashboard pause actually changes gateway behavior without blocking',paused.status_code==200 and paused.headers['X-Khaled-Inspection']=='paused' and len(alerts())==n)
    stop('agent');agent();paused=query_attack(DIRECT)
    check('Paused configuration survives agent process restart',paused.headers['X-Khaled-Inspection']=='paused')
    req('PATCH','/api/sites/'+site_id,{'enabled':True});time.sleep(2.5)
    check('Dashboard resume restores real inference',query_attack(DIRECT).headers['X-Khaled-Inspection']=='analyzed');n+=1;wait_count(n)
    # Browser verifies live SSE, real rendered data, actions, owner and phone layout.
    from playwright.sync_api import sync_playwright,expect
    with sync_playwright() as p:
        browser=p.chromium.launch(headless=True,args=['--no-sandbox']);context=browser.new_context(ignore_https_errors=True,viewport={'width':1440,'height':1050})
        page=context.new_page();js_errors=[];page.on('pageerror',lambda e:js_errors.append(str(e)))
        page.goto(BASE);page.fill('#password',PASSWORD);page.click('#loginForm button');page.wait_for_selector('#console',state='visible')
        expect(page.locator('#content')).to_contain_text('sql_injection: '+str(n),timeout=12000)
        before=page.evaluate('performance.timeOrigin')
        # Reuse an existing owned detector fixture from this suite.
        query_attack(NG);n+=1;wait_count(n)
        expect(page.locator('#content')).to_contain_text('sql_injection: '+str(n),timeout=12000)
        check('Browser receives true alert update without page reload',page.evaluate('performance.timeOrigin')==before)
        page.screenshot(path=str(OUT/'dashboard-desktop.png'),full_page=True)
        page.get_by_role('button',name='SQL Injection Alerts',exact=True).click()
        expect(page.locator('#content')).to_contain_text('sqli-1.1.0')
        page.locator('#content select').first.select_option('resolved');page.get_by_role('button',name='Save',exact=True).first.click()
        expect(page.locator('#notice')).to_have_text('Review saved.')
        check('Browser action updates API state',any(a['status']=='resolved' for a in alerts()))
        page.get_by_role('button',name='Project Founders & Owners').click()
        expect(page.locator('#content img')).to_be_visible()
        check('Owner original photo loaded',page.locator('#content img').evaluate('(i)=>i.complete&&i.naturalWidth>0'))
        page.screenshot(path=str(OUT/'owner-profile.png'))
        page.set_viewport_size({'width':390,'height':844});page.get_by_role('button',name='Dashboard',exact=True).click()
        expect(page.locator('#content')).to_contain_text('Last 24 hours')
        page.screenshot(path=str(OUT/'dashboard-mobile.png'),full_page=True)
        check('Phone layout has no horizontal page overflow',page.evaluate('document.documentElement.scrollWidth <= window.innerWidth'))
        check('Dashboard browser has no JavaScript errors',not js_errors,str(js_errors))
        check('Assistant retrieves real ML events in Arabic',req('POST','/api/assistant',{'question':'ماذا حدث اليوم؟'}).json()['evidence']['counts']['sql_injection']==n)
        check('Private founder portrait cannot be read without session',requests.get(BASE+'/api/founder-portrait',verify=str(CA),timeout=8).status_code==401)
        browser.close()
    # Central offline: application still serves; outbox survives restart; TLS delivery recovers.
    stop('central');offline=query_attack(DIRECT);check('Central outage does not stop monitored application',offline.status_code==200)
    time.sleep(1)
    with sqlite3.connect(RUN/'agent.db') as c:pending=c.execute('SELECT count(*) FROM outbox').fetchone()[0]
    check('Detection during outage stored in durable local outbox',pending>=1)
    stop('agent');agent();central();n+=1;rows=wait_count(n,timeout=40)
    check('Central and agent restart preserves alerts and drains outbox',len(rows)==n)
    end=time.time()+10
    while time.time()<end:
        with sqlite3.connect(RUN/'agent.db') as c:pending=c.execute('SELECT count(*) FROM outbox').fetchone()[0]
        if pending==0:break
        time.sleep(.2)
    check('Recovered delivery acknowledged and removed from outbox',pending==0)
    stop('demo');unavailable=client.get(DIRECT+'/',timeout=10)
    check('Origin outage returns honest 502',unavailable.status_code==502)
    deadline=time.time()+8
    while time.time()<deadline and not req('GET','/api/operations').json()['counts'].get('origin_failure'):time.sleep(.25)
    check('Actual origin failure stored as operational event',req('GET','/api/operations').json()['counts'].get('origin_failure',0)>0)
    # Rotation revokes an already-used token, cannot silently keep posting.
    old=token;rot=req('POST','/api/sites/'+site_id+'/rotate',{}).json();check('Rotate creates new different token',rot.get('token') and rot['token']!=old)
    revoked=client.post(BASE+'/api/agent/alerts',json=first,headers={'Authorization':'Bearer '+old},timeout=8)
    check('Old agent token revoked immediately',revoked.status_code==401)
    with sqlite3.connect(RUN/'central.db') as c:
        saved=c.execute('SELECT event FROM alerts').fetchall();sessions=c.execute('SELECT hash FROM sessions').fetchall()
    check('Persistent central events never contain test secrets',not any(x in ' '.join(y[0] for y in saved) for x in [DEMO_PASSWORD,PASSWORD,'private-password-sentinel-219','private-cookie-sentinel-219','private-auth-sentinel-219','private-person-219']))
    check('Session tokens not stored in plaintext',all(x[0]!=client.cookies.get('ks_session') for x in sessions))
    export=req('GET','/api/export');check('Report export includes real events',export.status_code==200 and len(export.json()['alerts'])==n)
    (OUT/'sanitized-alert-export.json').write_text(json.dumps({'alerts':export.json()['alerts'],'note':'Only localhost owned test fixtures, no production traffic.'},ensure_ascii=False,indent=2))
    logout=req('POST','/api/logout',{});check('Logout invalidates owner session',logout.status_code==200 and req('GET','/api/me').status_code==401)
except Exception as e:
    error=type(e).__name__+': '+str(e);print(traceback.format_exc(),flush=True)
finally:
    for name in list(processes):stop(name)
    for f in files:f.close()
    result={'run_at_utc':datetime.now(timezone.utc).isoformat(),'platform':sys.platform,'python':sys.version,'passed':sum(x['passed'] for x in checks),'failed':sum(not x['passed'] for x in checks),'completed':error is None,'error':error,'checks':checks,'observations':observations,'model_sha256':hashlib.sha256((R/'artifacts/model.joblib').read_bytes()).hexdigest(),'scope':'Owned loopback Linux HTTP fixtures with real Nginx, Apache, TLS central and Chromium. Not deployed to Render or an external production website.'}
    (OUT/'results.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
    # Preserve service logs only after removing ephemeral generated credentials and paths.
    for f in RUN.glob('*.log'):
        text=f.read_text(errors='replace')
        for s in [PASSWORD,DEMO_PASSWORD,token]:
            if s:text=text.replace(s,'[redacted]')
        (OUT/f.name).write_text(text)
    print(json.dumps({k:result[k] for k in ['passed','failed','completed','error']},ensure_ascii=False),flush=True)
if error:sys.exit(1)

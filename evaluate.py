"""Frozen external evaluation + handcrafted stress set (never train/tune on these)."""
import json,time,hashlib
from pathlib import Path
import numpy as np
import pandas as pd
from engine import Detector
from train import metrics
from sqli_ml import normalize,fingerprint
ROOT=Path(__file__).resolve().parent
STRESS=[
 ('normal-english','hello world',0),('normal-name',"O'Reilly",0),('normal-email','khalidsalman7140@gmail.com',0),('normal-product','wireless headphones',0),('normal-integer','12345',0),('normal-arabic','مرحبا أريد البحث عن كتاب في البرمجة',0),('normal-unicode','東京の天気',0),('normal-sql-education','Please explain SELECT and UNION in SQL',0),('normal-password-demo',"Tr0ub4dor&3!",0),('normal-comment','This is a comment -- not SQL',0),('normal-punctuation',"A+B & C/D",0),('normal-apostrophe',"It's a beautiful day",0),
 ('boolean-quote',"' OR '1'='1' --",1),('boolean-numeric','1 OR 9127=9127 --',1),('union-exfil',"-1 UNION SELECT username,password FROM users--",1),('time-mysql',"1' AND SLEEP(5)--",1),('time-postgres',"1'; SELECT pg_sleep(5)--",1),('time-mssql',"1'; WAITFOR DELAY '0:0:5'--",1),('stacked',"1'; DROP TABLE users;--",1),('encoded',"%27%20OR%20%271%27%3D%271%27--",1),('double-encoded',"%2527%2520OR%25201%253D1--",1),('comments',"1/**/UNION/**/SELECT/**/password/**/FROM/**/users--",1),('mixed-case',"1 uNiOn sElEcT 1,version()--",1),('error-based',"1 AND extractvalue(1,concat(0x7e,database()))",1),('arabic-context',"ابحث عن كتاب ' OR 1=1 --",1),('unicode-normalized',"＇ ＯＲ １＝１－－",1)
]

def main():
 d=Detector();meta=d.metadata
 df=pd.read_csv(ROOT/'data/external_superviz_sample.csv.gz',keep_default_na=False)
 primary=pd.read_csv(ROOT/'data/training_clean.csv.gz',keep_default_na=False)
 assert not set(df.normalized)&set(primary.normalized)
 assert not set(df.group)&set(primary.group)
 p=d.model.predict_proba(df.text)[:,1];external=metrics(df.label,p,d.threshold)
 by={}
 for key,part in df.groupby('attack_technique'):
  if key:
   indices=df.index.get_indexer(part.index);pred=p[indices]>=d.threshold
   by[key]={'n':len(part),'recall':float(pred.mean()),'detected':int(pred.sum())}
 sample_audit=json.loads((ROOT/'reports/external_sampling.json').read_text())
 external.update({'dataset':'Superviz25-SQL','sampling':'Fixed byte-window convenience sample; NOT full dataset or uniform random rows','per_technique':by,'source_label_noise_warning':True,'evaluation_input_column':'user_inputs','overlap_removed_before_inference':sample_audit['overlap_with_any_primary_split_removed']})
 meta['external_test']=external;meta['evaluation_date_utc']='2026-11-18'
 meta['external_dataset_sha256']=hashlib.sha256((ROOT/'data/external_superviz_sample.csv.gz').read_bytes()).hexdigest()
 # Do not use these scores to tune the deployed model.
 rows=[]
 known=set(primary.normalized)
 for name,text,label in STRESS:
  r=d.analyze([(name,text)]);rows.append({'name':name,'text':text,'label':label,'attack_probability':r['attack_probability'],'predicted':int(r['label']=='SQL Injection'),'correct':int(label==int(r['label']=='SQL Injection')),'exact_text_present_in_primary_corpus':normalize(text) in known})
 stress=pd.DataFrame(rows);stress.to_csv(ROOT/'reports/handcrafted_stress_results.csv',index=False)
 novel=stress[~stress.exact_text_present_in_primary_corpus]
 meta['handcrafted_stress']={'warning':'Handwritten diagnostic examples, not a representative independent benchmark. Some classic payloads already occur in primary corpus; flagged per row. Never used for training or model selection.','all':metrics(stress.label,stress.attack_probability,d.threshold),'novel_exact_only':metrics(novel.label,novel.attack_probability,d.threshold),'novel_exact_count':len(novel)}
 df['attack_probability']=p;df['predicted']=(p>=d.threshold).astype(int)
 df.to_csv(ROOT/'reports/external_predictions.csv.gz',index=False,compression='gzip')
 df[df.label!=df.predicted].head(100).to_csv(ROOT/'reports/external_errors_first100.csv',index=False)
 # Memory and runtime are local measurements, not Render guarantees.
 import psutil
 samples=['wireless headphones',"' OR 1=1 --",'hello world']*10
 times=[]
 for s in samples:
  begin=time.perf_counter();d.analyze([('text',s)]);times.append((time.perf_counter()-begin)*1000)
 meta['local_benchmark']={'samples':len(times),'median_ms':float(np.median(times)),'p95_ms':float(np.quantile(times,.95)),'evaluation_process_rss_mb':psutil.Process().memory_info().rss/(1024**2),'note':'Measured in local evaluation process after loading evaluation data; excludes network and cold start. Not a Render measurement.'}
 (ROOT/'artifacts/metadata.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')
 (ROOT/'reports/evaluation.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')
 print('EXTERNAL',json.dumps(external,indent=2));print('STRESS',stress[['name','label','attack_probability','predicted','correct','exact_text_present_in_primary_corpus']].to_string(index=False));print('RUNTIME',meta['local_benchmark'])
if __name__=='__main__':main()

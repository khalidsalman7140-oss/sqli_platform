"""Download bounded byte-window sample of a 1.05GB independent MIT dataset.
Not uniform row sampling; do not claim population-level representativeness.
"""
import csv,io,json,hashlib,random,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import requests
import pandas as pd
from sqli_ml import normalize,fingerprint
ROOT=Path(__file__).resolve().parent
URL='https://zenodo.org/records/17086037/files/dataset.csv?download=1'
SIZE=1053264204
COLS=['full_query','label','user_inputs','attack_stage','tamper_method','attack_status','statement_type','query_template_id','attack_id','attack_technique','split']
# Include end of file to cover benign block. Freeze before looking at predictions.
FRACTIONS=[0,.002,.004,.006,.008,.01,.012,.016,.02,.025,.03,.035,.04,.045,.05,.10,.15,.20,.25,.30,.35,.40,.45,.50,.55,.60,.65,.70,.75,.80,.85,.90,.94,.97,.99,.998]
WINDOW=262144

def fetch(item):
    i,frac=item;start=min(int(frac*SIZE),SIZE-WINDOW);end=min(start+WINDOW-1,SIZE-1)
    for attempt in range(4):
        try:
            r=requests.get(URL,headers={'Range':f'bytes={start}-{end}'},timeout=90)
            if r.status_code!=206:raise RuntimeError(f'Requires byte-range HTTP 206, got {r.status_code}')
            raw=r.content
            if len(raw)>WINDOW+1:raise RuntimeError('Range ignored')
            if not r.headers.get('Content-Range','').startswith(f'bytes {start}-'):raise RuntimeError('Wrong content range')
            # Discard partial first/last physical line; strict reader & field count below.
            text=raw.decode('utf-8',errors='replace')
            if start==0:text=text.split('\n',1)[1]
            else:text=text.split('\n',1)[1] if '\n' in text else ''
            text=text.rsplit('\n',1)[0]+'\n'
            rows=[];bad=0
            reader=csv.reader(io.StringIO(text),strict=True)
            while True:
                try:
                    row=next(reader)
                    if len(row)!=11 or row[1] not in ('0','1'):bad+=1;continue
                    rows.append(dict(zip(COLS,row)))
                except StopIteration:break
                except csv.Error:bad+=1;continue
            return rows,{'window':i,'start':start,'end':end,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'valid_rows':len(rows),'malformed_or_partial_records':bad}
        except Exception:
            if attempt==3:raise
            time.sleep(2*(attempt+1))

def main():
    results=list(ThreadPoolExecutor(max_workers=4).map(fetch,enumerate(FRACTIONS)))
    df=pd.DataFrame([r for rows,_ in results for r in rows]);df.label=df.label.astype(int)
    audit={'url':URL,'record':'https://zenodo.org/records/17086037','license':'MIT','file_size':SIZE,'sampling':'36 fixed 256KiB byte windows, including denser early-file windows to cover attack block; not uniform row sampling; exclude truncated/malformed rows; cap each label at 2000 after deduplication. Schedule fixed before inference.','windows':[a for _,a in results],'parsed_rows':len(df),'parsed_classes':df.label.value_counts().to_dict()}
    df['text']=df.user_inputs.fillna('');df['normalized']=df.text.map(normalize);df['group']=df.text.map(fingerprint)
    audit['empty_inputs']=int((df.normalized=='').sum());df=df[df.normalized!='']
    conflicts=set(df.groupby('normalized').label.nunique().loc[lambda s:s>1].index)
    audit['conflicting_keys']=len(conflicts);audit['conflicting_rows']=int(df.normalized.isin(conflicts).sum());df=df[~df.normalized.isin(conflicts)]
    audit['duplicates_removed']=int(df.duplicated('normalized').sum());df=df.drop_duplicates('normalized')
    train=pd.read_csv(ROOT/'data/training_clean.csv.gz')
    overlap=df.normalized.isin(set(train.normalized))|df.group.isin(set(train.group))
    audit['overlap_with_any_primary_split_removed']=int(overlap.sum());df=df[~overlap]
    # Limit each label to 2000 while retaining all small classes. No tuning on scores.
    df=pd.concat([x.sample(n=min(2000,len(x)),random_state=42) for _,x in df.groupby('label')]).sample(frac=1,random_state=42)
    audit['selected_rows']=len(df);audit['selected_classes']=df.label.value_counts().to_dict();audit['selected_techniques']=df.attack_technique.value_counts().to_dict()
    (ROOT/'data').mkdir(exist_ok=True);df.to_csv(ROOT/'data/external_superviz_sample.csv.gz',index=False,compression='gzip')
    (ROOT/'reports/external_sampling.json').write_text(json.dumps(audit,indent=2),encoding='utf-8')
    print(json.dumps({k:v for k,v in audit.items() if k!='windows'},indent=2),flush=True)
if __name__=='__main__':main()

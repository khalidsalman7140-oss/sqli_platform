"""Frozen confirmatory windows after a diagnostic-driven augmentation experiment.
This is a fresh sample from SAME external dataset, not a new real website.
"""
import json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import pandas as pd
import prepare_external as source
from sqli_ml import normalize,fingerprint
ROOT=Path(__file__).resolve().parent
FRACTIONS=[.001,.003,.005,.007,.009,.011,.013,.017,.021,.023,.027,.029,.031,.033,.037,.039,.041,.043,.047,.049,.075,.125,.175,.225,.275,.325,.375,.425,.475,.525,.575,.625,.675,.725,.775,.825,.875,.925,.955,.985]

def main():
 out=list(ThreadPoolExecutor(max_workers=4).map(source.fetch,enumerate(FRACTIONS)))
 df=pd.DataFrame([row for rows,_ in out for row in rows]);df.label=df.label.astype(int)
 audit={'record':'https://zenodo.org/records/17086037','license':'MIT','sampling':'40 new fixed 256KiB byte windows; not uniform row sampling. Chosen before robust-candidate inference. Excludes normalized/template overlaps with entire primary corpus and earlier external diagnostic sample. Same external source and database schema, NOT a new website.','windows':[x for _,x in out],'parsed_rows':len(df)}
 df['text']=df.user_inputs.fillna('');df['normalized']=df.text.map(normalize);df['group']=df.text.map(fingerprint);df=df[df.normalized!='']
 bad=set(df.groupby('normalized').label.nunique().loc[lambda x:x>1].index);audit['contradictory_keys']=len(bad);df=df[~df.normalized.isin(bad)].drop_duplicates('normalized')
 primary=pd.read_csv(ROOT/'data/training_clean.csv.gz',keep_default_na=False);diagnostic=pd.read_csv(ROOT/'data/external_superviz_sample.csv.gz',keep_default_na=False)
 seen=pd.concat([primary[['normalized','group']],diagnostic[['normalized','group']]])
 overlap=df.normalized.isin(set(seen.normalized))|df.group.isin(set(seen.group));audit['overlap_excluded']=int(overlap.sum());df=df[~overlap]
 df=pd.concat([x.sample(n=min(len(x),2000),random_state=217) for _,x in df.groupby('label')]).sample(frac=1,random_state=217)
 audit['selected_rows']=len(df);audit['selected_classes']=df.label.value_counts().to_dict();audit['techniques']=df.attack_technique.value_counts().to_dict()
 audit['query_template_ids_shared_with_diagnostic']=len(set(df.query_template_id)&set(diagnostic.query_template_id))
 audit['attack_campaign_ids_shared_with_diagnostic']=len((set(df.attack_id)-{''})&(set(diagnostic.attack_id)-{''}))
 df.to_csv(ROOT/'data/external_confirmation.csv.gz',index=False,compression='gzip');(ROOT/'reports/confirmation_sampling.json').write_text(json.dumps(audit,indent=2),encoding='utf-8')
 print(json.dumps({k:v for k,v in audit.items() if k!='windows'},indent=2))
if __name__=='__main__':main()

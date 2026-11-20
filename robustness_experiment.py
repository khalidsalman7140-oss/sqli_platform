"""Post-diagnostic robustness experiment. Never silently overwrite deployed baseline.
Synthetic wrappers use ONLY primary training texts, never external rows.
"""
import json,time
from pathlib import Path
import numpy as np,pandas as pd,joblib
from sklearn.calibration import CalibratedClassifierCV
from sklearn.svm import LinearSVC
from sklearn.pipeline import Pipeline
from train import metrics
ROOT=Path(__file__).resolve().parent

def main():
 df=pd.read_csv(ROOT/'data/training_clean.csv.gz');tr=df[df.split=='train'];va=df[df.split=='validation']
 obj=joblib.load(ROOT/'artifacts/model.joblib');feats=obj['model'].named_steps['features'];meta=json.loads((ROOT/'artifacts/metadata.json').read_text())
 rng=np.random.default_rng(103);normal=tr[tr.label==0].text.tolist();attack=tr[tr.label==1].text.tolist()
 # Deterministic synthetic wrappers: train-only contexts around real training attacks.
 wrapped=[]
 for text in attack:
  a=normal[int(rng.integers(len(normal)))][:160];b=normal[int(rng.integers(len(normal)))][:160]
  wrapped.append(a+' '+text+' '+b)
 texts=tr.text.tolist()+wrapped;y=tr.label.tolist()+[1]*len(wrapped)
 X=feats.transform(texts);V=feats.transform(va.text)
 clf=CalibratedClassifierCV(LinearSVC(C=1,class_weight='balanced',random_state=42),method='sigmoid',cv=3,n_jobs=1)
 begin=time.time();clf.fit(X,y);p=clf.predict_proba(V)[:,1]
 options=[]
 for t in np.arange(.10,.901,.025):
  m=metrics(va.label,p,float(t))
  if m['false_positive_rate']<=.01:options.append((float(t),m))
 threshold,m=max(options,key=lambda z:(z[1]['f1'],z[1]['recall']))
 baseline=next(x for x in meta['candidates'] if x['name']==meta['algorithm'])['validation']
 result={'description':'Post-external-diagnostic experiment: augment each attack in primary training with train-only benign prefixes/suffixes. Original TF-IDF fitted on primary training only. Synthetic wrapper labels inherit attack label.','synthetic_wrappers':len(wrapped),'training_rows_with_augmentation':len(texts),'seconds':time.time()-begin,'threshold':threshold,'validation':m,'baseline_validation':baseline,'validation_f1_improved':m['f1']>baseline['f1'],'external_used_for_fitting':False,'deployment':'Candidate frozen for a separate confirmatory sample. Exposed external diagnostic is development evidence, not an unbiased final benchmark.'}
 # Diagnostic only; explicitly marked exposed external source.
 ext=pd.read_csv(ROOT/'data/external_superviz_sample.csv.gz');pe=clf.predict_proba(feats.transform(ext.text))[:,1]
 result['exposed_external_diagnostic']=metrics(ext.label,pe,threshold)
 joblib.dump({'model':Pipeline([('features',feats),('classifier',clf)]),'threshold':round(threshold,6),'model_version':'sqli-1.1.0'},ROOT/'artifacts/robust_candidate.joblib',compress=3)
 (ROOT/'reports/robustness_experiment.json').write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps(result,indent=2))
if __name__=='__main__':main()

"""Reproducible offline training. Run: python train.py --raw /path/to/raw"""
import argparse, hashlib, json, os, time
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import ComplementNB
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, roc_auc_score, brier_score_loss
from sqli_ml import normalize, fingerprint, PREPROCESS_VERSION
ROOT=Path(__file__).resolve().parent

def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(2**20),b''):h.update(b)
    return h.hexdigest()

def metrics(y,p,t=.5):
    pred=np.asarray(p)>=t
    tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel()
    return dict(n=len(y),normal=int(tn+fp),attack=int(fn+tp),accuracy=float(accuracy_score(y,pred)),precision=float(precision_score(y,pred,zero_division=0)),recall=float(recall_score(y,pred,zero_division=0)),f1=float(f1_score(y,pred,zero_division=0)),false_positive_rate=float(fp/max(1,tn+fp)),roc_auc=float(roc_auc_score(y,p)) if len(set(y))==2 else None,brier=float(brier_score_loss(y,p)),tn=int(tn),fp=int(fp),fn=int(fn),tp=int(tp))

def clean(df):
    df=df.dropna(subset=['text','label']).copy()
    df['label']=pd.to_numeric(df.label,errors='coerce')
    df=df[df.label.isin([0,1])];df['label']=df.label.astype(int)
    df['normalized']=df.text.map(normalize)
    empty=int((df.normalized.str.len()==0).sum());df=df[df.normalized.str.len()>0]
    # Drop ALL contradictory normalized inputs, not just the inconvenient class.
    bad=set(df.groupby('normalized').label.nunique().loc[lambda x:x>1].index)
    conflicts=int(df.normalized.isin(bad).sum());df=df[~df.normalized.isin(bad)]
    dup=int(df.duplicated('normalized').sum());df=df.drop_duplicates('normalized').copy()
    df['group']=df.text.map(fingerprint)
    return df.reset_index(drop=True),dict(empty_rows=empty,conflicting_keys=len(bad),conflicting_rows=conflicts,duplicate_rows=dup)

def fit(raw):
    (ROOT/'artifacts').mkdir(exist_ok=True);(ROOT/'reports').mkdir(exist_ok=True);(ROOT/'data').mkdir(exist_ok=True)
    raw=Path(raw)
    js=json.load(open(raw/'SQLiV3.json'))
    a=pd.DataFrame(js).rename(columns={'pattern':'text'});a['label']=a.type.map({'sqli':1,'normal':0,'benign':0,'valid':0});a['source']='SQLiV3'
    print('V3 labels',a.type.value_counts().to_dict(),flush=True)
    if a.label.isna().any():raise ValueError('Unexpected V3 labels: '+str(a.type.unique()))
    b=pd.read_csv(raw/'sqliv2.csv',encoding='utf-16').rename(columns={'Sentence':'text','Label':'label'});b['source']='SQLiV2'
    audit={'raw_sources':{'SQLiV3':len(a),'SQLiV2':len(b)},'source_hashes':{p.name:sha(p) for p in [raw/'SQLiV3.json',raw/'sqliv2.csv']},'seed':42,'preprocessing':PREPROCESS_VERSION}
    a_clean,_=clean(a);b_clean,_=clean(b)
    audit['normalized_overlap_v2_v3']=len(set(a_clean.normalized)&set(b_clean.normalized))
    df,stats=clean(pd.concat([a[['text','label','source']],b[['text','label','source']]],ignore_index=True));audit.update(stats)
    audit['clean_total']=len(df);audit['classes']=df.label.value_counts().sort_index().to_dict();audit['groups']=df.group.nunique()
    outer=StratifiedGroupKFold(5,shuffle=True,random_state=42)
    pool,test=next(outer.split(df.text,df.label,df.group))
    inner=StratifiedGroupKFold(5,shuffle=True,random_state=43)
    tr,va=next(inner.split(df.iloc[pool].text,df.iloc[pool].label,df.iloc[pool].group))
    tr,va=pool[tr],pool[va]
    idx={'train':tr,'validation':va,'test':test}
    df['split']=''
    for k,ii in idx.items():df.loc[ii,'split']=k
    for ka,kb in [('train','test'),('train','validation'),('validation','test')]:
        assert not set(df.iloc[idx[ka]].normalized)&set(df.iloc[idx[kb]].normalized)
        assert not set(df.iloc[idx[ka]].group)&set(df.iloc[idx[kb]].group)
    audit['split']={k:{'n':len(ii),'normal':int((df.iloc[ii].label==0).sum()),'attack':int(df.iloc[ii].label.sum()),'groups':df.iloc[ii].group.nunique()} for k,ii in idx.items()}
    audit['normalized_and_template_overlap_between_splits']=0
    df.to_csv(ROOT/'data/training_clean.csv.gz',index=False,compression='gzip')
    df[['normalized','group','label','split','source']].assign(sample_sha256=df.normalized.map(lambda x:hashlib.sha256(x.encode()).hexdigest())).drop(columns='normalized').to_csv(ROOT/'reports/split_manifest.csv.gz',index=False,compression='gzip')
    features=FeatureUnion([('char',TfidfVectorizer(preprocessor=normalize,analyzer='char',ngram_range=(2,5),min_df=2,max_features=50000,sublinear_tf=True,dtype=np.float32)),('word',TfidfVectorizer(preprocessor=normalize,token_pattern=r'(?u)\b\w+\b',ngram_range=(1,2),min_df=2,max_features=20000,sublinear_tf=True,dtype=np.float32))])
    started=time.time();X=features.fit_transform(df.iloc[tr].text);V=features.transform(df.iloc[va].text)
    print('Features',X.shape,'seconds',time.time()-started,flush=True)
    candidates={
      'LogisticRegression_C1':LogisticRegression(C=1,max_iter=500,solver='liblinear',class_weight='balanced',random_state=42),
      'LogisticRegression_C4':LogisticRegression(C=4,max_iter=500,solver='liblinear',class_weight='balanced',random_state=42),
      'ComplementNB':ComplementNB(alpha=.3),
      'CalibratedLinearSVC':CalibratedClassifierCV(LinearSVC(C=1,class_weight='balanced',random_state=42),method='sigmoid',cv=3,n_jobs=1)}
    results=[];fitted={}
    for name,clf in candidates.items():
        start=time.time();clf.fit(X,df.iloc[tr].label);p=clf.predict_proba(V)[:,1]
        # Select on validation only. FPR restriction, then recall and F1.
        opts=[]
        for t in np.arange(.10,.901,.025):
            m=metrics(df.iloc[va].label,p,float(t));opts.append((float(t),m))
        feasible=[z for z in opts if z[1]['false_positive_rate']<=.01]
        threshold,m=max(feasible or opts,key=lambda z:(z[1]['f1'],z[1]['recall']))
        result={'name':name,'train_seconds':round(time.time()-start,3),'threshold':round(threshold,6),'validation':m,'validation_at_0_5':metrics(df.iloc[va].label,p)}
        results.append(result);fitted[name]=clf;print(json.dumps(result),flush=True)
    winner=max(results,key=lambda r:(r['validation']['f1'],-r['validation']['false_positive_rate']))
    name=winner['name'];model=Pipeline([('features',features),('classifier',fitted[name])]);threshold=winner['threshold']
    # Untouched test is evaluated ONCE after selecting model and threshold.
    p=model.predict_proba(df.iloc[test].text)[:,1];internal=metrics(df.iloc[test].label,p,threshold)
    metadata={'model_version':'sqli-1.0.0','algorithm':name,'threshold':threshold,'sklearn_version':sklearn.__version__,'features':'TF-IDF character 2–5 grams (50k cap) + word 1–2 grams (20k cap)','feature_count':int(X.shape[1]),'probability_note':'Model-estimated class score, not a calibrated guarantee under distribution shift. SVC uses sigmoid calibration on training only.','selection':'Validation F1; thresholds screened for validation FPR <= 1% when possible; test/external never used for selection.','data_audit':audit,'candidates':results,'internal_test':internal,'external_test':None,'limitations':['Benchmark labels may be noisy; complete SQL and natural inputs are mixed.','Template regex is approximate; no guarantee all semantic near-duplicates removed.','Not an SQL parser, database execution sandbox, WAF or prevention system.','Arabic/novel languages and encoded/adversarial inputs can be out of distribution.','Cross-source evaluation does not establish compatibility with arbitrary real websites.']}
    joblib.dump({'model':model,'threshold':threshold,'model_version':'sqli-1.0.0'},ROOT/'artifacts/model.joblib',compress=3)
    metadata['model_sha256']=sha(ROOT/'artifacts/model.joblib')
    (ROOT/'artifacts/metadata.json').write_text(json.dumps(metadata,ensure_ascii=False,indent=2),encoding='utf-8')
    (ROOT/'reports/training_metrics.json').write_text(json.dumps(metadata,ensure_ascii=False,indent=2),encoding='utf-8')
    errors=df.iloc[test].copy();errors['attack_probability']=p;errors['predicted']=(p>=threshold).astype(int)
    errors[errors.label!=errors.predicted].to_csv(ROOT/'reports/internal_errors.csv',index=False)
    print('WINNER',name,'TEST',internal,flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--raw',default='data/raw');args=parser.parse_args();fit(args.raw)

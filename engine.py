"""Inference independent of the web framework; no network calls, SQL execution or storage."""
import hashlib,json,re,time
from pathlib import Path
import joblib
import numpy as np
from sqli_ml import normalize
ROOT=Path(__file__).resolve().parent

class Detector:
    def __init__(self,root=ROOT):
        self.root=Path(root)
        self.metadata=json.loads((self.root/'artifacts/metadata.json').read_text(encoding='utf-8'))
        path=self.root/'artifacts/model.joblib'
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        if digest!=self.metadata['model_sha256']:raise RuntimeError('Model integrity check failed')
        # joblib is pickle-based. Load ONLY your own trusted bundled artifact.
        obj=joblib.load(path)
        self.model=obj['model'];self.threshold=float(obj['threshold']);self.version=obj['model_version']
        self.features=self.model.named_steps['features'];self.classifier=self.model.named_steps['classifier']
        self.names=self.features.get_feature_names_out()
        self.linear_weights=None
        if hasattr(self.classifier,'coef_'):self.linear_weights=self.classifier.coef_[0]
        elif hasattr(self.classifier,'calibrated_classifiers_'):
            self.linear_weights=np.mean([c.estimator.coef_[0] for c in self.classifier.calibrated_classifiers_],axis=0)

    def analyze(self,fields):
        start=time.perf_counter();texts=[v for _,v in fields]
        if not texts:raise ValueError('No analyzable fields')
        X=self.features.transform(texts);scores=self.classifier.predict_proba(X)[:,1]
        results=[]
        for i,((path,text),p) in enumerate(zip(fields,scores)):
            row=X.getrow(i);norm=normalize(text);warnings=[]
            if row.nnz==0:warnings.append('NO_KNOWN_FEATURES')
            if len(norm)<3:warnings.append('VERY_SHORT_TEXT_UNRELIABLE')
            letters=[c for c in norm if c.isalpha()]
            if letters and sum(ord(c)>127 for c in letters)/len(letters)>.35:warnings.append('NON_LATIN_DISTRIBUTION_SHIFT')
            if len(text)>4000:warnings.append('LONG_INPUT_DISTRIBUTION_SHIFT')
            attack=bool(p>=self.threshold)
            signals={'toward_attack':[],'toward_normal':[]}
            if self.linear_weights is not None and row.nnz:
                vals=row.data*self.linear_weights[row.indices]
                pos=np.argsort(vals)[::-1][:6];neg=np.argsort(vals)[:6]
                for key,order,sgn in [('toward_attack',pos,1),('toward_normal',neg,-1)]:
                    signals[key]=[{'feature':str(self.names[row.indices[j]]),'linear_contribution':round(float(vals[j]),6)} for j in order if vals[j]*sgn>0]
            # These tags are descriptive ONLY. They do not select the class.
            patterns={'union_related':r'\bunion\b','delay_function':r'\b(?:sleep|pg_sleep|benchmark|waitfor)\b','sql_comment':r'--|/\*','boolean_expression':r'\b(?:or|and)\b\s+.{0,30}='}
            tags=[k for k,pattern in patterns.items() if re.search(pattern,norm,re.I)]
            results.append({'field':path,'label':'SQL Injection' if attack else 'Normal','attack_probability':round(float(p),8),'predicted_class_confidence':round(float(p if attack else 1-p),8),'threshold':self.threshold,'recognized_feature_count':int(row.nnz),'warnings':warnings,'feature_signals':signals,'explanation_method':'Mean linear SVM contributions before per-fold sigmoid calibration; not causal or additive probability attribution.','descriptive_tags':tags})
        score=float(max(scores));attack=bool(score>=self.threshold)
        return {'label':'SQL Injection' if attack else 'Normal','attack_probability':round(score,8),'predicted_class_confidence':round(score if attack else 1-score,8),'threshold':self.threshold,'aggregation':'maximum of per-field model scores; not a calibrated request probability','model_version':self.version,'algorithm':self.metadata['algorithm'],'fields_analyzed':len(results),'latency_ms':round((time.perf_counter()-start)*1000,3),'results':results,'warning':'Detection only. A Normal result is not a safety guarantee. Use parameterized queries. Do not submit real passwords, tokens or personal data.'}

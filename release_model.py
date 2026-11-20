"""Promote frozen robustness candidate and evaluate fresh confirmation ONCE.
The initial external set became diagnostic/development evidence; do not call it final.
"""
import json,shutil,hashlib,time
from pathlib import Path
import joblib,numpy as np,pandas as pd
from train import metrics
ROOT=Path(__file__).resolve().parent

def main():
 meta=json.loads((ROOT/'artifacts/metadata.json').read_text())
 if meta['model_version']!='sqli-1.0.0':raise RuntimeError('Start from original baseline (train.py -> evaluate.py)')
 shutil.copy2(ROOT/'artifacts/model.joblib',ROOT/'artifacts/baseline_model.joblib')
 (ROOT/'reports/baseline_metadata.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
 obj=joblib.load(ROOT/'artifacts/robust_candidate.joblib');model=obj['model'];threshold=obj['threshold']
 exp=json.loads((ROOT/'reports/robustness_experiment.json').read_text())
 primary=pd.read_csv(ROOT/'data/training_clean.csv.gz');diagnostic=pd.read_csv(ROOT/'data/external_superviz_sample.csv.gz');confirm=pd.read_csv(ROOT/'data/external_confirmation.csv.gz')
 for other in [primary,diagnostic]:
  assert not set(confirm.normalized)&set(other.normalized)
  assert not set(confirm.group)&set(other.group)
 def score(part):return metrics(part.label,model.predict_proba(part.text)[:,1],threshold)
 internal=score(primary[primary.split=='test']);p=model.predict_proba(confirm.text)[:,1];external=metrics(confirm.label,p,threshold)
 by={}
 for key,part in confirm.groupby('attack_technique'):
  if key:
   idx=confirm.index.get_indexer(part.index);by[str(key)]={'n':len(part),'recall':float((p[idx]>=threshold).mean()),'detected':int((p[idx]>=threshold).sum())}
 external.update({'dataset':'Superviz25-SQL fresh confirmation sample','sampling':'40 fixed new byte windows; not uniform row sampling; same source/schema as diagnostic, with zero normalized/template overlap to primary and diagnostic samples. Campaign or schema-level independence is NOT claimed.','per_technique':by,'evaluation_input_column':'user_inputs','source_label_noise_warning':True})
 confirm['attack_probability']=p;confirm['predicted']=(p>=threshold).astype(int);confirm.to_csv(ROOT/'reports/confirmation_predictions.csv.gz',index=False,compression='gzip')
 confirm[confirm.label!=confirm.predicted].head(100).to_csv(ROOT/'reports/confirmation_errors_first100.csv',index=False)
 meta['development_history']={'baseline_primary_internal':meta['internal_test'],'baseline_external_diagnostic':meta['external_test'],'augmented_external_diagnostic':exp['exposed_external_diagnostic'],'augmented_validation':exp['validation'],'important':'After baseline external failures, augmentation was developed; the original external sample is now development/diagnostic evidence. Fresh confirmation uses the same dataset, not a third source. No external rows used for fitting TF-IDF or classifier.'}
 meta['model_version']='sqli-1.1.0';meta['algorithm']='CalibratedLinearSVC + context augmentation';meta['threshold']=threshold
 meta['selection']='Baseline family selected on primary validation; train-only context augmentation selected after exposed external diagnostic, accepting small primary-validation F1 reduction for improved robustness. Candidate frozen before fresh same-source external confirmation; no further tuning.'
 meta['internal_test']=internal;meta['external_test']=external;meta['augmented_training_rows']=exp['training_rows_with_augmentation'];meta['synthetic_context_wrappers']=exp['synthetic_wrappers']
 meta['candidates'].append({'name':meta['algorithm'],'threshold':threshold,'train_seconds':exp['seconds'],'validation':exp['validation']})
 shutil.copy2(ROOT/'artifacts/robust_candidate.joblib',ROOT/'artifacts/model.joblib');meta['model_sha256']=hashlib.sha256((ROOT/'artifacts/model.joblib').read_bytes()).hexdigest()
 meta['external_dataset_sha256']=hashlib.sha256((ROOT/'data/external_confirmation.csv.gz').read_bytes()).hexdigest()
 meta['limitations'].extend(['Final confirmation is a convenience sample from the same external schema as diagnostic; original data-source independence does not imply independent deployment sites.','Calibration CV is internal to training and not template-grouped; scores are not guaranteed calibrated, especially outside the corpus.','Synthetic training wrappers assume attack intent survives benign prefix/suffix context; these labels are inherited, not verified by database execution.'])
 (ROOT/'artifacts/metadata.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')
 # Stress diagnostics on final artifact, no fitting.
 from evaluate import STRESS
 rows=[]
 for name,text,label in STRESS:
  probability=float(model.predict_proba([text])[0,1]);rows.append({'name':name,'text':text,'label':label,'attack_probability':probability,'predicted':int(probability>=threshold)})
 stress=pd.DataFrame(rows);stress['correct']=(stress.label==stress.predicted).astype(int);stress.to_csv(ROOT/'reports/final_handcrafted_stress.csv',index=False)
 meta['handcrafted_stress']={'warning':'26 manually written diagnostic examples, not a representative benchmark; exposed during development, not final holdout.','all':metrics(stress.label,stress.attack_probability,threshold)}
 (ROOT/'artifacts/metadata.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8');(ROOT/'reports/evaluation.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')
 print('FINAL INTERNAL',json.dumps(internal,indent=2));print('FINAL CONFIRMATION',json.dumps(external,indent=2));print('FINAL STRESS',meta['handcrafted_stress'])
if __name__=='__main__':main()

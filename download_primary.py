"""Fetch the exact primary source snapshots, verify before training."""
from pathlib import Path
import hashlib,requests
SOURCES={
'SQLiV3.json':('https://raw.githubusercontent.com/nidnogg/sqliv5-dataset/main/SQLiV3.json','ef4edc7b0a86e2037bbc79aff4992044327deca90454639c9dfefe8a2af98242'),
'sqliv2.csv':('https://raw.githubusercontent.com/nidnogg/sqliv5-dataset/main/sqliv2.csv','335744e645438127cbf69ba38d4fe96da1959ea0c7ab593a985ad05fbb147820')}
target=Path(__file__).resolve().parent/'data/raw';target.mkdir(parents=True,exist_ok=True)
for name,(url,digest) in SOURCES.items():
    response=requests.get(url,timeout=90);response.raise_for_status();content=response.content
    if hashlib.sha256(content).hexdigest()!=digest:raise RuntimeError('Source changed: '+name+'; inspect it rather than silently training on new data.')
    (target/name).write_bytes(content);print(name,len(content),'verified')

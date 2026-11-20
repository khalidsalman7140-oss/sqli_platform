"""Reproduce baseline -> diagnostic -> robustness -> final confirmation.
Uses bundled raw/selected data. No online download necessary for the full archive.
This overwrites model artifacts: stop the server and back up your project first.
"""
import subprocess,sys,os
from pathlib import Path
root=Path(__file__).resolve().parent;os.chdir(root)
for name in ['train.py','evaluate.py','robustness_experiment.py','release_model.py']:
    subprocess.run([sys.executable,name],check=True)
print('Reproduction complete. Run tests, then restart the API. Historical external confirmation is not a new unseen dataset for you.')

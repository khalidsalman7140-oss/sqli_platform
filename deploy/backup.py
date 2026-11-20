"""Consistent SQLite online backup. Source and destination supplied explicitly."""
import sqlite3,sys,os
from pathlib import Path
if len(sys.argv)!=3:raise SystemExit('python deploy/backup.py SOURCE.db DESTINATION.db')
a,b=map(Path,sys.argv[1:])
if a.resolve()==b.resolve():raise SystemExit('Backup destination must differ')
if b.exists():raise SystemExit('Destination exists; choose a new filename')
with sqlite3.connect(f'file:{a.resolve()}?mode=ro',uri=True) as source,sqlite3.connect(b) as target:source.backup(target)
os.chmod(b,0o600)
print('Backup completed; encrypt and store off-server according to your retention policy.')

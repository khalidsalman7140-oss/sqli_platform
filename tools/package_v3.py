from pathlib import Path
import hashlib
import json
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist"
OUT.mkdir(exist_ok=True)
excluded = {".git", ".venv", ".pytest_cache", "__pycache__", "dist", "runtime"}
files = {
    p.relative_to(ROOT).as_posix(): p.read_bytes()
    for p in ROOT.rglob("*")
    if p.is_file()
    and not (set(p.relative_to(ROOT).parts) & excluded)
    and p.suffix not in {".db", ".pem", ".key", ".pyc", ".env"}
    and not p.name.startswith(".env.")
    or False
}
if (ROOT / ".env.example").exists():
    files[".env.example"] = (ROOT / ".env.example").read_bytes()
files.pop("RELEASE_MANIFEST.json", None)
files["RELEASE_MANIFEST.json"] = json.dumps(
    {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())}, indent=2
).encode()


def ship(name, entries):
    path = OUT / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for k, v in sorted(entries.items()):
            z.writestr(k, v)
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None and z.namelist() == sorted(entries)
    return path


full = {"sqli_platform/" + k: v for k, v in files.items()}
outputs = [ship("Khaled_Sentinel_v3.zip", full)]
central_files = {
    "monitor/__init__.py",
    "monitor/central.py",
    "monitor/common.py",
    "monitor/operations.py",
    "start.sh",
    "render.yaml",
    "requirements-central.txt",
    ".python-version",
    ".gitignore",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "deploy/secrets.env.example",
    "deploy/backup.py",
    "docs/START_AR.md",
    "docs/OPERATIONS.md",
}
agent_files = {
    "monitor/__init__.py",
    "monitor/agent.py",
    "monitor/common.py",
    "artifacts/model.joblib",
    "artifacts/metadata.json",
    "engine.py",
    "sqli_ml.py",
    "requirements.txt",
    "requirements-agent.txt",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "docs/START_AR.md",
    "docs/OPERATIONS.md",
}
outputs.append(
    ship(
        "Sentinel_Central_v3.zip",
        {
            k: v
            for k, v in files.items()
            if k in central_files
            or k.startswith(
                ("monitor/static/", "monitor/private/", "licenses/dependencies/")
            )
        },
    )
)
outputs.append(
    ship(
        "Sentinel_Linux_Agent_v3.zip",
        {
            k: v
            for k, v in full.items()
            if k.split("/", 1)[1] in agent_files
            or k.startswith(("sqli_platform/licenses/",))
            or (
                k.startswith("sqli_platform/deploy/")
                and Path(k).name
                in {
                    "agent.env.example",
                    "install-agent.sh",
                    "khaled-agent.service",
                    "khaled-agent@.service",
                    "nginx-location.conf",
                    "apache-vhost.conf",
                    "start-agent.sh",
                }
            )
        },
    )
)
parts = []
group = {}
size = 0
for k, v in sorted(full.items()):
    estimate = len(zlib.compress(v)) + len(k) * 2 + 160
    if group and size + estimate > 3_800_000:
        parts.append(group)
        group = {}
        size = 0
    group[k] = v
    size += estimate
if group:
    parts.append(group)
restored = {}
for i, part in enumerate(parts, 1):
    path = ship(f"Sentinel_Phone_{i:02d}_of_{len(parts):02d}.zip", part)
    assert path.stat().st_size < 4_000_000
    with zipfile.ZipFile(path) as z:
        restored.update({k: z.read(k) for k in z.namelist()})
    outputs.append(path)
assert restored == full
(OUT / "SHA256SUMS_v3.txt").write_text(
    "".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in outputs
    )
)
for p in outputs:
    print(p.name, p.stat().st_size)

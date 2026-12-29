"""Bounded local filesystem scan. Findings never contain matched content."""
from __future__ import annotations
import fnmatch,json,os,re
from dataclasses import dataclass
from pathlib import Path
DEFAULT_MAX_FILE=1_000_000; DEFAULT_MAX_FILES=10_000
RULES=[
 ("private-key",re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),"Remove and rotate/revoke the key; use a secrets manager."),
 ("aws-access-key-id",re.compile(r"\bAKIA[0-9A-Z]{16}\b"),"Revoke or rotate the exposed access key; use a scoped secret store."),
 ("github-token",re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),"Revoke the token and create a least-privilege replacement."),
 ("generic-api-key-assignment",re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\b\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{16,}"),"Remove the value, rotate it with its issuer, and load it from a protected secret store."),
 ("password-assignment",re.compile(r"(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]"),"Remove the password, change reused instances, and use a password manager."),]
@dataclass(frozen=True)
class Finding:
 path:str; line:int; rule:str; remediation:str

def load_config(path:Path|None):
 if path is None:return {}
 data=json.loads(path.read_text(encoding="utf-8"))
 if not isinstance(data,dict):raise ValueError("config must be a JSON object")
 allowed={"allow_paths","allow_rules","max_file_bytes","max_files"}
 if set(data)-allowed:raise ValueError("unsupported config keys: "+", ".join(sorted(set(data)-allowed)))
 for k in ("allow_paths","allow_rules"):
  if k in data and (not isinstance(data[k],list) or not all(isinstance(x,str) for x in data[k])):raise ValueError(f"{k} must be a list of strings")
 return data

def scan(root:Path,*,config=None,max_file_bytes=DEFAULT_MAX_FILE,max_files=DEFAULT_MAX_FILES):
 config=config or {}; max_file_bytes=min(max_file_bytes,int(config.get("max_file_bytes",max_file_bytes))); max_files=min(max_files,int(config.get("max_files",max_files)))
 if max_file_bytes<1 or max_files<1:raise ValueError("scan limits must be positive")
 root=root.resolve(strict=True)
 if not root.is_dir():raise ValueError("scan root must be a directory")
 findings=[]; visited=0; allow_paths=config.get("allow_paths",[]); allow_rules=set(config.get("allow_rules",[])); excluded={".git",".hg",".svn","node_modules","__pycache__"}
 for current,dirs,files in os.walk(root,followlinks=False):
  dirs[:]=sorted(d for d in dirs if d not in excluded and not (Path(current)/d).is_symlink())
  for name in sorted(files):
   p=Path(current)/name
   if p.is_symlink() or not p.is_file():continue
   rel=p.relative_to(root).as_posix()
   if any(fnmatch.fnmatchcase(rel,pat) for pat in allow_paths):continue
   visited+=1
   if visited>max_files:return findings
   try:
    if p.stat().st_size>max_file_bytes:continue
    with p.open("rb") as f:raw=f.read(max_file_bytes+1)
    if len(raw)>max_file_bytes or b"\0" in raw[:8192]:continue
    text=raw.decode("utf-8",errors="replace")
   except OSError:continue
   parts=Path(rel).parts; redacted=("[dir]/" if len(parts)>1 else "")+parts[-1]
   for line_no,line in enumerate(text.splitlines(),1):
    for rule,pattern,remediation in RULES:
     if rule not in allow_rules and pattern.search(line):findings.append(Finding(redacted,line_no,rule,remediation))
 return findings

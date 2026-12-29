import argparse,json
from pathlib import Path
from .scanner import load_config,scan

def main(argv=None):
 p=argparse.ArgumentParser(description="Find likely credential patterns locally; never print matched values.")
 p.add_argument("directory",type=Path); p.add_argument("--config",type=Path); p.add_argument("--max-file-bytes",type=int,default=1_000_000); p.add_argument("--max-files",type=int,default=10_000)
 a=p.parse_args(argv)
 try: results=scan(a.directory,config=load_config(a.config),max_file_bytes=a.max_file_bytes,max_files=a.max_files)
 except (OSError,ValueError,json.JSONDecodeError) as e:p.error(str(e))
 if not results:print("No matching patterns found (or all candidates were excluded).")
 for f in results:print(f"{f.path}:{f.line}: {f.rule}\n  Remediation: {f.remediation}")
 print(f"\nFindings: {len(results)} (matched secret contents are never displayed)")
 return 1 if results else 0
if __name__=="__main__":raise SystemExit(main())

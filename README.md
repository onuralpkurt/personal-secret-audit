# personal-secret-audit

A bounded local directory scanner for common credential-like patterns. It reads regular files only and never sends data anywhere. Python 3.10+; runtime uses only the standard library.

## Run

```sh
python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m personal_secret_audit.cli fixtures/sample
PYTHONPATH=src python3 -m personal_secret_audit.cli ./project --config audit-config.json
```

Optional JSON configuration supports `allow_paths` (glob patterns relative to scan root), `allow_rules` (rule identifiers), `max_file_bytes` and `max_files`. For example: `{"allow_paths":["docs/**"],"allow_rules":["password-assignment"],"max_file_bytes":500000,"max_files":5000}`. Defaults are 1,000,000 bytes per file and 10,000 files. The scanner skips VCS metadata, dependency/cache directories, symlinks, binary files (NUL-byte check), oversized files, and stops at the file limit. Findings contain only a redacted path (`[dir]/filename`), line, rule and remediation—not matched content. Exit status is 1 when findings exist.

This heuristic audit is not a complete secret detector; it can miss credentials or flag innocuous text. Review findings securely and rotate/revoke confirmed exposures. Keep allowlists narrow and protect local configuration.

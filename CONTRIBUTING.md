# Contributing

Keep runtime dependencies in the Python standard library and preserve offline/local-only behavior. Never print, return, or persist matched secret contents. Add tests using clearly synthetic values only, including exclusions and bounded behavior for any new feature. Review path redaction and symlink handling. Run `python3 -m unittest discover -s tests -v`.

# Security

The scanner is local-only, follows no symlinks, limits file size and count, and omits matched text from output. It skips known VCS/dependency/cache folders and obvious binary content. Files may be read up to the configured per-file bound; scan only directories you are authorized to inspect. Output reveals filenames, and terminal capture/logging may retain findings. Treat reports as sensitive. Pattern checks are incomplete and do not certify absence. Never place real credential values in tests, fixtures, bug reports, or documentation.

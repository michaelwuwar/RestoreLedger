# RestoreLedger 1.0.0

S3 / MinIO 备份恢复逐文件对账台 · Read-only NAS restore reconciliation

Open ui/index.html locally for the synthetic sample. See [setup and CSV format](site/restoreledger/help/index.html) and [privacy](site/restoreledger/privacy/index.html). The app requires no cloud account or network client. A manifest must come from a trusted backup source.

## Build and verify

Run from the project root with Python 3.10 or newer. No pip packages are needed.

    python -B packaging/build.py
    python -B packaging/test_packaging.py
    python -B -m unittest discover -v -s tests
    node tests/ui.test.cjs

The build writes both packages and SHA-256 sidecars to dist, generates ui/sample.js from the backend, and renders the static site. The optional Node test uses built-in modules to simulate DOM and proxy behavior. It is excluded from both packages.

Linux is required for the real descriptor and Unix socket tests. In a disposable Linux guest with a private writable /var/api and /usr/bin/python3, set RESTORELEDGER_ISOLATED=1 for the activation test. It supplies a listening descriptor on fd 3 and invokes the same Python command as the packaged service for both IDs. Keep it disabled on a live NAS.

## Deployment

TOS must supply the dedicated non-root account, the authenticated same-origin proxy, systemd and /usr/bin/python3 with the standard library. The backend checks session cookie presence and the matching CSRF header and cookie. TOS owns session validation. Never expose the socket to untrusted clients.

The allowlist is empty at install. Use an administrator-controlled, stable restore tree without nested mounts. See the help page for the roots.json schema and restart instructions. Scans are serialized, and report generation is in memory. Proxy timeouts can limit large audits. A live directory scan cannot guarantee a point-in-time snapshot.

The installer hooks and archive writer are adapted from CueWeir 1.0.1. See packaging/NOTICE.

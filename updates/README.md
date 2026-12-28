# Optional login updates

Install a verified worker package first. Leave updates off for a fixed version. The scripts use the fork's signed release catalog over HTTPS, check the archive and executable hashes, and replace only the worker at a subsequent login for a newer sequence number. They never update themselves or run instructions from the dashboard. Offline or invalid downloads leave the installed binary in place. The scripts need internet access to GitHub. No administrator access is required.

Use the script for your platform, verified against the versioned release checksum. Do not copy the catalog signing key to a worker.

| Platform | Verify without installing | Enable at next login | Disable |
| --- | --- | --- | --- |
| Windows PowerShell 5.1 | .\worker-update.ps1 -Mode Check | .\worker-update.ps1 -Mode Enable | .\worker-update.ps1 -Mode Disable |
| macOS | ./worker-update.command --check | ./worker-update.command --enable | ./worker-update.command --disable |

If a previously verified update does not work, disable further updates, close the worker, and restore the previous executable in the RoamRun Worker application folder. Windows retains roamrunctl.exe.previous under LOCALAPPDATA and macOS retains roamrunctl.previous under ~/Library/Application Support. Your device records and enrollment are stored separately. An update does not start a pairing.

A release manager signs the ASCII catalog with a dedicated private RSA key, PKCS#1 v1.5 and SHA-256. Each row has a monotonically increasing integer, immutable tag, platform, archive SHA-256 and executable SHA-256. Verify the detached base64 signature against worker.pub before accepting any row. The embedded verification key is pinned in the scripts. Changing this key requires manually installing newly verified scripts.

# RoamRun server

Run **one executable** on a private host reachable from your computers and phones. It includes the coordinator, web dashboard and password login. Docker, an HTTPS reverse proxy and SSO are optional.

[Quick start](#quick-start) · [Remote browser](#remote-browser) · [Worker installers](#worker-installers) · [Network](#vpn-requirements) · [Docker](#optional-docker-compose) · [SSO](#optional-reverse-proxy-and-voidauth)

## Quick start

1. Download the [Linux x64 server bundle](https://github.com/Lukx19/RoamRun/releases) and verify its checksum. Extract into a private folder as an ordinary user. Alternatively, run `cargo build --release --locked` in `server/` and copy `target/release/roamrun-server` and `policy.example.json` into that folder.
2. Copy `policy.example.json` to `policy.json`. Replace the examples with your own aliases and stable VPN addresses. Set `relay.ip` to this host, `relay.interface` to its VPN adapter, `host` to the owning computer, `introducer` to the nearby computer and `device` to the iPhone. Use the phone’s current Wi-Fi IPv4 for `device.lan`. Every VPN address and alias must be unique. For additional computers use the `additional` array.
3. Allow your approved workers and iPhone to reach **TCP 41830** at `relay.ip`. See [VPN requirements](#vpn-requirements).
4. In that folder, create a password once and run the server. Save the contents of `dashboard.secret` in your password manager. You can also supply your own single line of 16–256 printable ASCII characters without spaces.

~~~sh
umask 077
test -e dashboard.secret || openssl rand -hex 32 > dashboard.secret
chmod 600 dashboard.secret
export DASHBOARD_SECRET_FILE="$PWD/dashboard.secret"
./roamrun-server
~~~

5. On the server, open **http://127.0.0.1:38444** and sign in as **admin**. On a headless server, use an existing SSH connection with `ssh -N -L 127.0.0.1:38444:127.0.0.1:38444 user@server` and open that same URL on your computer. Use manual PIN entry with this local URL. For QR on another device use [direct HTTPS](#remote-browser).
6. Follow the [worker guide](../docs/worker.md). Leave the process running. For automatic startup, use your service manager with the same working directory and user. Keep `state/` private and persistent.

## Secrets

Choose **one source per setting**. Use an environment variable supplied by your secret manager, or set its `_FILE` counterpart to the path of a file the server user can read. The server rejects conflicting, empty and unreadable values. Restart after rotation. Never put actual secrets in commands, source control or logs.

| Purpose | Direct environment value | Path to a file |
| --- | --- | --- |
| Admin password or proxy bearer token | `DASHBOARD_SECRET` | `DASHBOARD_SECRET_FILE` |
| HTTPS certificate chain (PEM) | `TLS_CERT` | `TLS_CERT_FILE` |
| HTTPS private key (PEM) | `TLS_KEY` | `TLS_KEY_FILE` |

For file-based deployments protect files with mode `0600`. `AUTH_FILE` remains a legacy alias for `DASHBOARD_SECRET_FILE`. The coordinator generates its own signing identity in its private state directory. Preserve that directory across upgrades.

## Remote browser

For direct access from a phone or another computer, use the built-in TLS listener. The browser needs a secure context for encrypted phone codes. No proxy or SSO is required.

- Place a certificate chain trusted by your browsers in `dashboard.crt` and the matching private PEM key in `dashboard.key`. Limit key access to the server user.
- Point the certificate hostname at `relay.ip`. Allow only dashboard operators to reach TCP **38444** there. Start with the exact browser origin and no trailing slash. Keep the password variable from the quick start.

~~~sh
export TLS_CERT_FILE="$PWD/dashboard.crt"
export TLS_KEY_FILE="$PWD/dashboard.key"
ORIGIN=https://devices.example.internal:38444 ./roamrun-server
~~~
- Open that URL and use the same password. The dashboard binds to the configured private IPv4. Without an HTTPS origin it stays on loopback. Keep the worker network encrypted even when the dashboard uses HTTPS.

## Worker installers

With a bundled `workers/` folder, choose **+ → Set up a new computer** to download a private ZIP. The ZIP includes that computer’s network settings, dashboard address and coordinator public key. It contains no password or enrollment token.

- For source builds, download the verified Windows x64 and both macOS archives plus the trusted SHA256SUMS from the same PIN-capable release. Use Node 22+, tar and unzip to run `node stage-workers.mjs /path/to/verified-release ./workers` from this source directory. Place the resulting folder alongside the executable. This one-time packaging step is optional. Manual invitations still work without it.
- A PIN or QR starts review. Sign in, compare fingerprints, then approve. Codes expire in five minutes or after 15 seconds without a worker heartbeat. Five wrong PINs within five minutes temporarily block lookup.

## VPN requirements

Use an encrypted private network such as ZeroTier, Tailscale or WireGuard. The coordinator authenticates a worker by its assigned IPv4 and signing key. No VPN management API or provider login is required.

- Reserve unique, stable RFC 1918 or shared `100.64.0.0/10` addresses. Routed interfaces including /32 work. IPv6-only networks, public addresses and gateways that mask the source IP are unsupported.
- Allow only approved workers and the iPhone to reach the coordinator on TCP 41830. The owning worker also needs a VPN route to the phone for direct use. Computers initiate outgoing connections. The nearby helper uses Bonjour on the iPhone’s Wi-Fi.
- The dashboard can use a separate private HTTPS network. A QR opens that dashboard, so use manual PIN entry from a connected browser if the scanner cannot reach it.
- For Android over a routed VPN, set the optional top-level policy field `"android_vpn": ["100.90.10.8"]` to the exact allowed phone addresses. Without it, the dashboard classifies the relay’s private /24 or shared /10 as VPN addresses. Keep local Wi-Fi distinct from these ranges. Some phones limit wireless debugging to Wi-Fi.

## Optional Docker Compose

Use this if you prefer containers. Stop any standalone instance first. Compose runs the same executable in two roles. The dashboard talks to the coordinator over a private Unix socket and does not mount its registry.

- In `server/`, create the policy and password as above. Make the password and optional `workers/` directory readable by UID 1000. The worker files mount read-only.
- Set `VPN_IP` in `.env` to `relay.ip` (legacy `ZEROTIER_IP` also works). The dashboard defaults to loopback. For a private HTTPS proxy set `ORIGIN` to the external origin. The split web role expects the proxy to terminate TLS.
- By default Compose mounts the file at `DASHBOARD_SECRET_FILE` (defaults to `./dashboard.secret`) into just the dashboard. For a secret manager that exports `DASHBOARD_SECRET`, unset the file variable and use `docker compose -f compose.yaml -f compose.env.yaml` in place of `docker compose` below (Compose v2.24.4+). This mounts the environment value as a secret file.
- Run the commands below. The example uses its own state volume. Preserve an existing registry if migrating from standalone.

~~~sh
docker compose config -q
docker compose build coordinator
docker compose up -d --no-build --wait
docker compose ps
~~~

The current operator has full control of all enrolled computers’ pairing actions. Only share credentials with an operator you trust. Basic credentials may be cached by a browser. Use a private browser profile on shared machines and close the whole profile when done. To rotate the password replace the file, then recreate just the dashboard with `docker compose up -d --no-build --no-deps --force-recreate --wait dashboard`.

## Optional reverse proxy and VoidAuth

In Basic mode preserve the original Host and Authorization, including the browser’s 401 challenge response. Restrict ingress to your private network. Keep the backend connection private, use TLS for any untrusted hop, rate-limit requests and disable request body and credential logging. You can set `TRUSTED_PROXY` to the exact source IP observed on the backend to require that peer and `X-Forwarded-Proto: https`.

For proxy authentication configure a **separate random bearer token**, at least 32 characters, through the [dashboard secret setting](#secrets) and the proxy’s private secret store. Set `AUTH_MODE=bearer`, `ORIGIN=https://devices.example.internal` and `TRUSTED_PROXY` to the immediate proxy’s fixed socket IP. Use a dedicated private Docker network with only the trusted proxy and dashboard for this mode, remove the dashboard host port and connect the proxy directly. Docker NAT may make different host processes appear to share one address.

- Authenticate and authorize the operator first, for example with VoidAuth through [ForwardAuth](https://doc.traefik.io/traefik/middlewares/http/forwardauth/). Restrict the app to the intended account or group. Apply this to all paths.
- Strip caller-supplied Authorization and identity headers. After successful authorization remove session cookies and inject `Authorization: Bearer <secret>` into only the protected backend request. Keep the token out of public configuration, labels, responses, URLs, frontend code and logs.
- Overwrite X-Forwarded-Proto, preserve Host, Origin and X-RoamRun. The server verifies the real TCP peer and token and rejects Basic in this mode. Forwarded usernames alone grant no access. There is no unauthenticated mode.
- Check that an anonymous request is stopped by the proxy and a forged token fails at the backend. The dashboard sends same-origin JSON POST requests with `X-RoamRun: 1`. The private control socket is an administrative interface. Only the two services should mount it.

## Lifecycle and privacy

The coordinator writes `state/registry.json` (inside `/state` for Docker) atomically. Protect this volume and its backups as credentials. It contains the coordinator signing key, enrolled public keys, device network settings, recent spent job IDs and any unresolved round marker. The registry format is compatible with the earlier private coordinator. A crash with a pending round requires manual review. Invitations and encrypted code offers stay in memory. iPhone offers can be opened once in the initiating tab for up to 60 seconds. Keep this tab visible on a second screen. Android codes are encrypted in the browser for the selected worker. The phone pairing keys remain on that worker.

Upgrade only while idle. Stop dashboard writes and back up the registry privately. For a standalone upgrade, stop the process, replace the executable and workers together and restart in the same folder. Keep the previous files for rollback. For Docker, keep the previous image tagged. Run the new image with the same state and policy. To roll back, set `RR_IMAGE` to the previous tag and run `docker compose up -d --no-build --wait`. Preserve current state when rolling back. Never delete the volume or restore older replay history over active workers. Use a fresh login after changing authentication.

## Verification

Run `cargo test --locked`, `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings` here. The server workflow also builds the container, starts a disposable Compose deployment, checks unauthenticated denial and authenticated status, and exports a Linux x64 image and binary. Verify the Actions artifact digest and the included SHA256SUMS before use.

On Linux with user and network namespaces enabled, Node 22+, iproute2, util-linux, OpenSSL and curl, run the following with absolute paths to a matching server and worker. Set `RR_QR_DECODER` to an absolute path to jsQR 1.4.0 to decode and verify the terminal output as well. The tests use isolated network namespaces, synthetic Bonjour and a fake adb. They check discovery, a one-time encrypted iPhone callback, Android pairing and reconnect, and worker revocation. A physical phone must still accept the advertised overlay address. Android Wireless debugging may listen on Wi-Fi only.

~~~sh
RR_SERVER=/path/to/roamrun-server RR_WORKER=/path/to/roamrunctl bash tests/check.sh
~~~

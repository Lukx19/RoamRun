# RoamRun server

The fork ships one Rust binary with two roles. The dashboard serves its embedded web app and authenticates every request. The coordinator accepts signed worker polls, tracks enrollments and holds pairing traffic for one active round. The services use a private Unix socket. The web service never mounts the worker registry.

~~~mermaid
flowchart LR
  Browser -->|Private HTTPS| Proxy
  Proxy -->|Basic or injected bearer| Web[Dashboard]
  Web -->|Unix socket| Hub[Coordinator]
  Worker -->|Signed polls and pairing| Hub
  Nearby[Nearby Mac or Windows PC] -->|Signed polls and discovery metadata| Hub
  Nearby -. Bonjour on local Wi-Fi .-> Phone[iPhone]
  Phone -->|First introduction only| Hub
  Worker -->|Saved pairing over VPN| Phone
  Worker -->|Wireless debugging| Android
~~~

## VPN requirements

Use an encrypted private network such as ZeroTier, Tailscale or WireGuard. The coordinator authenticates a worker by its assigned IPv4 and signing key. No VPN management API or provider login is required.

- Reserve unique, stable RFC 1918 or shared `100.64.0.0/10` addresses. Routed interfaces including /32 work. IPv6-only networks, public addresses and gateways that mask the source IP are unsupported.
- Allow only approved workers and the iPhone to reach the coordinator on TCP 41830. The owning worker also needs a VPN route to the phone for direct use. Computers initiate outgoing connections. The nearby helper uses Bonjour on the iPhone’s Wi-Fi.
- The dashboard can use a separate private HTTPS network. A QR opens that dashboard, so use manual PIN entry from a connected browser if the scanner cannot reach it.
- For Android over a routed VPN, set the optional top-level policy field `"android_vpn": ["100.90.10.8"]` to the exact allowed phone addresses. Without it, the dashboard classifies the relay’s private /24 or shared /10 as VPN addresses. Keep local Wi-Fi distinct from these ranges. Some phones limit wireless debugging to Wi-Fi.

## Deploy on a Linux host

Start in the server directory with Docker Engine and Compose v2.

1. Copy `policy.example.json` to `policy.json`. Replace every sample address and alias. The relay interface is the host’s VPN interface name. The device LAN field is its current Wi-Fi IPv4. For more computers add objects like `{"name":"laptop","ip":"10.77.0.6"}` to `additional`. Each name and overlay IP must be unique.
2. Set `VPN_IP` (legacy `ZEROTIER_IP`) in `.env` to the exact host VPN IPv4 in `relay.ip`. Keep `ORIGIN=http://127.0.0.1:38444` for local use, or set it to the private HTTPS origin including any nonstandard port and no trailing slash. The default web port is bound to host loopback. Keep the web and worker networks separate.
3. Save a unique password as a single line of 16–256 printable ASCII characters without spaces. Run the following in a fresh directory, or use your own secret manager. The two containers run as UID 1000. File-backed Compose secrets must be readable by that UID. Keep the password in your password manager.

~~~sh
umask 077
cp -n policy.example.json policy.json
test -e dashboard.secret || openssl rand -hex 32 > dashboard.secret
chmod 600 dashboard.secret
# Edit policy.json and .env before starting.
# Optional private installers, run as UID 1000 before Compose
node stage-workers.mjs /path/to/verified-release ./workers
docker compose config -q
docker compose build coordinator
docker compose up -d --no-build --wait
docker compose ps
~~~

For private installers, use Node 22+, tar and unzip. Download the Windows x64 and both macOS archives plus the trusted SHA256SUMS from the same [PIN-capable release](https://github.com/Lukx19/RoamRun/releases). The staging command verifies checksums, requires a common revision and extracts only the expected files to a new directory. Mount that directory read-only at `/workers` in the dashboard. To upgrade, stage a new directory and switch the mount when recreating the dashboard. If omitted, manual invitations remain available.

4. Sign in as `admin` with that password. Use a private HTTPS reverse proxy for remote access. The browser needs a secure context for Web Crypto. Choose **+**, then follow the [worker enrollment guide](../docs/worker.md). Verify the displayed fingerprint locally. A private ZIP contains the selected worker’s VPN configuration, dashboard origin and coordinator public key. It contains no password or enrollment token. A PIN or QR starts review only. Codes expire in five minutes or after 15 seconds without a worker heartbeat. Five incorrect PINs within five minutes temporarily block lookup. Never log request bodies. Workers reconnect at login. [Signed updates](../updates/README.md) are optional.

The current operator has full control of all enrolled computers’ pairing actions. Only share credentials with an operator you trust. Basic credentials may be cached by a browser. Use a private browser profile on shared machines and close the whole profile when done. To rotate the password replace the file, then recreate just the dashboard with `docker compose up -d --no-build --no-deps --force-recreate --wait dashboard`.

## Reverse proxy and VoidAuth

In Basic mode preserve the original Host and Authorization, including the browser’s 401 challenge response. Restrict ingress to your private network. Keep the backend connection private, use TLS for any untrusted hop, rate-limit requests and disable request body and credential logging. You can set `TRUSTED_PROXY` to the exact source IP observed on the backend to require that peer and `X-Forwarded-Proto: https`.

For proxy authentication configure a **separate random bearer token**, at least 32 characters, in the dashboard secret file and the proxy’s private secret store. Set `AUTH_MODE=bearer`, `ORIGIN=https://devices.example.internal` and `TRUSTED_PROXY` to the immediate proxy’s fixed socket IP. Use a dedicated private Docker network with only the trusted proxy and dashboard for this mode, remove the dashboard host port and connect the proxy directly. Docker NAT may make different host processes appear to share one address.

- Authenticate and authorize the operator first, for example with VoidAuth through [ForwardAuth](https://doc.traefik.io/traefik/middlewares/http/forwardauth/). Restrict the app to the intended account or group. Apply this to all paths.
- Strip caller-supplied Authorization and identity headers. After successful authorization remove session cookies and inject `Authorization: Bearer <secret>` into only the protected backend request. Keep the token out of public configuration, labels, responses, URLs, frontend code and logs.
- Overwrite X-Forwarded-Proto, preserve Host, Origin and X-RoamRun. The server verifies the real TCP peer and token and rejects Basic in this mode. Forwarded usernames alone grant no access. There is no unauthenticated mode.
- Check that an anonymous request is stopped by the proxy and a forged token fails at the backend. The dashboard sends same-origin JSON POST requests with `X-RoamRun: 1`. The private control socket is an administrative interface. Only the two services should mount it.

## Lifecycle and privacy

The coordinator writes `/state/registry.json` atomically. Protect this volume and its backups as credentials. It contains the coordinator signing key, enrolled public keys, device network settings, recent spent job IDs and any unresolved round marker. The registry format is compatible with the earlier private coordinator. A crash with a pending round requires manual review. Invitations and encrypted code offers stay in memory. iPhone offers can be opened once in the initiating tab for up to 60 seconds. Keep this tab visible on a second screen. Android codes are encrypted in the browser for the selected worker. The phone pairing keys remain on that worker.

Upgrade only while idle. Stop dashboard writes and back up the registry privately. Keep the previous image tagged. Run the new image with the same state and policy. To roll back, set `RR_IMAGE` to the previous tag and run `docker compose up -d --no-build --wait`. Preserve current state when rolling back. Never delete the volume or restore older replay history over active workers. Use a fresh login after changing authentication.

## Verification

Run `cargo test --locked`, `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings` here. The server workflow also builds the container, starts a disposable Compose deployment, checks unauthenticated denial and authenticated status, and exports a Linux x64 image and binary. Verify the Actions artifact digest and the included SHA256SUMS before use.

On Linux with user and network namespaces enabled, Node 22+, iproute2, util-linux and curl, run the following with absolute paths to a matching server and worker. Set `RR_QR_DECODER` to an absolute path to jsQR 1.4.0 to decode and verify the terminal output as well. The tests use isolated network namespaces, synthetic Bonjour and a fake adb. They check discovery, a one-time encrypted iPhone callback, Android pairing and reconnect, and worker revocation. A physical phone must still accept the advertised overlay address. Android Wireless debugging may listen on Wi-Fi only.

~~~sh
RR_SERVER=/path/to/roamrun-server RR_WORKER=/path/to/roamrunctl bash tests/check.sh
~~~

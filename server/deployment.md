# Deployment options

[Quick start](README.md) · [Secrets](#secrets) · [Direct HTTPS](#direct-https) · [Docker](#docker-compose) · [Proxy](#proxy-and-sso) · [Upgrades](#upgrades)

## Secrets

Set **one value or one file path** per row. Empty values, missing files and conflicting sources stop startup. Use a secret manager or owner-only files with mode `0600`. Restart after rotation.

| Purpose | Environment value | File path |
| --- | --- | --- |
| Admin password or proxy token | `DASHBOARD_SECRET` | `DASHBOARD_SECRET_FILE` |
| HTTPS certificate chain (PEM) | `TLS_CERT` | `TLS_CERT_FILE` |
| HTTPS private key (PEM) | `TLS_KEY` | `TLS_KEY_FILE` |

- A password is one line of 16–256 printable ASCII characters without spaces. The legacy alias for the password file is `AUTH_FILE`.
- Never put secret values in commands, source control or logs. Browsers can cache Basic credentials. Close the whole private profile on a shared device.
- Restrict login to trusted operators. They can initiate pairing on any enrolled worker.

## SSH

Use an existing SSH login to reach a headless server from a laptop.

```sh
ssh -N -L 127.0.0.1:38444:127.0.0.1:38444 user@server
```

Open [the local dashboard](http://127.0.0.1:38444) on the laptop. Enter the PIN manually. A QR for a loopback URL points back to the scanning device.

## Direct HTTPS

Use this for QR enrollment on a phone. Keep the dashboard secret from the [quick start](README.md#quick-start).

1. Point a private hostname at `relay.ip`. Supply a matching certificate chain trusted by your browsers.
2. Allow only your operators to reach TCP **38444** there. Start the server with the exact origin, including the port and no trailing slash.

```sh
export TLS_CERT_FILE="$PWD/dashboard.crt"
export TLS_KEY_FILE="$PWD/dashboard.key"
ORIGIN=https://devices.example.internal:38444 ./roamrun-server
```

3. Open that HTTPS address. Standalone mode binds HTTPS to the configured VPN address. Plain HTTP stays on loopback. A secure browser context is required for encrypted codes.

## Network

| From | To | Purpose |
| --- | --- | --- |
| Workers | Server TCP 41830 | Signed polls and pairing |
| iPhone | Nearby worker, temporary Wi-Fi TCP port | One dashboard pairing |
| Nearby computer | iPhone Wi-Fi | Local Bonjour discovery |
| Owning worker | Phone | Direct connections using device ports |
| Remote browser | Server TCP 38444 | Optional built-in HTTPS |

For Android on routed VPNs, add an exact phone allowlist to the top level of `policy.json`, for example `"android_vpn": ["100.90.10.8"]`. Otherwise the relay’s private /24 or shared /10 is classified as VPN. Some phones only accept Wireless debugging on Wi-Fi.

## Docker Compose

[Example Compose](compose.yaml) runs the executable twice, as `coordinator` and `web`. Only these services should access their private administrative Unix socket. Stop standalone before switching.

1. In `server/`, create the policy and password as in the quick start. Copy the bundle’s `workers/` here. UID 1000 must be able to read the password file and workers.
2. Set `VPN_IP` in `.env` to `relay.ip` (legacy `ZEROTIER_IP` works too). Keep the dashboard on loopback. For a private HTTPS proxy set `ORIGIN` to its external origin.
3. Choose how to supply the secret and start Compose.

| Source | Compose command |
| --- | --- |
| `DASHBOARD_SECRET_FILE` on host, default `./dashboard.secret` | `docker compose` |
| Secret manager exports `DASHBOARD_SECRET` | `docker compose -f compose.yaml -f compose.env.yaml` |

Use the selected command throughout. The [environment override](compose.env.yaml) requires Compose v2.24.4+. Both options mount a secret file only in the dashboard.

```sh
docker compose config -q
docker compose build coordinator
docker compose up -d --no-build --wait
docker compose ps
```

## Proxy and SSO

Use the split web role for external TLS termination. Keep the backend private, rate-limit requests, encrypt untrusted hops and disable credential and body logging.

<details>
<summary>Basic login through an HTTPS proxy</summary>

- Preserve Host, Authorization, Origin, X-RoamRun and the browser’s 401 challenge.
- Set `TRUSTED_PROXY` to the immediate proxy’s fixed socket IP and overwrite `X-Forwarded-Proto` with `https`.

</details>

<details>
<summary>VoidAuth or another SSO provider</summary>

- Restrict every path to authorized operators, for example via [ForwardAuth](https://doc.traefik.io/traefik/middlewares/http/forwardauth/).
- Set `AUTH_MODE=bearer`, `ORIGIN` to the external HTTPS origin and `TRUSTED_PROXY` to the proxy’s fixed IP.
- Put only the proxy and dashboard on a dedicated backend network. Remove the dashboard host port. NAT can mask the true sender.
- Share a distinct random token of at least 32 characters between the proxy’s secret store and the [dashboard secret](#secrets).
- Strip caller credentials, identity headers and cookies. After login inject the bearer token only on the backend request. Preserve Host, Origin and X-RoamRun and overwrite X-Forwarded-Proto with https.
- Verify anonymous users and forged tokens are denied. Keep tokens out of labels, browsers and logs.

</details>

## Upgrades

- Stop new requests, confirm idle and back up `state/registry.json` privately. It holds the signing identity, approved keys and replay history. A pending round requires review.
- Keep the previous executable and worker templates. Replace both together and restart in the same folder. For rollback use the previous binaries with current state.
- With Docker, preserve the state volume. To roll back, set `RR_IMAGE` to the previous tag and run `docker compose up -d --no-build --wait`. Never replace active history with an older snapshot.
- To rotate a Compose secret, recreate only the dashboard with `docker compose up -d --no-build --no-deps --force-recreate --wait dashboard`.

<details>
<summary>Source builds and development tests</summary>

Build from `server/` with `cargo build --release --locked`. Copy the executable from `target/release/` and the example policy into a private folder. Copy the matching release’s `workers/` folder beside the executable to enable private installer downloads.

Run `cargo test --locked`, `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings`. Server CI also exercises disposable Compose and exports a Linux x64 image and executable. Verify the artifact digest and SHA256SUMS.

The optional integration harness uses Linux user and network namespaces, Node 22+, iproute2, util-linux, OpenSSL and curl. Set `RR_QR_DECODER` to the absolute path of jsQR 1.4.0 to check rendered QR contents.

```sh
RR_SERVER=/path/to/roamrun-server RR_WORKER=/path/to/roamrunctl bash tests/check.sh
```

</details>

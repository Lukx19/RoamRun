# RoamRun server

**One Linux executable** runs the dashboard and coordinator for all your computers. The server and workers are compiled Rust. No Node.js, Docker, proxy or SSO setup is required.

[Download](https://github.com/Lukx19/RoamRun/releases) · [Enroll a computer](../docs/worker.md) · [Deployment options](deployment.md)

## Quick start

**1. Download** · Verify the Linux x64 server bundle against `SHA256SUMS`. Extract it into a private folder. Keep the included `workers/` folder for installer downloads.

**2. Configure** · Copy [policy.example.json](policy.example.json) to `policy.json`. Set the server and iPhone addresses. You can omit all computer entries and add them from the dashboard.

| Setting | What goes there |
| --- | --- |
| `relay` | This server’s VPN IPv4 and interface |
| `host` | Optional preconfigured computer |
| `introducer` | Optional second computer |
| `device` | iPhone VPN address and current Wi-Fi IPv4 |
| `additional` | Optional extra computers |

**3. Set the dashboard password** · The username is `admin`. **There is no default password.** From the extracted folder, run these commands as an ordinary user. They generate a random password on first setup and keep it on later runs.

```sh
umask 077
test -e dashboard.secret || openssl rand -hex 32 > dashboard.secret
chmod 600 dashboard.secret
export DASHBOARD_SECRET_FILE="$PWD/dashboard.secret"
```

To see the password, run `cat "$DASHBOARD_SECRET_FILE"` in the same private terminal. Save it in your password manager. To look it up later, run `cat dashboard.secret` from the extracted folder.

Already using a secret manager? Skip the file setup and have it export `DASHBOARD_SECRET`. Set only [one password source](deployment.md#secrets).

**4. Start and sign in** · Allow your workers to reach TCP **41830** on the server’s VPN address. In the same terminal, run `./roamrun-server`.

Open [the local dashboard](http://127.0.0.1:38444) on the server. Sign in as `admin` with the password from step 3. Select **+ Add computer** and [follow the worker guide](../docs/worker.md#enroll-a-computer).

> Keep the process running and preserve `state/`. It holds the server identity and approved computers.

## Add computers

- Choose **+ Add computer** and enter a name and a stable private VPN IPv4 address. You can keep up to 32 computers, including any from the policy. Any enrolled computer can own a pairing or help with discovery when its route allows it.
- Allow the new computer to reach TCP **41830** over the private VPN. Source addresses must be preserved. Saving an entry changes only RoamRun’s registry.
- Choose **Set up the worker** for an installer or use URL enrollment below. Verify the worker’s PIN and fingerprint before you approve it.
- **Revoke access** disables the registration. **Remove** deletes an unregistered dashboard entry. Policy entries stay in the policy. Keep names and addresses unique across both lists.

## Enable URL enrollment

For a private HTTPS dashboard, set `WORKER_JOIN=1` on the web service. This is optional and off by default. Keep the private installer for local HTTP or private certificates outside the worker’s bundled trust store.

- **What it exposes** · A password-free HTTPS GET to `/.well-known/roamrun` returns the coordinator VPN address and its public verification key. Limit access to the intended network. If using SSO, let only this exact GET reach the server without a login redirect.
- **What stays protected** · The coordinator identifies computers by configured VPN source. Each worker generates its own key. Approval still requires a matching PIN and fingerprint in the authenticated dashboard.
- **Start** · Follow the [worker guide](../docs/worker.md#enroll-a-computer). Workers need direct access to both HTTPS and coordinator TCP 41830. For [iPhone pairing](../docs/worker.md#iphone), the nearby worker listens temporarily for the configured phone on Wi-Fi. Both workers connect outbound to the coordinator.

## Using another screen

| Where you open the dashboard | How to connect |
| --- | --- |
| Server itself | Local dashboard on port 38444 |
| Laptop with SSH access | [Forward the local port](deployment.md#ssh) and enter a worker PIN |
| Phone or another browser | [Built-in HTTPS](deployment.md#direct-https) for PIN or QR |
| Existing container stack | [Compose](deployment.md#docker-compose) · [Proxy and SSO](deployment.md#proxy-and-sso) |

## Multiple phones

[Add and switch devices](../docs/worker.md#choose-a-phone) in the dashboard. The original profiles use the existing registry and worker records. New iPhones need updated workers on both ends. One device operation runs at a time.

| Setting | Purpose |
| --- | --- |
| `device` | First iPhone. Keep its original alias and VPN address. |
| `iphone_vpn` | Optional list of exact VPN IPv4 addresses for additional iPhones, for example `["10.77.0.6","10.77.0.7"]`. |
| `android_vpn` | Optional list of Android VPN destinations. |

By default, additional iPhones use the first iPhone’s private /24 or the shared 100.64.0.0/10 range if the first address is in that range. Keep phone addresses distinct from computers and the server. Adding a profile leaves routes and firewall rules unchanged.

**Before upgrading** · While idle, back up the private state directory and policy. Older coordinators reject the extended registry once profiles are added or renamed. Roll back using the matching backup only before accepting new jobs or enrollment changes. Preserve newer pairing records and replay history if recovery is needed later.

## VPN requirements

- **Addresses** · Use private IPv4 or `100.64.0.0/10`. Routed /32 adapters work. ZeroTier, Tailscale and WireGuard can all meet these requirements.
- **Routes** · Preserve each worker’s original VPN address. Allow worker-to-phone connections. Avoid overlapping Wi-Fi and VPN ranges.
- **Limits** · IPv6-only networks and source NAT are unsupported. Keep port 41830 private. [Android routing and firewall details](deployment.md#network)

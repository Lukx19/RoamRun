# RoamRun over a private VPN

Use the [dashboard and worker guide](worker.md) for PIN or QR enrollment. The standalone CLI accepts `--vpn` as an alias for `--zerotier`. The same profile format supports other [routed private IPv4 VPNs](../server/README.md#vpn-requirements). Existing file and release names retain their original spelling.

This fork extends the standalone `roamrunctl` based on upstream 0.15.0. Use the
[Windows x64, macOS Apple Silicon and Linux x64 builds](https://github.com/Lukx19/RoamRun/releases)
from the same release. Compare each archive to SHA256SUMS before extracting.
These are community builds without Windows publisher signing or Apple notarization.
Keep the installed RoamRun app separate. Do not disable platform security checks.

## If you already paired

Keep the existing device record on its owning computer. Use the saved alias
directly with the CLI or stdio MCP. The computer connects to the phone's
ZeroTier address and authenticates with its saved pairing. No nearby computer,
relay, new firewall rule or re-pairing is needed. Leave the phone's managed IP
stable. Device listings can also check Tailscale for unrelated remote signers.

## First introduction to a remote worker

The [dashboard](worker.md#remote-pairing) uses a temporary Wi-Fi listener and authenticated outbound connections. The following instructions cover the separate standalone CLI.

**Experimental.** The original direct ZeroTier introduction succeeded with
a real phone. The discovery-only path below needs an iPhone compatibility test.
In particular, iOS must accept a Bonjour target reachable via the VPN outside
its Wi-Fi subnet. No silent fallback opens a TCP listener on either computer.

```mermaid
flowchart LR
  N[Nearby Windows or Mac] -->|Bonjour on Wi-Fi| P[iPhone]
  N -->|Outbound signed control| R[Private rendezvous]
  W[Worker] -->|Outbound control and pairing sockets| R
  P -->|Apple pairing via ZeroTier| R
  W -->|Verify and use directly via ZeroTier| P
```

The relay forwards the phone's pairing stream into the worker's outbound
connection. Only the worker runs Apple's pairing host and displays the PIN.
The nearby computer advertises and exchanges signed introduction metadata.
Keep it running until the worker has checked the new key and saved it.

### Set up once

* Enable Developer Mode and Wi-Fi on the phone. For remote introduction
  it must already advertise its device service, typically after a local
  Xcode pairing. Preserve that existing trust. The discovery computer
  must share the phone's multicast LAN, with Bonjour (UDP 5353) available.
* Use an authorized private ZeroTier subnet with distinct stable RFC1918
  addresses and controller-enforced source assignments. Verify membership
  and prevent spoofing. The rendezvous trusts the phone's managed source
  address during the short acceptance window. All three endpoints must
  reach its TCP 41830 via ZeroTier. Limit that server port to those three
  managed addresses. No public endpoint, LAN routing or inbound TCP rule
  on either computer is needed. The worker must reach the phone directly.
* Each computer runs `roamrunctl pair identity --out pair.key` once from a
  separate owner-private directory. Retain the private files locally. Windows
  inherits directory ACLs. Copy only each printed **public** key to the
  shared profile and verify it with the owner. Never copy device keys.
* Save the same profile as `pair.json` on both computers and the server.
  Replace all example fields, including OS interface names, with verified
  assignments. On Windows use the adapter friendly name. Use the phone's
  Wi-Fi address for `lan` and its managed address for `ip`. The two networks
  must be distinct. If DHCP changes the LAN address, update each copy.
  Leave `ROAMRUNCTL_PROXY` unset.

```json
{
  "host":{"name":"desk","ip":"10.12.0.10","interface":"ZeroTier One [example]","public":"HOST_PUBLIC_KEY"},
  "introducer":{"name":"near","ip":"10.12.0.20","interface":"feth1234","public":"NEAR_PUBLIC_KEY"},
  "device":{"name":"phone","ip":"10.12.0.30","lan":"192.168.1.40"},
  "relay":{"name":"hub","ip":"10.12.0.40","interface":"ztexample"}
}
```

Only the relay runs a TCP listener. Test each local configuration without
contacting the other computers or phone.

```sh
# Private server, inside the selected ZeroTier namespace
roamrunctl pair check --role relay --zerotier pair.json
roamrunctl pair rendezvous --zerotier pair.json

# Worker
roamrunctl pair check --role host --zerotier pair.json --identity pair.key

# Discovery computer
roamrunctl pair check --role introducer --zerotier pair.json --identity pair.key
```

The relay exits after a single round or ten minutes. For a managed service
use `--serve` for sequential rounds with the same profile. Run unprivileged,
mount only the read-only profile, and keep it separate from other services.
It does not use a dashboard, job broker or their credentials. Check firewall
policy before activation. Stop the process to withdraw availability.

### Pair

From the directories holding the matching profile and local key, run the
following commands once in owner-controlled terminals, in either order.

| Computer | Command |
| --- | --- |
| Worker keeping the pairing | `roamrunctl pair start host` |
| Nearby Windows PC or Mac | `roamrunctl pair start near` |

On Windows use `.\roamrunctl.exe` if it is in the current folder. On macOS
use `./roamrunctl`. Supply `--identity <path>` for an existing introduction
identity. The worker may add `--passphrase` to encrypt its saved device record.

Choose the worker in **Settings → Privacy & Security → Developer Mode** on
the phone. Type the code from the worker on the phone. Never log the code.
Discovery stops after five minutes. If a timeout occurs after contact, check
the worker and phone for partial trust before another attempt. The relay's
exit alone cannot confirm pairing. Only the worker verifies direct access.
The legacy `pair control --with` flow **without** a relay in the profile
still requires incoming connections. Do not use it as an automatic fallback.

### Security and limits

ZeroTier supplies transport protection. Both authenticated computers sign
a fresh relay challenge, then verify each other's signed control messages
against the complete profile, fresh nonces and message counters. The server
accepts one designated worker stream and one phone connection per attempt.
It has no arbitrary forwarding target and stores no application payloads.
Control is bounded to 64 KiB and pairing to 1 MiB per direction. A stalled or
premature phone connection can consume the attempt. The server is a trusted
part of this setup. Do not expose it on the Internet.

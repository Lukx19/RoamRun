# RoamRun Worker · Set up and start fresh

[Server](#why-you-need-a-server) · [Enroll](#enroll-a-computer) · [Cancel](#cancel-a-round) · [iPhone](#iphone) · [Android](#android) · [Remove a worker](#remove-a-worker)

**Already paired?** Try **Test direct connection** for iPhone or **Reconnect paired phone** for Android first. Enrolling a computer preserves saved phone pairings.

## Why you need a server

The dashboard workflow needs **one [RoamRun server](../server/README.md)** for all your computers. It can run as a single executable on a reachable private host.

- The coordinator remembers approved computers, shows which ones are online and sends a pairing request to the worker you choose. Workers connect out, so they need no new inbound TCP port.
- During first iPhone setup, a nearby computer advertises on Wi-Fi. The iPhone reaches the coordinator, which forwards pairing traffic to the chosen worker. Android pairs directly with that worker.
- The worker keeps the phone pairing. After setup it can connect directly without the nearby computer. Keep the server running for the dashboard and new requests.

If someone already runs the server, ask for the private dashboard address and sign-in details. Skip server setup on the worker.

## Enroll a computer

Check **Computers** in your [private dashboard](../server/README.md).

- **Online** — ready. Skip installation.
- **Offline** — already enrolled. Check the VPN and start the worker.
- **Not enrolled** — follow the steps below, even if you have the standalone CLI or Mac app.

1. Connect the computer to the approved VPN. In the dashboard choose **+ → Set up a new computer**. Select the computer and platform, then **Download private installer**.
2. Transfer the ZIP privately to that computer and extract it. Run **Install RoamRun.cmd** on Windows x64 or **worker-mac.command** on Mac (Apple silicon or Intel). Keep the window open. The installer uses your normal user account and starts the worker at login.
3. Within five minutes, scan the QR with a phone that can reach the dashboard. Or choose **+** in a signed-in browser, type the six digits and select **Review**.
4. Compare the computer name and fingerprint with the worker screen. If they match, select **Approve computer**. Wait for **Online**. Repeat once per computer.

**Troubleshooting**

- The ZIP contains private network settings. Keep the files together and delete the ZIP after installation. These community builds lack publisher signing and notarization. Respect OS security prompts and managed script policies.
- Expired PIN or closed window? Run the installer again. Keep the six digits private. A worker enrollment PIN is separate from the phone pairing code.
- Older worker asking for an invitation? Choose **+ → Set up a new computer → Use a manual invitation**. Select the computer, create and copy its invitation, paste locally, then compare fingerprints and approve.
- To check installation, look for `%LOCALAPPDATA%\RoamRun Worker\roamrunctl.exe` on Windows or `~/Library/Application Support/RoamRun Worker/roamrunctl` on Mac.

## Cancel a round

- Choose **End round** and dismiss the phone prompt. A saved pairing can survive cancellation.
- If **Check both devices** appears, inspect both sides for a saved pairing before choosing **I checked both devices**. Reconnect if paired, otherwise start another round.
- Leave **Revoke** alone unless you want to remove the computer’s dashboard access.

## iPhone

**Optional reset** — skip this if you want to keep a working pairing.

1. On the owning computer, run `roamrunctl devices`. Verify the alias before deleting its local record. For example, `roamrunctl devices remove iphone` deletes the alias `iphone`.
2. On the phone, open **Settings → Privacy & Security → Developer Mode**. Remove only the matching computer entry if no other pairing shares it. **Keep Xcode trust** for discovery.

From the extracted folder, substitute `.\roamrunctl.exe` on Windows or `./roamrunctl` on Mac.

**Pair again**

1. Keep the iPhone unlocked with Wi-Fi, the VPN and Developer Mode on. Enroll a second Windows PC or Mac on its Wi-Fi for [Bonjour discovery](zerotier.md#first-introduction-to-a-remote-worker). Saved pairings work without this helper.
2. On a second screen, choose **iPhone**, select the owning **Computer** and expand **Pair an iPhone**.
3. Enter the phone’s **Wi-Fi IPv4**, choose **Update Wi-Fi address**, select **Nearby computer** and click **Start iPhone pairing**.
4. At **Ready on Wi-Fi**, select the advertised computer in Developer Mode. In the original dashboard tab, choose **Show code once**. Enter it on the iPhone and wait for **Connection verified**.

Discovery over a VPN is experimental. If nothing appears, check the Wi-Fi address and Bonjour access.

## Android

Use Android 11+ and a worker with [SDK Platform Tools](https://developer.android.com/tools/releases/platform-tools). Check for **ADB available**.

**Optional reset** — under **Developer options → Wireless debugging → Paired devices**, tap only the intended computer and choose **Forget**.

1. Enable **Wireless debugging**. Note the IP and **connection port** on its main screen.
2. Choose **Android**, select the computer and **Same Wi-Fi**. Enter that IP and connection port.
3. On Android tap **Pair device with pairing code**. Keep the sheet open. Enter its separate **pairing port** and six-digit code in the dashboard.
4. Choose **Pair Android**. If paired but disconnected, update the connection port and choose **Reconnect paired phone**.

**VPN** is experimental. Use the phone’s managed IP for this route. If Android only accepts Wi-Fi, follow [Google’s wireless debugging guide](https://developer.android.com/tools/adb#connect-to-a-device-over-wi-fi).

## Remove a worker

Choose **Revoke**, stop the worker and disable automatic startup.

- **Windows** — remove the **RoamRun Worker** shortcut from `shell:startup`.
- **Mac** — run `launchctl bootout gui/$(id -u)/eu.roamrun.worker` and remove `~/Library/LaunchAgents/eu.roamrun.worker.plist`.

Run `roamrunctl worker leave` locally to clear registration. Phone pairings remain intact.

[Signed updates](../updates/README.md) · [CLI reference](../Rust/roamrunctl/README.md) · [Server setup](../server/README.md)

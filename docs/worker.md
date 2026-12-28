# RoamRun workers

[Server](#why-you-need-a-server) · [Enroll](#enroll-a-computer) · [iPhone](#iphone) · [Android](#android) · [Cancel](#cancel-a-round)

## Why you need a server

**One [RoamRun server](../server/README.md) coordinates all your computers.** It shows which ones are online and sends your request to the selected worker. The worker keeps the phone pairing.

```mermaid
flowchart LR
  D[Dashboard] -->|Choose computer| S[Server]
  W[Windows or Mac worker] -->|Poll for requests| S
  W -->|Direct connection| P[Phone]
```

Workers connect out. They need no new inbound TCP port. If you already have a dashboard address, skip server setup.

## Enroll a computer

| Dashboard status | Next step |
| --- | --- |
| **Online** | Select the computer |
| **Offline** | Check its VPN and start the worker |
| **Not enrolled** | Follow the four steps below |

1. **Download** · Choose **+ → Set up a new computer**. Select the computer and platform, then **Download private installer**.
2. **Run once** · On that computer, connect to the VPN, extract the ZIP and open the launcher. Keep the window open.
3. **Review** · Scan the QR with a phone that can reach the dashboard. Or choose **+**, enter the six digits and select **Review** within five minutes.
4. **Approve** · Compare the name and fingerprint with the worker screen. If they match, select **Approve computer**. Wait for **Online**.

| Computer | Launcher |
| --- | --- |
| Windows x64 | `Install RoamRun.cmd` |
| Mac · Apple silicon or Intel | `worker-mac.command` |

The Rust worker starts at login. No Node.js is needed. Keep the ZIP private and delete it after installation.

<details>
<summary>Expired PIN, older workers and installation checks</summary>

- Reopen the installer for a fresh PIN. Keep it private. The phone pairing code is separate.
- Older worker? Choose **+ → Set up a new computer → Use a manual invitation**. Copy the invitation, paste locally, compare fingerprints and approve.
- Windows installs to `%LOCALAPPDATA%\\RoamRun Worker\\roamrunctl.exe`. Mac installs to `~/Library/Application Support/RoamRun Worker/roamrunctl`.
- Community builds lack publisher signing and notarization. Respect OS prompts and managed script policies.

</details>

## iPhone

**Already paired?** Choose **Test direct connection**. No nearby helper is needed.

For first pairing, enroll a second Windows PC or Mac on the phone’s Wi-Fi for [Bonjour discovery](zerotier.md#first-introduction-to-a-remote-worker). The iPhone reaches the server, which forwards pairing traffic to the chosen worker. Discovery over VPN is experimental.

1. Unlock the iPhone. Enable Wi-Fi, VPN and **Settings → Privacy & Security → Developer Mode**.
2. On another screen choose **iPhone → Computer → Pair an iPhone**.
3. Enter the phone’s Wi-Fi IPv4. Choose **Update Wi-Fi address → Nearby computer → Start iPhone pairing**.
4. At **Ready on Wi-Fi**, select the advertised computer in Developer Mode. In the original dashboard tab, choose **Show code once**. Enter it on the iPhone and wait for **Connection verified**.

<details>
<summary>Start fresh on iPhone</summary>

- Run `roamrunctl devices` on the owning computer. Verify the alias before deleting its record. For example, `roamrunctl devices remove iphone` deletes the alias `iphone`.
- In Developer Mode, remove only the matching computer if no other pairing shares it. Preserve Xcode trust.
- From the extracted folder use `.\\roamrunctl.exe` on Windows or `./roamrunctl` on Mac.

</details>

## Android

**Already paired?** Check the connection port and choose **Reconnect paired phone**.

Use Android 11+ and a worker with [SDK Platform Tools](https://developer.android.com/tools/releases/platform-tools). Look for **ADB available**. Android pairs directly with the worker.

1. Enable **Developer options → Wireless debugging**. Note the IP and **connection port**.
2. In the dashboard choose **Android → Computer → Same Wi-Fi**. Enter those values.
3. On Android select **Pair device with pairing code**. Keep the sheet open. Enter the separate **pairing port** and code in the dashboard.
4. Choose **Pair Android**.

<details>
<summary>VPN access or starting fresh on Android</summary>

- For **VPN**, use the phone’s managed VPN IP. Some devices only accept Wi-Fi. [Google’s wireless debugging guide](https://developer.android.com/tools/adb#connect-to-a-device-over-wi-fi)
- To reset, go to **Wireless debugging → Paired devices**. Select only the intended computer and choose **Forget**.

</details>

## Cancel a round

- Choose **End round** and dismiss the phone prompt. A saved pairing can survive cancellation.
- If **Check both devices** appears, inspect both sides before choosing **I checked both devices**. Reconnect if paired, otherwise start another round.

## Remove a worker

<details>
<summary>Revoke dashboard access and stop automatic startup</summary>

Choose **Revoke** and stop the worker.

- **Windows** · Remove the **RoamRun Worker** shortcut from `shell:startup`.
- **Mac** · Run `launchctl bootout gui/$(id -u)/eu.roamrun.worker` and remove `~/Library/LaunchAgents/eu.roamrun.worker.plist`.

Run `roamrunctl worker leave` locally. Phone pairings remain intact.

</details>

[Signed updates](../updates/README.md) · [CLI reference](../Rust/roamrunctl/README.md) · [Server setup](../server/README.md)

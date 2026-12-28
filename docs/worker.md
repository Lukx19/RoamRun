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

Workers contact the server outbound. During iPhone pairing, the nearby worker listens temporarily on Wi-Fi for the phone. If you already have a dashboard address, skip server setup.

## Enroll a computer

**New computer** · Use the [latest fork release](https://github.com/Lukx19/RoamRun/releases). Connect to your VPN. Your server must have [URL enrollment enabled](../server/README.md#enable-url-enrollment) and recognize this computer’s VPN address.

1. **Join** · Choose one option below. Replace `https://dashboard.example` with the exact address of your trusted dashboard. Never use an address supplied by a stranger.

| Computer | First enrollment |
| --- | --- |
| Mac app | Menu bar → **Dashboard Worker…** → enter the HTTPS address → **Join** |
| Mac terminal with the app CLI | `roamrun worker join https://dashboard.example` |
| Windows PowerShell, from the CLI folder | `.\roamrunctl.exe worker join https://dashboard.example` |
| Linux or standalone Mac CLI | `./roamrunctl worker join https://dashboard.example` |

2. **Review** · Scan the QR or open **+** on the signed-in dashboard, enter the six digits within five minutes and select **Review**.
3. **Approve** · Match the computer and fingerprint with the worker screen. Choose **Approve computer**. Watch for **Online**. The worker starts automatically. Leave the app or terminal open.

**Already enrolled?** Choose **Start** in the Mac app. In a terminal use `roamrun worker run` or `.\roamrunctl.exe worker run`. The app resumes on launch until you select **Stop Worker**. The terminal runs in the foreground until you press Ctrl+C. Finish active work first.

<details>
<summary>Private installer, older releases and troubleshooting</summary>

- If URL enrollment is unavailable, choose **+ → Set up a new computer → Download private installer**. Keep the ZIP private. Extract it on that computer.
- For an existing app choose **Choose Profile…** and select `roamrun.json`. With the CLI use `roamrun worker code --profile ./roamrun.json` or `.\roamrunctl.exe worker code --profile .\roamrun.json`. Review the PIN as above. With this older CLI flow, start the worker with the run command after approval.
- For automatic startup at login without the Mac app, use `Install RoamRun.cmd` on Windows x64 or `worker-mac.command` on Mac. Run only one worker per user account.
- An expired PIN requires a fresh join. The phone pairing code is separate. Keep private keys local.
- The Mac GUI requires macOS. Windows uses the native executable directly in PowerShell. No WSL or Node.js is needed.
- Community builds lack publisher signing and notarization. Respect OS prompts and managed script policies.

</details>

## iPhone

Choose **iPhone → Computer**. The selected computer keeps the pairing.

| Where is that computer? | Choose under **Nearby computer** |
| --- | --- |
| On the iPhone’s Wi-Fi | **This computer · Wi-Fi**. No helper needed. |
| Elsewhere | A second updated worker on the iPhone’s Wi-Fi. The owner needs a VPN route to the phone for verification. |

1. Unlock the iPhone and open **Settings → Privacy & Security → Developer Mode**.
2. On another screen, expand **Pair an iPhone** or **Replace pairing**.
3. Check the phone’s Wi-Fi IPv4. If it changed, choose **Update Wi-Fi address**. Select the nearby computer.
4. Choose **Start Wi-Fi pairing**, **Start iPhone pairing** or **Replace pairing**.
5. At **Ready on Wi-Fi**, select the advertised computer on the iPhone. Choose **Show code once** in the original dashboard tab. Enter it on the phone and wait for **Connection verified**.

**Test an existing pairing** · Use **Test Wi-Fi connection** nearby or **Test VPN connection** remotely. Each test connects directly from the selected computer. A saved record alone does not confirm reachability.

**Replace pairing** · No deletion or worker revocation is needed. The worker verifies the new connection before saving it and keeps a private `*.bak` copy beside the old record. Protect backups like keys. The iPhone may replace its trust during pairing, so an old file alone may no longer work. Locked, mismatched and unreadable records require local review.

### If no PIN appears

- **Missing from Developer Mode** · Check the nearby computer’s Local Network permission, Wi-Fi address and Bonjour access.
- **Waiting for a PIN** · Leave Settings open. Keep the original dashboard tab visible on another screen. Reloading loses the key.
- **Connection ended before PIN** · Reopen Developer Mode and start a fresh round. No worker re-enrollment is needed.
- **Check both devices** · Check the saved records and test the connection before trying again. A lost session after a PIN may have changed trust.

### Remote pairing

```mermaid
flowchart LR
  P[iPhone] -->|Wi-Fi| N[Nearby computer]
  N -->|Outbound| S[Coordinator]
  W[Pairing owner] -->|Outbound| S
  W -->|Verify over VPN| P
```

The nearby worker accepts only the configured phone’s IPv4 on a temporary Wi-Fi port. It forwards one pairing stream. The owner handles Apple’s handshake and saves the pairing. RoamRun adds no firewall rules. After pairing, the owner connects directly.

## Android

**Already paired?** Check the connection port and choose **Reconnect paired phone**.

Use Android 11+ and look for **ADB available**. Android pairs directly with the worker.

- **Already installed** · RoamRun uses the local SDK or ADB on the worker’s PATH.
- **Missing on Windows or Mac** · Review [Google’s terms](https://developer.android.com/tools/releases/platform-tools), accept them and select **Download and use ADB** before requesting a phone code. The worker downloads Platform-Tools 37.0.3 directly from Google, checks the archive and program hashes, and caches the tools privately. No admin access or PATH changes.
- **Offline or Linux** · Install Platform-Tools locally and restart the worker if its PATH changed.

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

- **Windows standalone installer** · Remove the **RoamRun Worker** shortcut from `shell:startup`.
- **Mac standalone installer** · Run `launchctl bootout gui/$(id -u)/eu.roamrun.worker` and remove `~/Library/LaunchAgents/eu.roamrun.worker.plist`.

For the app, choose **Stop Worker**. For the CLI, stop the foreground process. Run `roamrun worker leave` or `roamrunctl worker leave` locally. Phone pairings remain intact.

</details>

[Signed updates](../updates/README.md) · [CLI reference](../Rust/roamrunctl/README.md) · [Server setup](../server/README.md)

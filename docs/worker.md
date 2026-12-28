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

**Already enrolled?** Choose **Start** in the Mac app or use the run command below. Check **Online** on the dashboard. Run one worker per user account.

1. **Download** · Connect to your VPN. In your dashboard choose **+ → Set up a new computer**, select the computer and platform, then **Download private installer**. Extract `roamrun.json`. Skip the installer if you already have [this fork's app or CLI](https://github.com/Lukx19/RoamRun/releases).
2. **Display a PIN** · Use one row below. Keep the enrollment screen open.

| Computer | First enrollment | Run after approval |
| --- | --- | --- |
| Mac app | Menu bar → **Dashboard Worker… → Choose Profile…** → select `roamrun.json` | Starts automatically |
| Mac with the app’s CLI link | `roamrun worker code --profile ./roamrun.json` | `roamrun worker run` |
| Windows PowerShell | `.\roamrunctl.exe worker code --profile .\roamrun.json` | `.\roamrunctl.exe worker run` |

3. **Review** · Scan the QR or choose **+** and enter the six digits within five minutes. Select **Review**.
4. **Approve** · Compare the computer and fingerprint with the worker screen. If they match, select **Approve computer**. Start the CLI worker if needed. Leave its terminal open.

Keep the ZIP and profile private. The Mac app resumes the worker when it opens. **Stop Worker** disables resume. Finish any active work before stopping or quitting.

<details>
<summary>Optional standalone installer and troubleshooting</summary>

- For automatic startup at login without the Mac app, extract the whole ZIP. Open `Install RoamRun.cmd` on Windows x64 or `worker-mac.command` on Mac. This installs the Rust CLI and starts it for you. No Node.js is needed.
- Expired PIN? Reopen the enrollment screen or rerun the code command. The phone pairing code is separate.
- Run terminal commands from the folder containing the profile and executable, or adjust their paths.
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

- **Windows standalone installer** · Remove the **RoamRun Worker** shortcut from `shell:startup`.
- **Mac standalone installer** · Run `launchctl bootout gui/$(id -u)/eu.roamrun.worker` and remove `~/Library/LaunchAgents/eu.roamrun.worker.plist`.

For the app, choose **Stop Worker**. For the CLI, stop the foreground process. Run `roamrun worker leave` or `roamrunctl worker leave` locally. Phone pairings remain intact.

</details>

[Signed updates](../updates/README.md) · [CLI reference](../Rust/roamrunctl/README.md) · [Server setup](../server/README.md)

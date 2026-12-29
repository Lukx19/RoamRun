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

**New computer** · Open **+ Add computer**. If the computer already appears, select it. Otherwise choose **Add another computer** if shown, enter a name and its stable VPN IPv4 address, then select **Save and continue**.

- Verify that this computer can reach the coordinator on TCP 41830 over the VPN. The dashboard cannot change network access rules.
- **Set up the worker** offers a private installer. You can also use an installed CLI with [URL enrollment](../server/README.md#enable-url-enrollment).
- To correct a new entry before registration, choose **Remove** and add it again. Removing a PIN request in progress requires waiting for it to expire.

1. **Join** · Choose one option below. Replace `https://dashboard.example` with the exact address of your trusted dashboard. Never use an address supplied by a stranger.

| Computer | First enrollment |
| --- | --- |
| Mac app | Menu bar → **Dashboard Worker…** → enter the HTTPS address → **Join** |
| Mac terminal with the app CLI | `roamrun worker join https://dashboard.example` |
| Windows PowerShell, from the CLI folder | `.\roamrunctl.exe worker join https://dashboard.example` |
| Mac after installation | `roamrunctl worker join https://dashboard.example` |
| Linux or standalone Mac CLI | `./roamrunctl worker join https://dashboard.example` |

2. **Review** · Scan the QR or open **+ Add computer** on the signed-in dashboard, enter the six digits within five minutes and select **Review**.
3. **Approve** · Match the computer and fingerprint with the worker screen. Choose **Approve computer**. Watch for **Online**. The worker starts automatically. Leave the app or terminal open.

**Mac terminal** · After using the private Mac installer, open a new Terminal window and run `roamrunctl --version` from any folder. The installer uses `~/.local/bin` and preserves existing commands. For other shells, add that folder to your PATH if needed.

**Already enrolled?** Choose **Start** in the Mac app. In a terminal use `roamrun worker run` or `.\roamrunctl.exe worker run`. The app resumes on launch until you select **Stop Worker**. The terminal runs in the foreground until you press Ctrl+C. Finish active work first.

<details>
<summary>Private installer, older releases and troubleshooting</summary>

- If URL enrollment is unavailable, choose **+ Add computer → Set up the worker → Download private installer**. Keep the ZIP private. Extract it on that computer.
- For an existing app choose **Choose Profile…** and select `roamrun.json`. With the CLI use `roamrun worker code --profile ./roamrun.json` or `.\roamrunctl.exe worker code --profile .\roamrun.json`. Review the PIN as above. With this older CLI flow, start the worker with the run command after approval.
- For automatic startup at login without the Mac app, use `Install RoamRun.cmd` on Windows x64 or `worker-mac.command` on Mac. Run only one worker per user account.
- An expired PIN requires a fresh join. The phone pairing code is separate. Keep private keys local.
- The Mac GUI requires macOS. Windows uses the native executable directly in PowerShell. No WSL or Node.js is needed.
- Community builds lack publisher signing and notarization. Respect OS prompts and managed script policies.

</details>

## Choose a phone

- **First phone** · Select **iPhone** or **Android**. Use **Rename** to give it a recognizable name. Existing pairings stay in place.
- **Another phone** · Select **+ Add device**, choose the platform and give it a unique name. You can have up to eight profiles per platform, including the first.
- **iPhone** · Enter that phone’s VPN IPv4 and current Wi-Fi IPv4. Check both on the phone. Each iPhone needs its own addresses.
- **Android** · Select the computer, then enter the address and ports from **Wireless debugging**. Each computer remembers the last successful connection for that profile. Android uses that computer’s usual ADB key.
- **Switch phones** · Choose the name under **Devices**, then choose the computer. Finish or resolve the current attempt first. Use **Pair again** only for the same phone.

## iPhone

**Already paired?** Choose the computer, check the target iPhone, select **Wi-Fi** or **VPN** and use **Test connection**. If the phone moved, choose **Update Wi-Fi address…**. No new pairing is needed for an address change.

1. **Choose a computer** · Select the computer that should keep the pairing. Choose **Check setup**.
2. **Check Wi-Fi** · On the iPhone, open **Settings → Wi-Fi → ⓘ** and match its address. Confirm the nearby computer. Start pairing.
3. **Finish on the iPhone** · At **Ready on Wi-Fi**, open **Settings → Privacy & Security → Developer Mode**. Select the advertised name. In the original dashboard tab on another screen, choose **Show code once** and enter it on the phone.
4. **Verify** · Keep the tab visible until **Connection verified** appears.

| Where is the selected computer? | During pairing | After setup |
| --- | --- | --- |
| On the iPhone’s Wi-Fi | **This computer · Wi-Fi** | Direct Wi-Fi |
| Elsewhere | Another worker on the phone’s Wi-Fi helps once | Direct VPN |

**Multiple iPhones on Wi-Fi** · Other iPhones may see the offer. Only the selected profile’s Wi-Fi address can connect. Check the address before every attempt because Wi-Fi can reassign it. **Update Wi-Fi address…** changes that profile on all workers and preserves its pairings.

**Pair again…** · Use only to renew trust with the same phone. Read the warning, choose **Continue to setup**, then **Start pairing again**. The worker backs up the old record and saves the new one after verification. The iPhone may stop trusting the old pairing. Protect backups like keys. Resolve locked, conflicting or unreadable records locally.

### If no PIN appears

- **Missing from Developer Mode** · Check the nearby computer’s Local Network permission, Wi-Fi address and Bonjour access.
- **Selected the computer but nothing happens** · Confirm the phone’s Wi-Fi address and check the nearby computer for a system prompt. Keep existing network permissions in place.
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

**Already paired?** Check the connection port and choose **Reconnect**.

Use Android 11+ and select the computer that should keep the pairing. Android pairs directly with the worker.

- **Already installed** · RoamRun uses the local SDK or ADB on the worker’s PATH.
- **Missing on Windows or Mac** · Review [Google’s terms](https://developer.android.com/tools/releases/platform-tools), accept them and select **Download and use ADB** before requesting a phone code. The worker downloads Platform-Tools 37.0.3 directly from Google, checks the archive and program hashes, and caches the tools privately. No admin access or PATH changes.
- **Offline or Linux** · Install Platform-Tools locally and restart the worker if its PATH changed.

1. Enable **Developer options → Wireless debugging**. Note the IP and **connection port**.
2. In the dashboard choose **Android → Computer → Same Wi-Fi**. Enter those values and choose **Continue to pairing** or **Pair again…**.
3. On Android select **Pair device with pairing code**. Keep the sheet open. Enter the separate **pairing port** and code in the dashboard.
4. Choose **Pair Android**.

<details>
<summary>VPN access or starting fresh on Android</summary>

- For **VPN**, use the phone’s managed VPN IP. Some devices only accept Wi-Fi. [Google’s wireless debugging guide](https://developer.android.com/tools/adb#connect-to-a-device-over-wi-fi)
- To reset, go to **Wireless debugging → Paired devices**. Select only the intended computer and choose **Forget**.

</details>

## Cancel a round

- Choose **End attempt** and dismiss the phone prompt. A saved pairing can survive cancellation.
- If **Check both devices** appears, inspect both sides before choosing **I checked both devices**. Reconnect if paired, otherwise start another round.

## Remove a worker

<details>
<summary>Revoke dashboard access and stop automatic startup</summary>

Choose **Manage computer → Revoke access** and stop the worker.

- **Windows standalone installer** · Remove the **RoamRun Worker** shortcut from `shell:startup`.
- **Mac standalone installer** · Run `launchctl bootout gui/$(id -u)/eu.roamrun.worker` and remove `~/Library/LaunchAgents/eu.roamrun.worker.plist`.

For the app, choose **Stop Worker**. For the CLI, stop the foreground process. Run `roamrun worker leave` or `roamrunctl worker leave` locally. Phone pairings remain intact.

</details>

[Signed updates](../updates/README.md) · [CLI reference](../Rust/roamrunctl/README.md) · [Server setup](../server/README.md)

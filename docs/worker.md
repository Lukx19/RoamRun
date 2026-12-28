# RoamRun Worker · Set up and start fresh

[Enroll](#enroll-a-computer) · [Cancel](#cancel-a-round) · [iPhone](#iphone) · [Android](#android) · [Remove a worker](#remove-a-worker)

**Already paired?** Try **Test direct connection** for iPhone or **Reconnect paired phone** for Android first. Enrolling a computer preserves saved phone pairings.

## Enroll a computer

Check **Computers** in your [private dashboard](../server/README.md).

- **Online** — ready. Skip installation.
- **Offline** — already enrolled. Check ZeroTier and start the worker.
- **Not enrolled** — follow the steps below, even if you have the standalone CLI or Mac app.

| Computer | Where to check for the installed worker | Installer |
| --- | --- | --- |
| Windows | `%LOCALAPPDATA%\RoamRun Worker\roamrunctl.exe` | PowerShell · `.\worker-windows.ps1` |
| Mac | `~/Library/Application Support/RoamRun Worker/roamrunctl` | Terminal · `./worker-mac.command` |

1. Join the approved ZeroTier network. [Download the worker](https://github.com/Lukx19/RoamRun/releases/tag/v0.15.0-zt.2) for Windows x64, Mac arm64 (Apple silicon) or Mac x64 (Intel). Verify `SHA256SUMS` and extract the archive.
2. Choose **+**, select this computer, then **Create invitation → Copy invitation**.
3. Review and run the installer from the extracted folder under your usual account. Paste the invitation into its prompt within five minutes.
4. Compare the fingerprints on both screens. If identical, choose **Fingerprint matches · Approve**. Wait for **Online**. Repeat per computer.

The worker starts at login. For foreground use, run `roamrunctl worker enroll` then `roamrunctl worker run` instead. Keep invitations and codes private. These community builds lack publisher signing or notarization.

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

1. Keep the iPhone unlocked with Wi-Fi, ZeroTier and Developer Mode on. Enroll a second Windows PC or Mac on its Wi-Fi for [Bonjour discovery](zerotier.md#first-introduction-to-a-remote-worker). Saved pairings work without this helper.
2. On a second screen, choose **iPhone**, select the owning **Computer** and expand **Pair an iPhone**.
3. Enter the phone’s **Wi-Fi IPv4**, choose **Update Wi-Fi address**, select **Nearby computer** and click **Start iPhone pairing**.
4. At **Ready on Wi-Fi**, select the advertised computer in Developer Mode. In the original dashboard tab, choose **Show code once**. Enter it on the iPhone and wait for **Connection verified**.

Discovery over ZeroTier is experimental. If nothing appears, check the Wi-Fi address and Bonjour access.

## Android

Use Android 11+ and a worker with [SDK Platform Tools](https://developer.android.com/tools/releases/platform-tools). Check for **ADB available**.

**Optional reset** — under **Developer options → Wireless debugging → Paired devices**, tap only the intended computer and choose **Forget**.

1. Enable **Wireless debugging**. Note the IP and **connection port** on its main screen.
2. Choose **Android**, select the computer and **Same Wi-Fi**. Enter that IP and connection port.
3. On Android tap **Pair device with pairing code**. Keep the sheet open. Enter its separate **pairing port** and six-digit code in the dashboard.
4. Choose **Pair Android**. If paired but disconnected, update the connection port and choose **Reconnect paired phone**.

**ZeroTier** is experimental. Use the phone’s managed IP for this route. If Android only accepts Wi-Fi, follow [Google’s wireless debugging guide](https://developer.android.com/tools/adb#connect-to-a-device-over-wi-fi).

## Remove a worker

Choose **Revoke**, stop the worker and disable automatic startup.

- **Windows** — remove the **RoamRun Worker** shortcut from `shell:startup`.
- **Mac** — run `launchctl bootout gui/$(id -u)/eu.roamrun.worker` and remove `~/Library/LaunchAgents/eu.roamrun.worker.plist`.

Run `roamrunctl worker leave` locally to clear registration. Phone pairings remain intact.

[Signed updates](../updates/README.md) · [CLI reference](../Rust/roamrunctl/README.md) · [Server setup](../server/README.md)

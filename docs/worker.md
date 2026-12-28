# RoamRun Worker

This experimental build adds an opt-in background worker. It needs the [private Rust coordinator](../server/README.md) and an authorized ZeroTier interface. No new inbound TCP rules are required on computers. Only enroll with a coordinator you control. Anyone with dashboard access can approve a machine, initiate pairing or test an existing device. Keep it private.

1. Download your platform archive, verify SHA256SUMS and extract it. Keep the existing app and saved RoamRun devices.
2. On the dashboard choose **+** (Enroll computer), select the correct assigned computer and copy the short-lived invitation privately.
3. On Windows run **.\worker-windows.ps1** in your own PowerShell session. On macOS run **./worker-mac.command**. Review the scripts first. These community builds are not publisher-signed or notarized. Respect your system security settings. For foreground operation use **roamrunctl worker enroll** then **roamrunctl worker run**.
4. Paste the invitation into the local prompt. Compare the fingerprint with the dashboard before approving. The installer configures the worker to start at user login. The private key remains on the computer.

For iPhone pairing, enroll the owner and one nearby computer on the phone's Wi-Fi. Keep Developer Mode, the phone's device service, Bonjour and ZeroTier available. Check the Wi-Fi address on the dashboard. Use an already saved pairing directly. A new introduction sends only discovery metadata to the nearby machine. The phone must accept a Bonjour target reachable via the overlay. Keep the initiating tab open on a second screen to read the one-time code.

Android 11+ uses the worker's local SDK Platform Tools. Put adb on PATH or in the standard Android SDK location before starting the worker. Use Wireless debugging, note the main connection port, then select Pair device with pairing code. Enter the separate pairing port and six digits in the dashboard. Google documents the same Wi-Fi case. Direct ZeroTier access depends on the device, network policy and Android listener bindings. No legacy adb tcpip or USB changes are used. ADB stays local to the worker. Use Reconnect with the current connection port after an address or port change.

To remove, first revoke the computer in the dashboard. Stop the worker and remove its RoamRun Worker shortcut from shell:startup on Windows. On macOS use launchctl bootout gui/$(id -u)/eu.roamrun.worker and remove ~/Library/LaunchAgents/eu.roamrun.worker.plist. Run the installed CLI with worker leave to remove only its dashboard registration. The device pairings are independent. Stop the worker before updating and run the verified installer again.

//! Local guidance only. The worker never changes firewall policy.
fn listed_as_allowed(list: &str, path: &str) -> bool {
    if path.is_empty() || path.contains(['\n', '\r']) {
        return false;
    }
    let mut lines = list.lines().map(str::trim).peekable();
    while let Some(line) = lines.next() {
        let Some((index, entry)) = line.split_once(':') else {
            continue;
        };
        if index.trim().parse::<usize>().is_err() {
            continue;
        }
        let Some(rest) = entry.trim_start().strip_prefix(path) else {
            continue;
        };
        // The verdict can be on the next line.
        let verdict = if rest.is_empty() {
            lines.peek().copied().unwrap_or_default()
        } else {
            rest.trim_start()
        };
        if let Some(value) = verdict.strip_prefix('(').and_then(|v| v.strip_suffix(')')) {
            return value
                .trim()
                .eq_ignore_ascii_case("Allow incoming connections");
        }
    }
    false
}

fn needs_review(state: &str, list: &str, path: &str) -> bool {
    state.to_ascii_lowercase().contains("enabled") && !listed_as_allowed(list, path)
}

#[cfg(target_os = "macos")]
const DIALOG: &str = r#"
set question to "Allow incoming connections for the RoamRun worker?"
set reason to "For iPhone pairing over Wi-Fi, this Mac needs to accept a connection from the phone. We couldn’t verify an Allow rule for this copy of roamrunctl."
set steps to "Review opens Network settings and selects the file in Finder. In Firewall → Options, add that file and choose Allow incoming connections. You can skip this for Android or existing pairings."
set msg to question & return & return & reason & return & return & steps
set rrChoice to display dialog msg with title "RoamRun" buttons {"Not Now", "Review Settings"} default button "Review Settings" cancel button "Not Now" giving up after 90
if not (gave up of rrChoice) then return button returned of rrChoice
"#;

#[cfg(target_os = "macos")]
pub(super) fn on_start() {
    use std::process::{Command, Stdio};
    use std::thread;

    fn query(flag: &str) -> Option<String> {
        let out = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
            .arg(flag)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    // Never hold up authenticated polling, including at login.
    let _ = thread::Builder::new().name("firewall-check".into()).spawn(|| {
        let Ok(exe) = std::env::current_exe().and_then(std::fs::canonicalize) else {
            return;
        };
        let Some(path) = exe.to_str() else { return };
        let Some(state) = query("--getglobalstate") else { return };
        let list = query("--listapps").unwrap_or_default();
        if !needs_review(&state, &list, path) {
            return;
        }
        eprintln!("For nearby iPhone pairing, check Allow incoming connections for {path} in System Settings → Network → Firewall → Options.");
        if std::env::var_os("SSH_CONNECTION").is_some() {
            return;
        }
        let response = Command::new("/usr/bin/osascript")
            .args(["-e", DIALOG])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        if response.is_ok_and(|r| r.status.success() && r.stdout == b"Review Settings\n") {
            let _ = Command::new("/usr/bin/open").arg("-R").arg(exe).output();
            let _ = Command::new("/usr/bin/open")
                .arg("x-apple.systempreferences:com.apple.Network-Settings.extension")
                .output();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORKER: &str = "/Applications/RoamRun.app/Contents/Helpers/roamrunctl";

    #[test]
    fn only_a_running_firewall_needs_review() {
        let on = "Firewall is enabled. (State = 1)";
        let allowed = format!("1 : {WORKER} (Allow incoming connections)");
        assert!(!needs_review(
            "Firewall is disabled. (State = 0)",
            "",
            WORKER
        ));
        assert!(!needs_review("", "", WORKER));
        assert!(!needs_review(on, &allowed, WORKER));
        assert!(needs_review(on, &allowed, "/private/other/roamrunctl"));
        assert!(needs_review(on, "", WORKER));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn dialog_compiles_without_showing_it() {
        let dir = std::env::temp_dir().join(format!("roamrun-dialog-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("prompt.scpt");
        let result = std::process::Command::new("/usr/bin/osacompile")
            .arg("-o")
            .arg(&file)
            .args(["-e", DIALOG])
            .output()
            .unwrap();
        let _ = std::fs::remove_file(file);
        let _ = std::fs::remove_dir(dir);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn exact_path_and_explicit_allow_are_required() {
        for entry in [
            "0 : /older/roamrunctl (Allow incoming connections)",
            "1 : /Applications/RoamRun.app (Allow incoming connections)",
            "1 : /Applications/RoamRun.app/Contents/Helpers/roamrunctl.old (Allow incoming connections)",
            "1 : /Applications/RoamRun.app/Contents/Helpers/roamrunctl (Block incoming connections)",
            "1 : /Applications/RoamRun.app/Contents/Helpers/roamrunctl\n2 : /other (Allow incoming connections)",
            "Application is permitted",
            "",
        ] {
            assert!(!listed_as_allowed(entry, WORKER));
        }
    }

    #[test]
    fn accepts_both_list_formats_and_spaces_in_path() {
        for path in [
            WORKER,
            "/Users/Test/Library/Application Support/RoamRun Worker/roamrunctl",
        ] {
            for separator in [" ", "\n\t"] {
                let list = format!("Total number of apps = 2\n0 : /other\n(Block incoming connections)\n1 : {path}{separator}( Allow incoming connections )\n");
                assert!(listed_as_allowed(&list, path));
            }
        }
    }
}

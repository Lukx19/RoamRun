//! A device code is displayed only in the worker's interactive terminal.
//! The URL fragment is consumed locally by the dashboard, never by the proxy.
use qrcodegen::{QrCode, QrCodeEcc};
use std::io::IsTerminal;

pub fn origin_ok(origin: &str) -> bool {
    if origin == "http://127.0.0.1:38444" || origin == "http://localhost:38444" {
        return true;
    }
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    let host = match authority.split_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok_and(|n| n != 0) => host,
        Some(_) => return false,
        None => authority,
    };
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn qr(origin: &str, pin: &str) -> Option<String> {
    if !origin_ok(origin) || pin.len() != 6 || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code = QrCode::encode_text(&format!("{origin}/#enroll={pin}"), QrCodeEcc::Medium).ok()?;
    let mut out = String::new();
    // Two pixels per terminal cell, including a four-module quiet zone.
    for y in (-4..code.size() + 4).step_by(2) {
        for x in -4..code.size() + 4 {
            out.push(match (code.get_module(x, y), code.get_module(x, y + 1)) {
                (true, true) => ' ',
                (true, false) => '▄',
                (false, true) => '▀',
                (false, false) => '█',
            });
        }
        out.push('\n')
    }
    Some(out)
}

pub fn show(origin: &str, pin: &str) -> bool {
    if !std::io::stderr().is_terminal() {
        return false;
    }
    let Some(image) = qr(origin, pin) else {
        return false;
    };
    note!("RoamRun  •  Scan with your phone or enter the PIN at {origin}\n{image}PIN  {} {}   (5 minutes)\nApprove this computer in the dashboard. Keep this window open.",&pin[..3],&pin[3..]);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_dashboard_origin_and_six_digits() {
        let text = qr("https://dashboard.example:444", "003491").unwrap();
        assert!(text.starts_with("████"));
        assert!(!text.contains("003491"));
        for bad in [
            "http://lab.example",
            "https://example.test/x",
            "https://user@site",
            "https://site#fragment",
            "https://x\n",
            "https://host:99999",
        ] {
            assert!(qr(bad, "123456").is_none());
        }
        assert!(qr("https://example.test", "12345x").is_none());
    }
}

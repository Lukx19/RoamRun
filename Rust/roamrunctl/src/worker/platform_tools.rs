//! Download Google Platform-Tools into this user's worker cache, only on request.
use super::{device, home, Result, INVALID, NET, STORAGE};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const VERSION: &str = "37.0.3";
struct Package {
    archive: &'static str,
    bytes: usize,
    sha: &'static str,
    files: &'static [(&'static str, &'static str)],
}

fn package() -> Option<Package> {
    match std::env::consts::OS {
        "windows" => Some(Package {
            archive: "win",
            bytes: 8188601,
            sha: "89d108360a3bf2924d3bea837239edaccc22fd6ff5befd3787c4348a9fe4f09d",
            files: &[
                (
                    "adb.exe",
                    "bae5ce98846b19caa74a34900850caa8b21d01976932b2ad83baeb5de5651aee",
                ),
                (
                    "AdbWinApi.dll",
                    "ed20abfb8b423029a2278d3947c1a1235774afd1b0e0e08405591e6f1d237a49",
                ),
                (
                    "AdbWinUsbApi.dll",
                    "ac658211ac7991ce581f4f2efff86358abdca8eb1bc0f38d7686cbf4215f7c1f",
                ),
            ],
        }),
        "macos" => Some(Package {
            archive: "darwin",
            bytes: 16597626,
            sha: "df21339b9371fef9b19264404338dc686f59a88a1dce634b963da344909001d6",
            files: &[(
                "adb",
                "a1c4253c2f7336dd3e600689aef1c451ca0c74a614ea8495a79058fcd7299de3",
            )],
        }),
        _ => None,
    }
}
pub(super) fn supported() -> bool {
    package().is_some()
}
fn root() -> Result<PathBuf> {
    Ok(home()?.join(format!("platform-tools-{VERSION}")))
}
fn matches(data: &[u8], hash: &str) -> bool {
    format!("{:x}", Sha256::digest(data)) == hash
}

impl Package {
    fn check(&self, dir: &Path) -> Result<PathBuf> {
        if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
            return Err(STORAGE);
        }
        for (file, hash) in self.files {
            let path = dir.join(file);
            if !fs::symlink_metadata(&path)
                .is_ok_and(|m| m.is_file() && m.len() <= 64 * 1024 * 1024)
                || !matches(&fs::read(path).map_err(|_| STORAGE)?, hash)
            {
                return Err(STORAGE);
            }
        }
        Ok(dir.join(self.files[0].0))
    }
    fn download(&self) -> Result<Vec<u8>> {
        let url = format!(
            "https://dl.google.com/android/repository/platform-tools_r{VERSION}-{}.zip",
            self.archive
        );
        let mut reply = super::https(Duration::from_secs(65))
            .get(url)
            .call()
            .map_err(|_| NET)?;
        if reply.status() != 200 {
            return Err(NET);
        }
        let bytes = reply
            .body_mut()
            .with_config()
            .limit(self.bytes as u64 + 1)
            .read_to_vec()
            .map_err(|_| NET)?;
        if bytes.len() != self.bytes || !matches(&bytes, self.sha) {
            return Err(INVALID);
        }
        Ok(bytes)
    }
}

pub(super) fn cached(verify: bool) -> Option<PathBuf> {
    let pkg = package()?;
    let dir = root().ok()?;
    if verify {
        return pkg.check(&dir).ok();
    }
    let file = dir.join(pkg.files[0].0);
    file.is_file().then_some(file)
}

pub(super) fn install() -> Result<()> {
    let pkg = package().ok_or(INVALID)?;
    if super::adb_path(true).is_some() {
        return Ok(());
    }
    let dir = root()?;
    let data = pkg.download()?;
    let stage = home()?.join(format!(
        "download-{:032x}",
        u128::from_le_bytes(super::random()?)
    ));
    fs::create_dir(&stage).map_err(|_| STORAGE)?;
    let result = (|| {
        let zip = stage.join("package.zip");
        device::own_whole(&zip, &data).map_err(|_| STORAGE)?;
        let mut extract = if cfg!(windows) {
            let sys = PathBuf::from(std::env::var_os("SystemRoot").ok_or(STORAGE)?);
            if !sys.is_absolute() {
                return Err(STORAGE);
            }
            let mut cmd = Command::new(sys.join("System32/tar.exe"));
            cmd.arg("-xf").arg(&zip).arg("-C").arg(&stage);
            cmd
        } else {
            let mut cmd = Command::new("/usr/bin/ditto");
            cmd.args(["-x", "-k"]).arg(&zip).arg(&stage);
            cmd
        };
        if !extract
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return Err(STORAGE);
        }
        let tools = stage.join("platform-tools");
        pkg.check(&tools)?;
        if dir.exists() {
            return Err(STORAGE);
        }
        fs::rename(tools, &dir).map_err(|_| STORAGE)?;
        pkg.check(&dir)?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&stage);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_changed_or_missing_files() {
        let dir = std::env::temp_dir().join(format!(
            "rr-tools-{:x}",
            u128::from_le_bytes(super::super::random().unwrap())
        ));
        fs::create_dir(&dir).unwrap();
        let package = Package {
            archive: "test",
            bytes: 3,
            sha: "",
            files: &[(
                "adb",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            )],
        };
        assert!(package.check(&dir).is_err());
        fs::write(dir.join("adb"), "abc").unwrap();
        assert!(package.check(&dir).is_ok());
        fs::write(dir.join("adb"), "changed").unwrap();
        assert!(package.check(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}

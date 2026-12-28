//! Package trusted worker files, never a caller-provided filename or URL.
//! The read-only worker mount is populated from verified release archives.
use crate::*;
use hyper::body::Bytes;
use std::{
    fs,
    io::{self, Cursor, Read, Write},
    sync::OnceLock,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn platform(target: &str) -> Res<&'static str> {
    match target {
        "windows-x64" => Ok("windows-x64"),
        "macos-arm64" => Ok("macos-arm64"),
        "macos-x64" => Ok("macos-x64"),
        _ => Err(DENY),
    }
}
const LIMIT: u64 = 24 * 1024 * 1024;
const WINDOWS: &str = "@echo off\r\ncd /d \"%~dp0\"\r\npowershell.exe -NoProfile -File \"%~dp0worker-windows.ps1\"\r\nif errorlevel 1 pause\r\n";

fn package(base: &Path, target: &str, profile: &Value) -> Res<Vec<u8>> {
    let dir = base.join(platform(target)?);
    let windows = target == "windows-x64";
    let (binary, script) = if windows {
        ("roamrunctl.exe", "worker-windows.ps1")
    } else {
        ("roamrunctl", "worker-mac.command")
    };
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let opt = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut total = 0;
    for name in [
        binary,
        script,
        "LICENSE",
        "THIRD-PARTY-LICENSES.txt",
        "REVISION",
    ] {
        let file = dir.join(name);
        let meta = fs::symlink_metadata(&file).map_err(|_| DENY)?;
        require(meta.is_file() && meta.len() > 0 && meta.len() <= LIMIT - total)?;
        total += meta.len();
        let mode = if name == binary || name == script {
            0o755
        } else {
            0o644
        };
        writer
            .start_file(name, opt.unix_permissions(mode))
            .map_err(|_| DENY)?;
        let src = fs::File::open(file).map_err(|_| DENY)?;
        require(io::copy(&mut src.take(meta.len()), &mut writer).map_err(|_| DENY)? == meta.len())?;
    }
    if windows {
        writer
            .start_file("Install RoamRun.cmd", opt)
            .map_err(|_| DENY)?;
        writer.write_all(WINDOWS.as_bytes()).map_err(|_| DENY)?;
    }
    writer
        .start_file("roamrun.json", opt.unix_permissions(0o600))
        .map_err(|_| DENY)?;
    writer
        .write_all(profile.to_string().as_bytes())
        .map_err(|_| DENY)?;
    Ok(writer.finish().map_err(|_| DENY)?.into_inner())
}
struct Download {
    data: Vec<u8>,
    _lease: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for Download {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}
pub async fn archive(target: &str, config: Value, origin: &str, single: bool) -> Res<Bytes> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let target = platform(target)?;
    let lease = SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(1)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| "busy")?;
    let profile = json!({"config":config,"origin":origin});
    let base = var("WORKERS", if single { "workers" } else { "/workers" });
    tokio::task::spawn_blocking(move || {
        let bytes = package(Path::new(&base), target, &profile)?;
        Ok(Bytes::from_owner(Download {
            data: bytes,
            _lease: lease,
        }))
    })
    .await
    .map_err(|_| DENY)?
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn download_only_contains_the_selected_install_files() {
        let base = tempfile::tempdir().unwrap();
        let path = base.path().join("windows-x64");
        fs::create_dir(&path).unwrap();
        let cfg = json!({"origin":"https://demo.invalid","config":{"name":"desk"}});
        for name in [
            "roamrunctl.exe",
            "worker-windows.ps1",
            "LICENSE",
            "THIRD-PARTY-LICENSES.txt",
            "REVISION",
            "other",
        ] {
            fs::write(path.join(name), name).unwrap();
        }
        assert!(package(base.path(), "../windows-x64", &cfg).is_err());
        let bytes = package(base.path(), "windows-x64", &cfg).unwrap();
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        assert_eq!(zip.len(), 7);
        assert!(zip.by_name("other").is_err());
        let read: Value = serde_json::from_reader(zip.by_name("roamrun.json").unwrap()).unwrap();
        assert_eq!(read, cfg)
    }
}

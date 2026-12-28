//! Dashboard-only replacement of one matching local record.
use super::{kept, open, own_file, read, Saved};
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::PathBuf;

pub(crate) struct Replacement {
    path: PathBuf,
    original: Vec<u8>,
}

impl Replacement {
    pub fn prepare(name: &str, ip: Ipv4Addr) -> Result<Self, String> {
        let Some((path, false)) = kept(name)? else {
            return Err("expected a local unsealed pairing".into());
        };
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            return Err("expected a regular pairing file".into());
        }
        let (saved, original) = read(name, &path, false)?;
        if saved.signer.is_some() || saved.ip != ip.to_string() || saved.v != 1 {
            return Err("pairing target changed".into());
        }
        Ok(Self { path, original })
    }

    pub fn check(&self, name: &str, ip: Ipv4Addr) -> Result<(), String> {
        let now = Self::prepare(name, ip)?;
        if now.path != self.path || now.original != self.original {
            return Err("saved pairing changed during replacement".into());
        }
        Ok(())
    }

    pub fn keep(
        &self,
        name: &str,
        ip: Ipv4Addr,
        port: u16,
        pairing: &str,
    ) -> Result<String, String> {
        self.verify_and_save(name, ip, port, pairing, |candidate| {
            open(candidate).map(drop)
        })?;
        Ok("Connection verified. Previous pairing backed up on this computer.".into())
    }

    pub(super) fn verify_and_save(
        &self,
        name: &str,
        ip: Ipv4Addr,
        port: u16,
        pairing: &str,
        verify: impl FnOnce(&Saved) -> Result<(), String>,
    ) -> Result<PathBuf, String> {
        let candidate = Saved {
            v: 1,
            name: name.into(),
            ip: ip.to_string(),
            port,
            pairing: pairing.into(),
            signer: None,
        };
        self.check(name, ip)?;
        verify(&candidate)?;
        let bytes = serde_json::to_vec_pretty(&candidate).map_err(|e| e.to_string())?;
        let nonce = u128::from_le_bytes(crate::hold::random()?);
        let backup = self.path.with_extension(format!("{nonce:032x}.bak"));
        let stage = backup.with_extension("tmp");
        let io = |e: std::io::Error| e.to_string();
        let lock = fs::OpenOptions::new()
            .write(true)
            .truncate(false)
            .create(true)
            .open(self.path.with_extension("replace-lock"))
            .map_err(io)?;
        lock.try_lock().map_err(|e| e.to_string())?;
        self.check(name, ip)?;
        let write = |path: &std::path::Path, data: &[u8]| {
            let mut file = own_file(path).map_err(io)?;
            file.write_all(data)
                .and_then(|_| file.sync_all())
                .map_err(io)
                .inspect_err(|_| {
                    drop(file);
                    let _ = fs::remove_file(path);
                })
        };
        write(&backup, &self.original)?;
        #[cfg(unix)]
        fs::File::open(self.path.parent().unwrap())
            .and_then(|dir| dir.sync_all())
            .map_err(io)?;
        write(&stage, &bytes)?;
        self.check(name, ip)
            .and_then(|_| fs::rename(&stage, &self.path).map_err(io))
            .inspect_err(|_| {
                let _ = fs::remove_file(&stage);
            })?;
        Ok(backup)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device;

    #[test]
    fn only_a_verified_replacement_changes_the_active_record() {
        let name = format!(
            "swap-{:x}",
            u128::from_le_bytes(crate::hold::random().unwrap())
        );
        let ip = Ipv4Addr::new(10, 77, 0, 4);
        assert!(Replacement::prepare(&name, ip).is_err());
        let saved = Saved {
            v: 1,
            name: name.clone(),
            ip: ip.to_string(),
            port: 1,
            pairing: "old".into(),
            signer: None,
        };
        let path = device::save(&saved, None).unwrap();
        let original = fs::read(&path).unwrap();
        assert!(device::free(&name).is_err());
        assert!(Replacement::prepare(&name, Ipv4Addr::LOCALHOST).is_err());
        let old = Replacement::prepare(&name, ip).unwrap();
        assert!(old
            .verify_and_save(&name, ip, 2, "new", |_| Err("offline".into()))
            .is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        let backup = old
            .verify_and_save(&name, ip, 2, "new", |s| {
                assert_eq!(s.pairing, "new");
                assert_eq!(fs::read(&path).unwrap(), original);
                Ok(())
            })
            .unwrap();
        assert_eq!(fs::read(&backup).unwrap(), original);
        assert_eq!(read(&name, &path, false).unwrap().0.pairing, "new");
        assert!(old
            .verify_and_save(&name, ip, 3, "stale", |_| Ok(()))
            .is_err());
        let current = Replacement::prepare(&name, ip).unwrap();
        let again = current
            .verify_and_save(&name, ip, 3, "third", |_| Ok(()))
            .unwrap();
        assert_ne!(again, backup);
        assert_eq!(fs::read(&backup).unwrap(), original);
        assert_eq!(read(&name, &again, false).unwrap().0.pairing, "new");
        for file in [backup, again, path.with_extension("replace-lock"), path] {
            fs::remove_file(file).unwrap();
        }
    }
}

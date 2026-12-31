use anyhow::{Context, Result};
use log::{info, warn};
use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const PIN_DIR: &str = "/sys/fs/bpf/hpc-ebpf-filter";
const STAGING_PREFIX: &str = "hpc-ebpf-filter-next-";
const BACKUP_PREFIX: &str = "hpc-ebpf-filter-old-";

fn pin_lock() -> io::Result<File> {
    // ProtectSystem=strict makes /run read-only in the service. Linux allows
    // advisory flock on a read-only bpffs directory FD; all invocations see
    // the same inode and serialize pin updates without creating a lockfile.
    let parent = Path::new(PIN_DIR)
        .parent()
        .expect("pin directory has a parent");
    let file = File::open(parent)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn rename_exchange(from: &Path, to: &Path) -> io::Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in staging path"))?;
    let to = CString::new(to.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in pin path"))?;
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn exchange_unsupported(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        code == libc::ENOSYS || code == libc::EINVAL || code == libc::EOPNOTSUPP
    })
}

fn publish_with_backup(staging: &Path, active: &Path, backup: &Path) -> io::Result<()> {
    fs::rename(active, backup)?;
    if let Err(error) = fs::rename(staging, active) {
        if let Err(rollback) = fs::rename(backup, active) {
            warn!(
                "Could not restore old BPF pin directory at {}: {} (old links remain pinned at {})",
                active.display(),
                rollback,
                backup.display()
            );
        }
        return Err(error);
    }
    Ok(())
}

fn unused_pin_dir(prefix: &str) -> io::Result<PathBuf> {
    let parent = Path::new(PIN_DIR)
        .parent()
        .expect("pin directory has a parent");
    for attempt in 0..100 {
        let path = parent.join(format!("{}{}-{}", prefix, std::process::id(), attempt));
        if !path.exists() {
            return Ok(path);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not find a unique BPF pin directory name",
    ))
}

fn remove_stale_pin_dirs() -> io::Result<()> {
    let parent = Path::new(PIN_DIR)
        .parent()
        .expect("pin directory has a parent");
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if (name.starts_with(STAGING_PREFIX) || name.starts_with(BACKUP_PREFIX))
            && entry.file_type()?.is_dir()
        {
            fs::remove_dir_all(entry.path())?;
            info!("Removed stale BPF pin directory {}", entry.path().display());
        }
    }
    Ok(())
}

pub fn unpin() -> Result<()> {
    let _lock = pin_lock().context("failed to lock BPF pins")?;
    let pin_dir = Path::new(PIN_DIR);
    if pin_dir.exists() {
        fs::remove_dir_all(pin_dir)?;
        info!("eBPF program unpinned from {}", PIN_DIR);
    } else {
        info!("No pinned eBPF program found at {}", PIN_DIR);
    }
    remove_stale_pin_dirs()?;
    Ok(())
}

/// Pins a complete new generation before replacing the active directory.
/// The lock is held for the lifetime of this transaction.
pub struct PendingPins {
    staging: PathBuf,
    committed: bool,
    _lock: File,
}

impl PendingPins {
    pub fn new() -> Result<Self> {
        let lock = pin_lock().context("failed to lock BPF pins")?;
        let parent = Path::new(PIN_DIR)
            .parent()
            .expect("pin directory has a parent");
        for attempt in 0..100 {
            let staging = parent.join(format!(
                "{}{}-{}",
                STAGING_PREFIX,
                std::process::id(),
                attempt
            ));
            match fs::create_dir(&staging) {
                Ok(()) => {
                    return Ok(Self {
                        staging,
                        committed: false,
                        _lock: lock,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        anyhow::bail!("could not create a unique BPF pin staging directory")
    }

    pub fn staging_dir(&self) -> &Path {
        &self.staging
    }

    pub fn commit(mut self) -> Result<()> {
        let pin_dir = Path::new(PIN_DIR);
        // libbpf caches each Link::pin() path, which remains the staging
        // pathname after rename. The loader never calls Link::unpin() on
        // these links; their kernel references come from the moved bpffs pins.
        let old_dir = if pin_dir.exists() {
            match rename_exchange(&self.staging, pin_dir) {
                Ok(()) => Some(self.staging.clone()),
                Err(exchange_error) if exchange_unsupported(&exchange_error) => {
                    // Some older kernels' bpffs supports rename but not
                    // RENAME_EXCHANGE. Both generations stay pinned during
                    // this fallback, even if the process exits between moves.
                    info!(
                        "Atomic BPF pin exchange unavailable ({}); using pinned backup",
                        exchange_error
                    );
                    let backup = unused_pin_dir(BACKUP_PREFIX)?;
                    publish_with_backup(&self.staging, pin_dir, &backup)
                        .context("failed to publish new BPF pins with backup")?;
                    Some(backup)
                }
                Err(error) => {
                    return Err(error)
                        .context("failed to exchange old and new BPF pin directories");
                }
            }
        } else {
            fs::rename(&self.staging, pin_dir).context("failed to move new BPF pins into place")?;
            None
        };

        // The active path now contains the complete new generation. If a
        // cleanup fails, keep running: both generations are still pinned.
        self.committed = true;
        if let Some(old_dir) = old_dir {
            match fs::remove_dir_all(&old_dir) {
                Ok(()) => {}
                Err(error) => warn!(
                    "Could not remove previous BPF pins at {}: {}",
                    old_dir.display(),
                    error
                ),
            }
        }
        if let Err(error) = remove_stale_pin_dirs() {
            warn!("Could not remove stale BPF pins: {}", error);
        }
        info!("Pinned complete eBPF filter at {}", PIN_DIR);
        Ok(())
    }
}

impl Drop for PendingPins {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Err(error) = fs::remove_dir_all(&self.staging) {
            warn!(
                "Could not remove incomplete BPF pins at {}: {}",
                self.staging.display(),
                error
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("hpc-ebpf-pin-test-{}-{unique}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn exchange_keeps_complete_generations() {
        let scratch = Scratch::new();
        let active = scratch.0.join("active");
        let staged = scratch.0.join("staged");
        fs::create_dir(&active).unwrap();
        fs::create_dir(&staged).unwrap();
        fs::write(active.join("old"), b"old").unwrap();
        fs::write(staged.join("new"), b"new").unwrap();

        rename_exchange(&staged, &active).unwrap();

        assert!(active.join("new").exists());
        assert!(staged.join("old").exists());
    }

    #[test]
    fn backup_fallback_keeps_old_generation_until_new_is_active() {
        let scratch = Scratch::new();
        let active = scratch.0.join("active");
        let staged = scratch.0.join("staged");
        let backup = scratch.0.join("backup");
        fs::create_dir(&active).unwrap();
        fs::create_dir(&staged).unwrap();
        fs::write(active.join("old"), b"old").unwrap();
        fs::write(staged.join("new"), b"new").unwrap();

        publish_with_backup(&staged, &active, &backup).unwrap();

        assert!(active.join("new").exists());
        assert!(backup.join("old").exists());
    }

    #[test]
    fn backup_fallback_rolls_back_if_staged_directory_is_missing() {
        let scratch = Scratch::new();
        let active = scratch.0.join("active");
        let staged = scratch.0.join("missing");
        let backup = scratch.0.join("backup");
        fs::create_dir(&active).unwrap();
        fs::write(active.join("old"), b"old").unwrap();

        assert!(publish_with_backup(&staged, &active, &backup).is_err());

        assert!(active.join("old").exists());
        assert!(!backup.exists());
    }
}

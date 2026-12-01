//! Process Singleton Locks, Workspace Root Confinement & Atomic State Writes
//!
//! Guarantees that AIS daemons (`ais serve`, `xtask compliance-daemon`, `xtask serve`)
//! and workspace caches strictly anchor to the canonical repository root with OS-level
//! advisory `flock`/`fcntl` mutual exclusion and crash-safe atomic writes.

use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Metadata written inside `.ais/locks/<role>.lock` while the process owns the lock.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingletonOwnerInfo {
    pub pid: u32,
    pub role: String,
    pub workspace_root: String,
    pub acquired_at_ms: u64,
}

/// Error returned when another active AIS process already holds the singleton lock.
#[derive(Debug, Clone)]
pub struct SingletonConflict {
    pub role: String,
    pub lock_path: PathBuf,
    pub owner: Option<SingletonOwnerInfo>,
    pub detail: String,
}

impl std::fmt::Display for SingletonConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(owner) = &self.owner {
            write!(
                f,
                "AIS singleton '{}' already held by PID {} (lock: {}, root: {})",
                self.role,
                owner.pid,
                self.lock_path.display(),
                owner.workspace_root
            )
        } else {
            write!(
                f,
                "AIS singleton '{}' lock conflict at {}: {}",
                self.role,
                self.lock_path.display(),
                self.detail
            )
        }
    }
}

impl std::error::Error for SingletonConflict {}

/// OS-kernel-backed process singleton guard using `std::fs::File::try_lock()`.
/// Dropping `_file` closes the file descriptor and explicitly unlocks the kernel lock.
pub struct AisProcessSingleton {
    _file: File,
    lock_path: PathBuf,
    role: String,
    workspace_root: PathBuf,
}

impl Drop for AisProcessSingleton {
    fn drop(&mut self) {
        #[allow(clippy::incompatible_msrv)]
        if let Err(err) = self._file.unlock() {
            eprintln!(
                "ais-singleton unlock warning ({}): {err}",
                self.lock_path.display()
            );
        }
    }
}

impl std::fmt::Debug for AisProcessSingleton {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AisProcessSingleton")
            .field("role", &self.role)
            .field("lock_path", &self.lock_path)
            .field("workspace_root", &self.workspace_root)
            .finish()
    }
}

impl AisProcessSingleton {
    /// Resolve the canonical workspace root and acquire the exclusive advisory lock
    /// at `<workspace_root>/.ais/locks/<role>.lock`.
    #[allow(clippy::result_large_err)]
    pub fn acquire(start: &Path, role: &str) -> Result<Self, SingletonConflict> {
        let workspace_root = crate::structure::find_workspace_root(start);
        let locks_dir = workspace_root.join(".ais/locks");
        if let Err(e) = std::fs::create_dir_all(&locks_dir) {
            return Err(SingletonConflict {
                role: role.to_string(),
                lock_path: locks_dir,
                owner: None,
                detail: format!("failed to create lock directory: {e}"),
            });
        }

        let safe_role: String = role
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let lock_path = locks_dir.join(format!("{safe_role}.lock"));

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| SingletonConflict {
                role: role.to_string(),
                lock_path: lock_path.clone(),
                owner: None,
                detail: format!("failed to open lock file: {e}"),
            })?;

        #[allow(clippy::incompatible_msrv)]
        if let Err(err) = file.try_lock() {
            let mut raw = String::new();
            let _ = file.seek(SeekFrom::Start(0));
            let _ = file.read_to_string(&mut raw);
            let owner = serde_json::from_str::<SingletonOwnerInfo>(raw.trim()).ok();
            return Err(SingletonConflict {
                role: role.to_string(),
                lock_path,
                owner,
                detail: format!("{err}"),
            });
        }

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let info = SingletonOwnerInfo {
            pid: std::process::id(),
            role: role.to_string(),
            workspace_root: workspace_root.display().to_string(),
            acquired_at_ms: now_ms,
        };
        if let Ok(payload) = serde_json::to_string_pretty(&info) {
            let _ = file.set_len(0);
            let _ = file.seek(SeekFrom::Start(0));
            let _ = file.write_all(payload.as_bytes());
            let _ = file.sync_data();
        }

        Ok(Self {
            _file: file,
            lock_path,
            role: role.to_string(),
            workspace_root,
        })
    }

    /// Inspect who currently owns the lock without acquiring it.
    pub fn probe(start: &Path, role: &str) -> Option<SingletonOwnerInfo> {
        let workspace_root = crate::structure::find_workspace_root(start);
        let lock_path = workspace_root
            .join(".ais/locks")
            .join(format!("{role}.lock"));
        let mut file = OpenOptions::new().read(true).open(&lock_path).ok()?;
        let mut raw = String::new();
        file.read_to_string(&mut raw).ok()?;
        serde_json::from_str::<SingletonOwnerInfo>(raw.trim()).ok()
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }
}

/// Crash-safe atomic write via sibling temporary file + `sync_all()` + `rename()`.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.tmp");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".{file_name}.tmp.{}.{nanos}", std::process::id());
    let tmp_path = path.with_file_name(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Some(parent) = path.parent() {
        let parent_dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(dir) = std::fs::File::open(parent_dir) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ais_process_singleton_blocks_duplicate_and_releases_on_drop() {
        let tmp = std::env::temp_dir().join(format!(
            "ais_singleton_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("ais.yaml"), "version: 1.0.0\n").unwrap();

        let guard1 = AisProcessSingleton::acquire(&tmp, "ais-serve").unwrap();
        let conflict = AisProcessSingleton::acquire(&tmp, "ais-serve");
        assert!(
            conflict.is_err(),
            "Concurrent second acquire on same workspace root must fail"
        );
        let err = conflict.unwrap_err();
        assert_eq!(err.owner.as_ref().map(|o| o.pid), Some(std::process::id()));

        drop(guard1);

        let guard2 = AisProcessSingleton::acquire(&tmp, "ais-serve");
        assert!(
            guard2.is_ok(),
            "Re-acquiring lock after previous guard dropped must succeed"
        );
        drop(guard2);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_atomic_write_bytes_replaces_cleanly_without_leftover_tmp() {
        let tmp = std::env::temp_dir().join(format!(
            "ais_atomic_write_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let target = tmp.join("cache/layer.json");
        atomic_write_bytes(&target, br#"{"v":1}"#).unwrap();
        atomic_write_bytes(&target, br#"{"v":2}"#).unwrap();

        assert_eq!(std::fs::read_to_string(&target).unwrap(), r#"{"v":2}"#);
        let entries: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1, "No leftover temp files allowed");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

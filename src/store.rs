use std::{fs, fs::OpenOptions, io::Write, path::Path};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

#[derive(Clone, Serialize, Deserialize)]
pub struct PersistentState {
    pub user_id: Uuid,
    pub passkeys: Vec<Passkey>,
}

impl PersistentState {
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.exists() {
            let metadata =
                fs::symlink_metadata(path).map_err(|e| format!("inspect state file: {e}"))?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err("state path must be a regular file, not a symlink".into());
            }
            let bytes = fs::read(path).map_err(|e| format!("read state file: {e}"))?;
            let state: Self =
                serde_json::from_slice(&bytes).map_err(|e| format!("parse state file: {e}"))?;
            restrict_file(path)?;
            Ok(state)
        } else {
            let state = Self {
                user_id: Uuid::new_v4(),
                passkeys: Vec::new(),
            };
            store(path, &state)?;
            Ok(state)
        }
    }
}

pub fn store(path: &Path, state: &PersistentState) -> Result<(), String> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        Some(_) => Path::new("."),
        None => return Err("state file must have a parent directory".to_owned()),
    };
    let created_parent = !parent.exists();
    fs::create_dir_all(parent).map_err(|e| format!("create state directory: {e}"))?;
    if created_parent {
        restrict_directory(parent)?;
    }

    let temp_path = path.with_extension(format!("tmp-{}", Uuid::new_v4().simple()));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temp_path)
            .map_err(|e| format!("create temporary state file: {e}"))?;
        serde_json::to_writer(&mut file, state).map_err(|e| format!("serialize state: {e}"))?;
        file.write_all(b"\n")
            .map_err(|e| format!("write state: {e}"))?;
        file.sync_all().map_err(|e| format!("sync state: {e}"))?;
        fs::rename(&temp_path, path).map_err(|e| format!("replace state file: {e}"))?;
        restrict_file(path)?;
        #[cfg(unix)]
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|e| format!("sync state directory: {e}"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("restrict state file permissions: {e}"))
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn restrict_directory(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("restrict state directory permissions: {e}"))
}

#[cfg(not(unix))]
fn restrict_directory(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{PersistentState, store};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn creates_and_reloads_state_atomically() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let first = PersistentState::load_or_create(&path).unwrap();
        let second = PersistentState::load_or_create(&path).unwrap();
        assert_eq!(first.user_id, second.user_id);
        assert!(second.passkeys.is_empty());
        store(&path, &second).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn state_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let nested_dir = dir.path().join("nested");
        let path = nested_dir.join("state.json");
        PersistentState::load_or_create(&path).unwrap();
        assert_eq!(
            fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn existing_parent_directory_permissions_are_preserved() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("state.json");
        PersistentState::load_or_create(&path).unwrap();
        assert_eq!(
            fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_state_files() {
        use std::os::unix::fs::symlink;
        let dir = tempdir().unwrap();
        let original = dir.path().join("original.json");
        let link = dir.path().join("link.json");
        fs::write(&original, b"{}").unwrap();
        symlink(&original, &link).unwrap();
        let err = PersistentState::load_or_create(&link).err().unwrap();
        assert!(err.contains("not a symlink"));
    }
}

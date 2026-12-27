use std::{
    collections::BTreeSet,
    fs,
    fs::OpenOptions,
    io::Write,
    num::NonZeroU16,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use crate::crypto::P256IdentityKey;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrolledHost {
    pub id: Uuid,
    pub name: String,
    pub agent_public_key: String,
    pub agent_fingerprint: String,
    #[serde(default)]
    pub require_passkey: bool,
    #[serde(default)]
    pub require_fresh_auth: bool,
    pub created_at_epoch_secs: u64,
}

/// A passkey plus the details shown when managing it.
///
/// The passkey is flattened so that state files written before the extra
/// fields existed still load.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredPasskey {
    #[serde(flatten)]
    pub key: Passkey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PersistentState {
    pub user_id: Uuid,
    pub passkeys: Vec<StoredPasskey>,
    #[serde(default)]
    pub hub_identity_pkcs8: Option<String>,
    #[serde(default)]
    pub local_host_id: Option<Uuid>,
    #[serde(default)]
    pub local_identity_pkcs8: Option<String>,
    #[serde(default)]
    pub hosts: Vec<EnrolledHost>,
    #[serde(default)]
    pub forward_ports: BTreeSet<NonZeroU16>,
}

impl PersistentState {
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        let mut state = if path.exists() {
            let bytes = read_private_file(path, "state")?;
            serde_json::from_slice(&bytes).map_err(|e| format!("parse state file: {e}"))?
        } else {
            Self {
                user_id: Uuid::new_v4(),
                passkeys: Vec::new(),
                hub_identity_pkcs8: None,
                local_host_id: None,
                local_identity_pkcs8: None,
                hosts: Vec::new(),
                forward_ports: BTreeSet::new(),
            }
        };

        let mut modified = !path.exists();
        if state.hub_identity_pkcs8.is_none() {
            let hub_key = P256IdentityKey::generate()?;
            state.hub_identity_pkcs8 = Some(hub_key.pkcs8_b64());
            modified = true;
        }
        if state.local_host_id.is_none() {
            state.local_host_id = Some(Uuid::new_v4());
            modified = true;
        }
        if state.local_identity_pkcs8.is_none() {
            let local_key = P256IdentityKey::generate()?;
            state.local_identity_pkcs8 = Some(local_key.pkcs8_b64());
            modified = true;
        }

        if modified {
            store_json(path, &state)?;
        }
        Ok(state)
    }

    /// The bare passkeys, as used for WebAuthn and by hosts.
    pub fn passkey_keys(&self) -> Vec<Passkey> {
        self.passkeys.iter().map(|stored| stored.key.clone()).collect()
    }

    pub fn hub_identity(&self) -> Result<P256IdentityKey, String> {
        let encoded = self
            .hub_identity_pkcs8
            .as_deref()
            .ok_or_else(|| "missing hub identity key in state".to_owned())?;
        P256IdentityKey::from_pkcs8_b64(encoded)
    }

    pub fn local_identity(&self) -> Result<P256IdentityKey, String> {
        let encoded = self
            .local_identity_pkcs8
            .as_deref()
            .ok_or_else(|| "missing local identity key in state".to_owned())?;
        P256IdentityKey::from_pkcs8_b64(encoded)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentState {
    pub host_id: Uuid,
    pub host_name: String,
    pub hub_url: String,
    pub hub_fingerprint: Option<String>,
    pub hub_ca_pem_path: Option<String>,
    pub hub_public_key: String,
    pub agent_pkcs8: String,
    pub origin: String,
    pub rp_id: String,
    pub require_passkey: bool,
    pub operator_user_id: Uuid,
    pub operator_passkeys: Vec<Passkey>,
}

impl AgentState {
    pub fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Err(format!(
                "agent state file {} does not exist; run `shellgate agent join` first",
                path.display()
            ));
        }
        let bytes = read_private_file(path, "agent state")?;
        serde_json::from_slice(&bytes).map_err(|e| format!("parse agent state file: {e}"))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        store_json(path, self)
    }

    pub fn identity_key(&self) -> Result<P256IdentityKey, String> {
        P256IdentityKey::from_pkcs8_b64(&self.agent_pkcs8)
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

pub fn store(path: &Path, state: &PersistentState) -> Result<(), String> {
    store_json(path, state)
}

fn read_private_file(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let metadata =
        fs::symlink_metadata(path).map_err(|e| format!("inspect {label} file: {e}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("state path must be a regular file, not a symlink".into());
    }
    let bytes = fs::read(path).map_err(|e| format!("read {label} file: {e}"))?;
    restrict_file(path)?;
    Ok(bytes)
}

pub fn store_json<T: Serialize>(path: &Path, state: &T) -> Result<(), String> {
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
    if path.exists() {
        let metadata =
            fs::symlink_metadata(path).map_err(|e| format!("inspect state file: {e}"))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err("state path must be a regular file, not a symlink".into());
        }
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
    use super::{AgentState, PersistentState, store};
    use crate::crypto::P256IdentityKey;
    use std::fs;
    use tempfile::tempdir;
    use uuid::Uuid;

    #[test]
    fn creates_and_reloads_state_atomically() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let first = PersistentState::load_or_create(&path).unwrap();
        let second = PersistentState::load_or_create(&path).unwrap();
        assert_eq!(first.user_id, second.user_id);
        assert_eq!(
            first.hub_identity().unwrap().public_key_bytes(),
            second.hub_identity().unwrap().public_key_bytes()
        );
        assert!(second.passkeys.is_empty());
        store(&path, &second).unwrap();
    }

    #[test]
    fn migrates_legacy_state_without_identity_keys() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let legacy_user = Uuid::new_v4();
        fs::write(
            &path,
            format!(r#"{{"user_id":"{legacy_user}","passkeys":[]}}"#),
        )
        .unwrap();
        let migrated = PersistentState::load_or_create(&path).unwrap();
        assert_eq!(migrated.user_id, legacy_user);
        assert!(migrated.hub_identity().is_ok());
        assert!(migrated.local_identity().is_ok());
    }

    #[test]
    fn agent_state_roundtrips_with_owner_only_permissions() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("agent.json");
        let key = P256IdentityKey::generate().unwrap();
        let state = AgentState {
            host_id: Uuid::new_v4(),
            host_name: "prod-1".to_owned(),
            hub_url: "https://shell.example.com".to_owned(),
            hub_fingerprint: Some("sha256:0011".to_owned()),
            hub_ca_pem_path: None,
            hub_public_key: key.public_key_b64(),
            agent_pkcs8: key.pkcs8_b64(),
            origin: "https://shell.example.com".to_owned(),
            rp_id: "shell.example.com".to_owned(),
            require_passkey: true,
            operator_user_id: Uuid::new_v4(),
            operator_passkeys: Vec::new(),
        };
        state.save(&path).unwrap();
        let reloaded = AgentState::load(&path).unwrap();
        assert_eq!(reloaded.host_name, "prod-1");
        assert!(reloaded.require_passkey);
        assert_eq!(
            reloaded.identity_key().unwrap().public_key_bytes(),
            key.public_key_bytes()
        );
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

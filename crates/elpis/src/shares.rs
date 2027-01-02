//! The host folders a box shares, read from its spec. The shim makes a virtio-fs device of each, and on Windows the
//! engine opens their files for it (`sys::ShareOpener`), so both must read the spec alike.

use anyhow::{Context, Result};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// sbx's annotation for folders shared from the host: a list of source, target and readOnly.
pub const POLICYBINDS: &str = "io.containerd.nerdbox.policybinds";

/// Tells the shim where the engine opens the shares' files for it. Without it, the shim opens them itself.
pub const PIPE_VAR: &str = "ELPIS_SHARE_PIPE";

#[derive(Clone, Debug, PartialEq)]
pub struct Share {
    /// The virtio-fs device's name
    pub tag: String,
    /// A folder on the host
    pub path: PathBuf,
    pub read_only: bool,
}

impl Share {
    /// What a mount in the spec shares, and for a single file, its name in that folder. None for a mount that isn't of
    /// something on the host.
    pub fn of(mount: &Value) -> Result<Option<(Share, Option<String>)>> {
        let source = mount["source"].as_str().unwrap_or_default();
        if mount["type"] != "bind" || !crate::sys::is_host_path(source) {
            return Ok(None);
        }
        let meta = std::fs::metadata(source).with_context(|| format!("bind mount source {source}"))?;
        let hash = Sha256::digest(mount["destination"].as_str().unwrap_or_default().as_bytes());
        let tag = hash[..8].iter().fold(String::from("bind-"), |tag, b| tag + &format!("{b:02x}"));
        let read_only = mount["options"].as_array().is_some_and(|o| o.iter().any(|o| o == "ro"));
        let source = Path::new(source);
        let (path, file) = if meta.is_dir() {
            (source.to_path_buf(), None)
        } else {
            (source.parent().map(Path::to_path_buf).unwrap_or_default(), Some(source.file_name().unwrap_or_default().to_string_lossy().into_owned()))
        };
        Ok(Some((Share { tag, path, read_only }, file)))
    }

    /// Every share of a box.
    pub fn of_spec(spec: &Value) -> Result<Vec<Share>> {
        let binds = spec["annotations"][POLICYBINDS].as_str().map(policy_mounts).transpose()?.unwrap_or_default();
        let mounts = spec["mounts"].as_array().into_iter().flatten().chain(&binds);
        mounts.filter_map(|m| Share::of(m).transpose()).map(|share| Ok(share?.0)).collect()
    }
}

/// The bind mounts that a policybinds annotation stands for.
pub fn policy_mounts(annotation: &str) -> Result<Vec<Value>> {
    let binds: Vec<Value> = serde_json::from_str(annotation).context("parsing policybinds")?;
    let mount = |b: &Value| {
        let (source, target) = (b["source"].as_str()?, b["target"].as_str()?);
        let how = if b["readOnly"].as_bool().unwrap_or(false) { "ro" } else { "rw" };
        Some(json!({ "destination": target, "type": "bind", "source": source, "options": ["rbind", how] }))
    };
    Ok(binds.iter().filter_map(mount).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boxs_shares_are_its_host_folders_only() {
        let dir = elpis_testdir::temp_dir("shares");
        let (ws, file) = (dir.join("ws"), dir.join("one").join("f.txt"));
        for d in [&ws, file.parent().unwrap()] {
            std::fs::create_dir(d).unwrap();
        }
        std::fs::write(&file, "").unwrap();
        let spec = json!({
            "annotations": { POLICYBINDS: json!([
                { "source": ws, "target": "/ws", "readOnly": true },
                { "target": "/nothing" },
            ]).to_string() },
            "mounts": [
                { "type": "proc", "source": "proc", "destination": "/proc" },
                { "type": "bind", "source": "resolv.conf", "destination": "/etc/resolv.conf" },
                { "type": "ext4", "source": dir.join("docker.img"), "destination": "/var/lib/docker" },
                { "type": "uds", "source": dir.join("s.sock"), "destination": "/run/s.sock" },
                { "type": "bind", "source": file, "destination": "/f.txt", "options": ["rbind", "rw"] },
            ],
        });
        let shares = Share::of_spec(&spec).unwrap();
        let got: Vec<_> = shares.iter().map(|s| (s.path.as_path(), s.read_only)).collect();
        assert_eq!(got, [(file.parent().unwrap(), false), (ws.as_path(), true)]);
        assert!(shares.iter().all(|s| s.tag.len() == 21) && shares[0].tag != shares[1].tag, "{shares:?}");
        assert_eq!(Share::of(&spec["mounts"][4]).unwrap().unwrap().1.as_deref(), Some("f.txt"));
        assert_eq!(Share::of_spec(&json!({})).unwrap(), []);
        let gone = json!({ "mounts": [{ "type": "bind", "source": dir.join("gone"), "destination": "/x" }] });
        assert!(Share::of_spec(&gone).unwrap_err().to_string().contains("gone"));
    }
}

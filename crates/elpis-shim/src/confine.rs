//! What a VM's process may touch on the host, once it is confined: the files of its own box and nothing else of yours.
//! libkrun handles everything the guest sends, so a flaw there is a flaw in this process. On Linux the process gives the
//! rest up itself ([`crate::host::confine`]); on Windows it is started without it ([`crate::host::start`]).

use crate::vm::{self, Disk, Sockets};
use crate::{rootfs_mounts, setup};
use std::path::{Path, PathBuf};

pub use elpis::sys::Access;

pub type Allowed = Vec<(PathBuf, Access)>;

/// How a VM's process is to be started, on an OS where that is when it's confined.
#[derive(Clone, Debug)]
#[allow(dead_code)] // on Linux nobody asks what is in it
pub enum Confinement {
    /// In the container of this name
    In(String),
    /// With all of this user's rights, and why
    None(String),
}

impl Confinement {
    /// As whoever started this shim asked.
    pub fn asked() -> Confinement {
        let none = |_| Confinement::None("it wasn't started by elpis, or for diagnosis".into());
        std::env::var(elpis::session::CONTAINER_VAR).map_or_else(none, Confinement::In)
    }

    /// After a process started like this ended with `status`: what is left to try, if that is why.
    pub fn instead(&self, status: std::process::ExitStatus) -> Option<Confinement> {
        (matches!(self, Confinement::In(_)) && status.code() == Some(NO_VMS_HERE)).then(|| Confinement::None(WINDOWS_TOO_OLD.into()))
    }
}

/// Why a VM's process isn't confined where a confined one may not run VMs
pub const WINDOWS_TOO_OLD: &str = "this version of Windows runs no VMs for a process that is";
/// How a confined process that may not run VMs ends, before there is anything of a guest in it.
pub const NO_VMS_HERE: i32 = 117;

/// For the box with this bundle, where it opens the files of its shares itself: [`own_files`], those, and the pipes of its
/// `container`.
pub fn for_box(bundle: &Path, sockets: &Sockets, container: &str) -> Allowed {
    let mut allowed = own_files(bundle, sockets);
    allowed.extend(elpis::pipe::folder(container).map(|dir| (dir, Access::Connect)));
    if let Ok(p) = setup::prepare(bundle, "", &rootfs_mounts(bundle).unwrap_or_default()) {
        allowed.extend(p.shares.into_iter().map(|s| (s.path, if s.read_only { Access::Read } else { Access::Write })));
    }
    allowed
}

/// The files that the box with this bundle is made of, and the engine's sockets for it. The engine has written what the VM is
/// made of before it starts us, so it is known before the Create request comes. Where it can't be read, less is allowed, and
/// Create says what is wrong.
pub fn own_files(bundle: &Path, sockets: &Sockets) -> Allowed {
    let mut allowed = vec![(bundle.to_path_buf(), Access::Read), (bundle.join("vm"), Access::Write)];
    allowed.extend([&sockets.rpc, &sockets.stream].iter().filter_map(|s| s.parent()).map(|dir| (dir.to_path_buf(), Access::Sockets)));
    let rootfs = rootfs_mounts(bundle).unwrap_or_default();
    // More than a few layers are one disk that names their files
    allowed.extend(rootfs.iter().filter(|m| m.kind == "erofs").map(|m| (PathBuf::from(&m.source), Access::Read)));
    if let Ok(p) = setup::prepare(bundle, "", &rootfs) {
        allowed.extend(for_disks(&p.disks));
        let sockets = p.nics.into_iter().map(|n| n.socket).chain(p.socket_forwards.into_iter().map(|f| f.host_path));
        allowed.extend(sockets.chain(std::env::var_os("TTRPC_ADDRESS").map(PathBuf::from)).map(|s| (s, Access::Connect)));
    }
    allowed.extend(guest());
    allowed
}

/// For the tools VM, which has its disks and a file for its console.
pub fn for_tool(disks: &[Disk], console: &Path) -> Allowed {
    let mut allowed = for_disks(disks);
    allowed.push((console.to_path_buf(), Access::Write));
    allowed.extend(guest());
    allowed
}

/// For `elpis-shim check`, which does with `folder` what a VM's process does with its box's: makes files and sockets in it.
pub fn for_check(folder: &Path) -> Allowed {
    let mut allowed = vec![(folder.to_path_buf(), Access::Write), (folder.to_path_buf(), Access::Sockets)];
    allowed.extend(guest());
    allowed
}

fn for_disks(disks: &[Disk]) -> Allowed {
    disks.iter().map(|d| (d.path.clone(), if d.read_only { Access::Read } else { Access::Write })).collect()
}

fn guest() -> Allowed {
    vm::guest_files().map(|(kernel, rootfs)| vec![(kernel, Access::Read), (rootfs, Access::Read)]).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_box_may_touch_its_own_files_only() {
        let work = elpis_testdir::temp_dir("allowed");
        let (bundle, ws, ro) = (work.join("bundle"), work.join("ws"), work.join("ro"));
        for dir in [&bundle, &ws, &ro] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let path = |p: &str| work.join(p).to_string_lossy().into_owned();
        let bind = |source: &Path, how: &str| json!({ "type": "bind", "source": source.to_string_lossy(), "destination": source.to_string_lossy(), "options": [how] });
        let spec = json!({ "mounts": [
            bind(&ws, "rw"), bind(&ro, "ro"),
            { "type": "ext4", "source": path("docker.img"), "destination": "/var/lib/docker", "options": [] },
            { "type": "uds", "source": path("tcp-1.sock"), "destination": "/run/host.sock" },
        ] });
        std::fs::write(bundle.join("config.json"), spec.to_string()).unwrap();
        let layers = (0..9).map(|n| json!({ "type": "erofs", "source": path(&format!("layer{n}")) }));
        let rootfs: Vec<_> = std::iter::once(json!({ "type": "ext4", "source": path("rwlayer.img") })).chain(layers).collect();
        std::fs::write(work.join("rootfs.json"), json!(rootfs).to_string()).unwrap();
        for n in 0..9 {
            std::fs::write(path(&format!("layer{n}")), [0; 512]).unwrap();
        }
        let sockets = Sockets { rpc: work.join("s/rpc.sock"), stream: work.join("s/stream.sock") };

        let allowed = for_box(&bundle, &sockets, "box");
        let of = |name: &str| allowed.iter().filter(|(p, _)| *p == work.join(name)).map(|(_, a)| *a).collect::<Vec<_>>();
        assert_eq!((of("ws"), of("ro")), (vec![Access::Write], vec![Access::Read]));
        assert_eq!((of("rwlayer.img"), of("docker.img")), (vec![Access::Write], vec![Access::Write]));
        assert!((0..9).all(|n| of(&format!("layer{n}")) == [Access::Read]), "the layers in the one disk: {allowed:?}");
        assert_eq!((of("bundle"), of("bundle/vm"), of("s")), (vec![Access::Read], vec![Access::Write], vec![Access::Sockets; 2]));
        assert_eq!(of("tcp-1.sock"), [Access::Connect]);
        assert!(!allowed.iter().any(|(p, _)| work.starts_with(p)), "nothing above the box's own: {allowed:?}");
        let own = own_files(&bundle, &sockets);
        assert!(own.iter().all(|(p, _)| *p != ws && *p != ro) && allowed.len() - own.len() == 2 + elpis::pipe::folder("box").iter().len(), "not the shares: {own:?}");

        // A spec that can't be used is Create's to report
        std::fs::write(bundle.join("config.json"), "{").unwrap();
        assert!(for_box(&bundle, &sockets, "box").iter().any(|(p, _)| *p == bundle));
    }
}

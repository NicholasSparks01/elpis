//! Everything that depends on the host's operating system. The rest of the engine and the `elpis` program call these
//! functions and never ask which OS they run on (a test below holds them to it), so another host is another file here.
//!
//! - `windows/`: Windows
//! - `unix/`: what every Unix has (terminals, signals, sockets, file locks); a macOS port would share it
//! - `linux.rs`: what only Linux has (`/proc`, the XDG folders, the desktop's keyring and terminals)

#[cfg(target_os = "linux")]
mod linux;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

/// CPU time used so far and private memory of a process. For the shim this is the VM: its vCPUs are
/// shim threads and guest RAM is shim memory.
#[derive(Clone, Copy, Debug)]
pub struct ProcessSample {
    /// Total kernel + user CPU time, in 100 ns units
    pub cpu_time: u64,
    pub private_bytes: u64,
    pub taken: std::time::Instant,
}

/// CPU use between two samples, as a percentage of the whole machine (all logical CPUs = 100%).
pub fn cpu_percent(before: &ProcessSample, after: &ProcessSample) -> f64 {
    let wall = after.taken.duration_since(before.taken).as_secs_f64();
    if wall <= 0.0 {
        return 0.0;
    }
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
    let used = after.cpu_time.saturating_sub(before.cpu_time) as f64 / 10_000_000.0;
    (used / wall / cpus * 100.0).clamp(0.0, 100.0)
}

/// What a VM's process may do with a file of the host, once it is confined.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Access {
    /// Read a file, or a folder and all in it
    Read,
    /// Read and change a file, or a folder and all in it
    Write,
    /// Make and remove sockets in a folder, and connect to them
    Sockets,
    /// Connect to a socket, or to any in a folder
    Connect,
}

/// `name` as an executable's file name on this OS.
pub fn exe_name(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

/// Copies the given (offset, length) ranges of `input` into the already sized `output`, leaving zeros unwritten.
fn copy_ranges(input: &mut File, output: &mut File, ranges: impl IntoIterator<Item = (u64, u64)>) -> io::Result<()> {
    let mut chunk = vec![0u8; 1 << 20];
    for (offset, length) in ranges {
        input.seek(SeekFrom::Start(offset))?;
        output.seek(SeekFrom::Start(offset))?;
        let mut left = length;
        while left > 0 {
            let n = left.min(chunk.len() as u64) as usize;
            input.read_exact(&mut chunk[..n])?;
            // Skip zero blocks, keeping them sparse
            if chunk[..n].iter().all(|&b| b == 0) {
                output.seek(SeekFrom::Current(n as i64))?;
            } else {
                output.write_all(&chunk[..n])?;
            }
            left -= n as u64;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                rust_files(&path, found);
            } else if path.extension().is_some_and(|x| x == "rs") {
                found.push(path);
            }
        }
    }

    /// What `text` has that ties it to an OS, outside its tests.
    fn os_specific(text: &str) -> Vec<String> {
        let code = text.split("#[cfg(test)]").next().unwrap();
        let marks = ["cfg(windows", "cfg(unix", "cfg(target_os", "cfg(not(", "cfg(any(", "cfg(all(", "cfg!(", "cfg_attr(", "std::os::", "tokio::net::windows", "tokio::net::unix", "windows_sys", "libc::"];
        let lines = code.lines().enumerate().filter(|(_, l)| !l.trim_start().starts_with("//"));
        lines.filter(|(_, l)| marks.iter().any(|m| l.contains(m))).map(|(i, l)| format!("{}: {}", i + 1, l.trim())).collect()
    }

    #[test]
    fn only_this_folder_knows_which_os_it_is() {
        assert_eq!(os_specific("fn a() {}\n#[cfg(windows)]\nfn b() {}\n").len(), 1, "the check finds nothing");
        assert!(os_specific("// cfg(windows)\n#[cfg(test)]\nmod tests { #[cfg(windows)] fn c() {} }").is_empty());
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        for part in ["elpis", "elpis-cli", "elpis-shim"] {
            rust_files(&crates.join(part).join("src"), &mut files);
        }
        // The shim has a folder of its own for what only a VM's process needs
        let exempt = [crates.join("elpis").join("src").join("sys"), crates.join("elpis-shim").join("src").join("host")];
        files.retain(|f| !exempt.iter().any(|dir| f.starts_with(dir)));
        assert!(files.len() > 30, "only found {} files", files.len());
        let found: Vec<String> = files.iter().flat_map(|f| os_specific(&std::fs::read_to_string(f).unwrap()).into_iter().map(|l| format!("{}:{l}", f.display()))).collect();
        assert!(found.is_empty(), "OS-specific code belongs in crates/elpis/src/sys or crates/elpis-shim/src/host:\n{}", found.join("\n"));
    }

    #[test]
    fn a_reused_process_id_is_not_the_process_that_was_noted_down() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let me = std::process::id();
        assert!(process_running_since(me, now));
        assert!(!process_running_since(me, now - 24 * 3600 * 1000), "this process didn't exist yesterday");
        assert!(!process_exists(0x7fff_fff0) && !process_running_since(0x7fff_fff0, now), "no such process");
        let started = process_started(me).unwrap();
        assert_eq!(process_started(me).unwrap(), started);
        assert_eq!(process_started(0x7fff_fff0), None);
    }

    #[test]
    fn this_process_and_machine_can_be_measured() {
        let before = sample_process(std::process::id()).unwrap();
        let spin = std::time::Instant::now();
        while spin.elapsed() < std::time::Duration::from_millis(200) {
            std::hint::black_box(0);
        }
        let after = sample_process(std::process::id()).unwrap();
        assert!(after.private_bytes > 0 && cpu_percent(&before, &after) > 0.0, "{before:?} {after:?}");
        let (total, available) = host_memory();
        assert!(available > 0 && available <= total, "{available} of {total}");
        let time = local_time();
        assert!(time.len() == 12 && time.as_bytes()[2] == b':' && time.as_bytes()[8] == b'.', "{time}");
    }

    #[test]
    fn ending_a_connection_frees_a_thread_stuck_sending() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _never_reads = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let writer = std::thread::spawn(move || while writer.write_all(&[0; 1 << 20]).is_ok() {});
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(!writer.is_finished(), "control: it has room to send");
        end_connection(&stream);
        let start = std::time::Instant::now();
        while !writer.is_finished() {
            assert!(start.elapsed().as_secs() < 5, "it is still stuck");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn a_sparse_copy_has_the_same_bytes_and_stays_small() {
        let dir = elpis_testdir::temp_dir("sparse");
        let (from, to) = (dir.join("from.img"), dir.join("to.img"));
        let mut file = File::create(&from).unwrap();
        mark_sparse(&file).unwrap();
        file.set_len(64 << 20).unwrap();
        for (at, data) in [(0u64, &b"start"[..]), (40 << 20, b"middle"), ((64 << 20) - 3, b"end")] {
            file.seek(SeekFrom::Start(at)).unwrap();
            file.write_all(data).unwrap();
        }
        file.sync_all().unwrap();
        sparse_copy(&from, &to).unwrap();
        assert!(std::fs::read(&from).unwrap() == std::fs::read(&to).unwrap(), "the copy differs");
        assert!(allocated_size(&to).unwrap() < 8 << 20, "{:?} bytes on disk", allocated_size(&to));
        // Nothing but a hole, and nothing at all
        for len in [1 << 20, 0] {
            File::create(&from).unwrap().set_len(len).unwrap();
            sparse_copy(&from, &to).unwrap();
            assert_eq!(std::fs::metadata(&to).unwrap().len(), len);
        }
        assert!(allocated_size(&dir.join("missing")).is_none());
    }

    #[test]
    fn a_claimed_file_is_refused_until_it_is_released() {
        let path = elpis_testdir::temp_dir("claim").join("x.lock");
        let held = claim_file(&path).unwrap().expect("nobody has it");
        assert!(claim_file(&path).unwrap().is_none() && file_in_use(&path));
        release_claim(held, &path);
        assert!(!path.exists() && !file_in_use(&path));
        std::fs::write(&path, "left by a dead process").unwrap();
        assert!(!file_in_use(&path));
        release_claim(claim_file(&path).unwrap().expect("a leftover isn't held"), &path);
    }
}

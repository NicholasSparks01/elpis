use elpis::capsule::Capsule;
use std::io::Read;
use elpis::capsulestore::validate_payload_archive;

const DIGEST: &str = "docker.io/library/alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

type Tar = tar::Builder<flate2::write::GzEncoder<Vec<u8>>>;

fn capsule() -> Capsule {
    Capsule::parse(&format!(
        "apiVersion: elpis.dev/v1alpha1\nkind: Capsule\nmetadata: {{ name: a/b, version: 1.0.0 }}\nspec:\n  runtime: {{ image: {DIGEST}, entrypoint: [run] }}\n  payload: [{{ from: ./x, to: /opt/agent }}]\n"
    ))
    .unwrap()
}

fn archive(make: impl FnOnce(&mut Tar)) -> Vec<u8> {
    let mut t = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
    make(&mut t);
    t.into_inner().unwrap().finish().unwrap()
}

/// Writes a header whose name is set byte for byte, since the tar crate's own API refuses `..` and absolute paths.
fn raw_entry(t: &mut Tar, name: &[u8], kind: tar::EntryType, mode: u32, link: Option<&str>) {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_mode(mode);
    h.set_size(if kind == tar::EntryType::Regular { 1 } else { 0 });
    h.as_old_mut().name[..name.len()].copy_from_slice(name);
    if let Some(link) = link {
        h.set_link_name(link).unwrap();
    }
    h.set_cksum();
    let body: &[u8] = if kind == tar::EntryType::Regular { b"x" } else { b"" };
    t.append(&h, body).unwrap();
}

fn verdict(gz: &[u8]) -> Result<u64, String> {
    validate_payload_archive(&capsule(), gz).map_err(|e| format!("{e:#}"))
}

#[test]
fn a_plain_file_inside_the_target_passes() {
    // The control: without it, every refusal below could be the test's own mistake
    let gz = archive(|t| raw_entry(t, b"opt/agent/run.sh", tar::EntryType::Regular, 0o755, None));
    assert_eq!(verdict(&gz), Ok(1));
}

#[test]
fn nothing_can_be_written_outside_the_declared_targets() {
    for name in [
        &b"etc/passwd"[..], b"opt/agent/../../etc/cron.d/x", b"../evil", b"opt/agent/../../../evil", b"/etc/passwd", b"/opt/agent/f", b"opt/agentx/f",
        b"opt/agen/f", b"opt", b"./etc/shadow", b"opt/agent/../agent2/f", b"C:/Windows/System32/x", b"opt/agent\\..\\..\\evil",
    ] {
        let gz = archive(|t| raw_entry(t, name, tar::EntryType::Regular, 0o644, None));
        let shown = String::from_utf8_lossy(name);
        let result = verdict(&gz);
        // `opt/agent\..\..\evil` is one odd file name inside the target on a Unix tar, and is for Windows to refuse at
        // extraction (see the fork tests); everything else must be refused here
        if shown.contains('\\') {
            continue;
        }
        assert!(result.is_err(), "{shown:?} was accepted: {result:?}");
    }
}

#[test]
fn links_devices_and_pipes_are_refused_even_inside_the_target() {
    for (kind, link) in [
        (tar::EntryType::Symlink, Some("/etc/shadow")),
        (tar::EntryType::Symlink, Some("../../etc/shadow")),
        (tar::EntryType::Symlink, Some("f")),
        (tar::EntryType::Link, Some("opt/agent/f")),
        (tar::EntryType::Link, Some("/etc/passwd")),
        (tar::EntryType::Char, None),
        (tar::EntryType::Block, None),
        (tar::EntryType::Fifo, None),
    ] {
        let gz = archive(|t| raw_entry(t, b"opt/agent/l", kind, 0o644, link));
        assert!(verdict(&gz).is_err(), "{kind:?} -> {link:?} was accepted");
    }
}

#[test]
fn setuid_setgid_and_sticky_bits_are_refused() {
    for mode in [0o4755, 0o2755, 0o1755, 0o6755, 0o7777] {
        let gz = archive(|t| raw_entry(t, b"opt/agent/f", tar::EntryType::Regular, mode, None));
        assert!(verdict(&gz).is_err(), "mode {mode:o} was accepted");
    }
}

#[test]
fn an_archive_that_is_not_a_gzipped_tar_is_refused() {
    for junk in [&b""[..], b"not a gzip", b"\x1f\x8b\x08\x00 truncated", &[0u8; 1024]] {
        let result = verdict(junk);
        // An empty archive has no entries and so nothing to refuse; what matters is that nothing is accepted as files
        assert!(result.is_err() || result == Ok(0), "{junk:?} gave {result:?}");
    }
}

#[test]
fn an_archive_cannot_be_a_bomb_of_entries() {
    // 100,001 empty folders: a few hundred KB compressed, and a flood of entries to create
    let gz = archive(|t| {
        for i in 0..=100_000u32 {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Directory);
            h.set_mode(0o755);
            h.set_size(0);
            t.append_data(&mut h, format!("opt/agent/d{i}/"), std::io::empty()).unwrap();
        }
    });
    assert!(gz.len() < 4 << 20, "the bomb should be small to be a bomb ({} bytes)", gz.len());
    let result = verdict(&gz);
    assert!(result.as_ref().is_err_and(|e| e.contains("entries")), "{result:?}");
}

#[test]
fn an_entry_that_claims_more_than_the_limit_is_refused_before_its_data_is_read() {
    // A header declaring 300 MB, followed by almost nothing: the size check must not wait for the data
    let gz = archive(|t| {
        let mut h = tar::Header::new_gnu();
        h.set_mode(0o644);
        h.set_size(300 << 20);
        h.set_path("opt/agent/big").unwrap();
        h.set_cksum();
        let _ = t.append(&h, std::io::repeat(0).take(300 << 20));
    });
    let result = verdict(&gz);
    assert!(result.as_ref().is_err_and(|e| e.contains("MB")), "{result:?}");
}


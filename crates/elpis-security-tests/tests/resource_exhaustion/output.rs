//! What a box prints. Its lines used to be collected whole, so one that never ended (`cat /dev/zero`) grew the host's
//! memory until the machine had none left.

use elpis::stdio::{LONGEST_LINE, Lines};
use elpis_security_tests::vm::TestBox;
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn a_line_that_never_ends_is_handed_on_in_bounded_parts() {
    let endless = tokio::io::repeat(0).take(64 << 20);
    let (mut lines, mut total) = (Lines::new(endless), 0);
    while let Some((text, _)) = lines.next().await.unwrap() {
        assert!(text.len() <= LONGEST_LINE, "{} bytes at once", text.len());
        total += text.len();
    }
    assert_eq!(total, 64 << 20, "nothing is lost");
}

#[test]
#[ignore = "boots a VM: needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn a_box_that_prints_without_end_cannot_grow_host_memory() {
    let b = TestBox::create("print", "alpine:3.20", &["--network", "deny"]);
    // The control: long lines and what follows them arrive as they were written
    let (out, code) = b.sh("head -c 100000 /dev/zero | tr '\\0' x; echo; echo after");
    assert!(code == 0 && out == format!("{}\nafter\n", "x".repeat(100_000)), "{} bytes, exit {code}", out.len());
    let grew = crate::network::growth_of(&b, "cat /dev/zero", 15);
    assert!(grew < 64, "the host process grew by {grew} MB while the box printed");
}

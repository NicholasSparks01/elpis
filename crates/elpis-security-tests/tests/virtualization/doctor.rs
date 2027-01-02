//! `elpis doctor` where boxes do run: it has to say so, and that their processes are confined.

use elpis_security_tests::vm;

#[test]
#[ignore = "needs WHP or KVM, the guest built and `cargo build --release` (see the crate README)"]
fn doctor_agrees_that_boxes_run_here() {
    let folders = || std::fs::read_dir(vm::home()).unwrap().count();
    let before = folders();
    let out = vm::run(&["doctor"]);
    let text = vm::text(&out);
    assert!(out.status.success() && text.contains("Boxes can run here"), "{text}");
    // The VM tests beside this one need the whole of it
    assert!(text.contains("ok       Confinement"), "{text}");
    assert_eq!(folders(), before, "it left something in the data folder");
}

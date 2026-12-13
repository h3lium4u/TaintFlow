use std::process::Command;

#[test]
fn subcommand_help_flags_exit_zero_without_blocking() {
    let exe = env!("CARGO_BIN_EXE_taintflow-cli");

    for (args, expected) in [
        (&["daemon", "--help"][..], "did_save"),
        (&["daemon", "-h"][..], "scan_workspace"),
        (&["gaps", "--help"][..], "gaps <path>"),
        (&["gaps", "-h"][..], "--limit"),
        (&["cache", "--help"][..], "cache compact"),
        (&["cache", "compact", "--help"][..], "--cache-dir"),
    ] {
        let out = Command::new(exe)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("failed to invoke {exe} {args:?}: {e}"));
        assert!(
            out.status.success(),
            "expected exit 0 for `{args:?}`, got {:?}",
            out.status.code()
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected),
            "expected `{expected}` in stdout for `{args:?}`, got:\n{stdout}"
        );
    }
}

//! Exercise the real uninstalled binary. No fixture acquires an entry group,
//! service identity or permission to operate hardware.
use std::os::unix::process::CommandExt;
use std::process::Command;

#[test]
fn backlight_worker_rejects_ordinary_launch_even_with_a_canonical_argv0() -> std::io::Result<()> {
    for case in 0..3 {
        let mut command = Command::new(env!("CARGO_BIN_EXE_linura-backlight-worker"));
        command
            .env_clear()
            .arg0("/usr/lib/linura/linura-backlight-worker");
        match case {
            1 => {
                command.arg("--brightness=80");
            }
            2 => {
                command.env("XDG_SESSION_ID", "c2");
            }
            _ => {}
        }
        let output = command.output()?;
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
    }
    Ok(())
}

#![forbid(unsafe_code)]

//! Unprivileged login-side negative probe. One fixed, read-only request.
fn probe() -> Result<(), String> {
    let client = linura_dbus::Authority1Client::connect().map_err(|_| "authority unavailable")?;
    linura_linux_session::supervise_backlight_probe(|remaining| {
        client
            .probe_own_backlight_absence(remaining)
            .map_err(|_| "empty inventory not confirmed".into())
    })
}

fn main() -> std::process::ExitCode {
    if std::env::args_os().len() == 1 && probe().is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

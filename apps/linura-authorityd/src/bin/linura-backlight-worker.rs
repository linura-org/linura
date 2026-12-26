#![forbid(unsafe_code)]

//! Dedicated original-session entry. Never parse caller arguments, emit
//! diagnostics containing native identity, or fall back to another service.
fn main() -> std::process::ExitCode {
    use linura_authorityd::original_user_backlight::{
        OriginalUserBacklightError, serve_backlight_identity_once,
    };
    match serve_backlight_identity_once() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(OriginalUserBacklightError::Entry(error)) => std::process::ExitCode::from(error as u8),
        Err(_) => std::process::ExitCode::FAILURE,
    }
}

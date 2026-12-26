//! One socket-activated observer. The service identity selects the permitted
//! mode. Neither mode accepts paths, arbitrary queries or execution grants.
#![forbid(unsafe_code)]
use linura_linux_observation::removable_storage_native::{
    observe_mount_record, observe_quarantine,
};

fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    let result = match (args.next(), args.next()) {
        (None, None) => observe_mount_record(),
        (Some(mode), None) if mode == "--quarantine" => observe_quarantine(),
        _ => return std::process::ExitCode::FAILURE,
    };
    if result.is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

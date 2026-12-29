//! Offline removal stays available even when the inference executable is damaged.
fn main() -> std::process::ExitCode {
    if std::env::args_os().skip(1).eq(["--version"]) {
        println!("dissect3d-maintenance {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    dissect3d_engine::uninstall_data(true)
}

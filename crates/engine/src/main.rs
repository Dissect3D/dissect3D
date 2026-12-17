use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    // A probe child queries the driver and exits before any runtime exists.
    let mut args = std::env::args_os().skip(1);
    if args
        .next()
        .is_some_and(|flag| flag == dissect3d_engine::INTERNAL_DEVICE_PROBE_FLAG)
        && args.next().is_none()
    {
        return dissect3d_engine::run_internal_device_probe();
    }
    serve()
}

#[tokio::main]
async fn serve() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(flag) = args.next() else {
        eprintln!("engine requires --data-root ABSOLUTE_PATH");
        return ExitCode::from(2);
    };
    if flag == "--help" {
        println!("Usage: dissect3d-engine --data-root ABSOLUTE_PATH");
        return ExitCode::SUCCESS;
    }
    if flag != "--data-root" {
        eprintln!("engine accepts only --data-root ABSOLUTE_PATH");
        return ExitCode::from(2);
    }
    let Some(path) = args.next() else {
        eprintln!("engine requires an absolute data root");
        return ExitCode::from(2);
    };
    if args.next().is_some() {
        eprintln!("engine accepts only --data-root ABSOLUTE_PATH");
        return ExitCode::from(2);
    }
    let data_root = PathBuf::from(path);
    if let Err(error) = dissect3d_engine::run_engine_with_native_probe(&data_root).await {
        eprintln!("engine startup or service failure: {}", error.safe_code());
        // Return through the runtime so any remaining owned native cleanup
        // can finish even after the engine reported a failed shutdown.
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

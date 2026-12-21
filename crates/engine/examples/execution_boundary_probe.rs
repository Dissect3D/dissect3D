//! One controlled observation per process, never a shipping command.

use std::{
    env,
    io::{self, Read},
    path::PathBuf,
    process::ExitCode,
};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let op = args.next().ok_or("missing operation")?;
    if op == "--sample" {
        let marker = PathBuf::from(args.next().ok_or("missing sample path")?);
        let free: u64 = if marker.try_exists()? {
            4_000_000_000
        } else {
            14_000_000_000
        };
        let sample = serde_json::json!({
            "probe_version": "1.0",
            "status": "ok",
            "error_code": null,
            "devices": [{
                "device_id": "cuda:0",
                "accelerator_kind": "cuda",
                "name": "Fixture GPU",
                "driver_or_os_version": "566.14",
                "memory_model": "discrete_vram",
                "memory": {
                    "total_bytes": 17_179_869_184_u64,
                    "driver_free_bytes": free,
                    "total_unified_bytes": null,
                    "recommended_working_set_bytes": null,
                    "current_allocated_bytes": null
                }
            }]
        });
        println!("{sample}");
        return Ok(());
    }

    if args.next().as_deref() != Some(std::ffi::OsStr::new("--data-root")) {
        return Err("missing --data-root".into());
    }
    let root = PathBuf::from(args.next().ok_or("missing path")?);
    if args.next().is_some() || !root.is_absolute() || root.read_dir()?.next().is_some() {
        return Err("expected an empty absolute directory".into());
    }

    let mut input = Vec::new();
    io::stdin().take(4097).read_to_end(&mut input)?;
    if input.len() > 4096 {
        return Err("oversized probe".into());
    }

    let output = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?
        .block_on(dissect3d_engine::observe_execution_boundary(
            op.to_str().ok_or("invalid operation")?,
            &root,
            &input,
        ))?;
    println!("{output}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("boundary probe failed: {err}");
            ExitCode::FAILURE
        }
    }
}

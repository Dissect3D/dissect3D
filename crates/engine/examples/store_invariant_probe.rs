//! Exercise Store invariants and migration recovery on disposable data roots.

use std::{env, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let operation = args.next().ok_or("missing verb")?;
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--data-root")) {
        return Err("missing root".into());
    }
    let root = PathBuf::from(args.next().ok_or("missing root")?);

    if operation == "migrate" {
        let result = migrate(&root, args)?;
        println!("{result}");
        return Ok(());
    }

    let case = match args.next() {
        Some(flag) if flag == "--case" => Some(
            args.next()
                .ok_or("missing case")?
                .into_string()
                .map_err(|_| "case")?,
        ),
        None => None,
        _ => return Err("invalid arguments".into()),
    };
    if args.next().is_some() {
        return Err("extra arguments".into());
    }

    let result = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?
        .block_on(dissect3d_engine::observe_store(
            operation.to_str().ok_or("verb")?,
            &root,
            case.as_deref(),
        ))?;
    println!("{result}");
    Ok(())
}

fn migrate(
    root: &std::path::Path,
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--target-version")) {
        return Err("missing target".into());
    }
    let target = args.next().ok_or("target")?;
    let (fault, pause) = match args.next() {
        Some(flag) if flag == "--fault" => (
            Some(
                args.next()
                    .ok_or("fault")?
                    .into_string()
                    .map_err(|_| "fault")?,
            ),
            None,
        ),
        Some(flag) if flag == "--pause-after-first-write" => {
            (None, Some(PathBuf::from(args.next().ok_or("pause")?)))
        }
        None => (None, None),
        _ => return Err("invalid migration arguments".into()),
    };
    if args.next().is_some() {
        return Err("extra arguments".into());
    }
    dissect3d_engine::observe_migration(root, target.to_str().ok_or("target")?, fault, pause)
}

//! Bound concurrent Windows metadata reads within one installation check.
//! Each member still goes through the platform's sealed reader. All readers
//! join before namespace verification or release of the launch check permit.

use dissect3d_platform::PlatformError;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{Builder, ScopedJoinHandle};

const READERS: usize = 6;
type Failure = Option<(usize, PlatformError)>;

pub(super) fn verify_members(
    count: usize,
    cancelled: &AtomicBool,
    check: impl Fn(usize) -> Result<(), PlatformError> + Sync,
) -> Result<(), PlatformError> {
    // Avoid spawning readers for small packages. Independent opens dominate
    // on large Windows wheel trees with tens of thousands of small members.
    if count < 1024 {
        return (0..count).try_for_each(check);
    }
    let stop_at = AtomicUsize::new(count);
    let read = |offset| {
        for i in (offset..count).step_by(READERS) {
            if cancelled.load(Ordering::Acquire) {
                return Some((count, PlatformError::Busy));
            }
            if i >= stop_at.load(Ordering::Relaxed) {
                break;
            }
            if let Err(error) = check(i) {
                // Finish earlier members to preserve serial error precedence.
                stop_at.fetch_min(i, Ordering::Relaxed);
                return Some((i, error));
            }
        }
        None
    };
    std::thread::scope(|scope| {
        run_readers(read, |offset| {
            Builder::new().spawn_scoped(scope, move || read(offset))
        })
    })
}

fn run_readers<'scope>(
    read: impl Fn(usize) -> Failure,
    spawn: impl Fn(usize) -> std::io::Result<ScopedJoinHandle<'scope, Failure>>,
) -> Result<(), PlatformError> {
    // Thread capacity says nothing about installed integrity. The caller
    // owns offset zero and any offsets we could not assign to helpers.
    let readers: Vec<_> = (1..READERS)
        .map_while(|offset| spawn(offset).ok())
        .collect();
    let mut failure = std::iter::once(0)
        .chain(readers.len() + 1..READERS)
        .filter_map(read)
        .min_by_key(|(i, _)| *i);
    for reader in readers {
        if let Some((i, error)) = reader.join().map_err(|_| PlatformError::Io)?
            && failure.is_none_or(|(first, _)| i < first)
        {
            failure = Some((i, error));
        }
    }
    failure.map_or(Ok(()), |(_, error)| Err(error))
}

#[cfg(test)]
#[path = "installed_readers_tests.rs"]
mod tests;

use super::*;
use std::collections::HashSet;
use std::sync::{Mutex, atomic::AtomicUsize};

#[test]
fn unavailable_reader_leaves_remaining_offsets_to_caller() {
    for limit in [0, 2] {
        let counts = [const { AtomicUsize::new(0) }; READERS];
        let read = |offset: usize| {
            counts[offset].fetch_add(1, Ordering::Relaxed);
            None
        };
        let result = std::thread::scope(|scope| {
            run_readers(read, |offset| {
                if offset > limit {
                    Err(std::io::ErrorKind::WouldBlock.into())
                } else {
                    Builder::new().spawn_scoped(scope, move || read(offset))
                }
            })
        });
        assert_eq!(result, Ok(()));
        assert!(counts.iter().all(|n| n.load(Ordering::Relaxed) == 1));
    }
}

#[test]
fn large_inventory_uses_bounded_readers_and_visits_every_member_once() {
    let seen = Mutex::new((HashSet::new(), vec![0_u8; 1027]));
    verify_members(1027, &AtomicBool::new(false), |i| {
        let mut seen = seen.lock().unwrap();
        seen.0.insert(std::thread::current().id());
        seen.1[i] += 1;
        Ok(())
    })
    .unwrap();
    let (threads, counts) = seen.into_inner().unwrap();
    assert!((2..=6).contains(&threads.len()));
    assert!(counts.iter().all(|count| *count == 1));
}

#[test]
fn earliest_failure_in_inventory_order_wins() {
    let result = verify_members(1027, &AtomicBool::new(false), |i| match i {
        17 => Err(PlatformError::InvalidFile),
        18 => Err(PlatformError::Io),
        _ => Ok(()),
    });
    assert_eq!(result, Err(PlatformError::InvalidFile));
}

#[test]
fn cancellation_stops_scheduling_and_cannot_pass_verification() {
    let cancel = AtomicBool::new(false);
    let count = AtomicUsize::new(0);
    let result = verify_members(1027, &cancel, |_| {
        count.fetch_add(1, Ordering::Relaxed);
        cancel.store(true, Ordering::Release);
        Ok(())
    });
    assert_eq!(result, Err(PlatformError::Busy));
    assert!(count.load(Ordering::Relaxed) <= 6);
}

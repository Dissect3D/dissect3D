use super::*;
use std::os::unix::process::CommandExt;

#[test]
fn enoent_from_pidfd_open_requires_an_identity_recheck() {
    let mut identity = current_process_identity().unwrap();
    let pid = rustix::process::Pid::from_raw(i32::try_from(identity.pid).unwrap()).unwrap();
    assert_eq!(
        pidfd_open_error(rustix::io::Errno::NOENT, pid, &identity),
        PlatformError::Io
    );

    identity.start_marker.push_str("-old");
    assert_eq!(
        pidfd_open_error(rustix::io::Errno::NOENT, pid, &identity),
        PlatformError::NotFound
    );
}

#[test]
fn restart_watcher_refuses_absence_when_a_reaped_leader_still_has_group_members() {
    let mut leader = Command::new("/bin/sh")
        .args(["-c", "sleep 30 & exit 0"])
        .process_group(0)
        .spawn()
        .unwrap();
    let identity = ProcessIdentity {
        pid: leader.id(),
        start_marker: process_start_marker(leader.id()).unwrap(),
    };
    leader.wait().unwrap();

    let group = rustix::process::Pid::from_raw(i32::try_from(identity.pid).unwrap()).unwrap();
    let group_present = rustix::process::test_kill_process_group(group);
    let verdict = ProcessWatcher::new_terminable(&identity).err();
    let reaped = pidfd_open_error(rustix::io::Errno::SRCH, group, &identity);
    rustix::process::kill_process_group(group, rustix::process::Signal::KILL).unwrap();

    assert_eq!(group_present, Ok(()));
    assert_eq!(verdict, Some(PlatformError::Io));
    assert_eq!(reaped, PlatformError::Io);
}

use super::*;
use dissect3d_api::PlatformInfo;

#[test]
fn reuse_requires_both_local_os_and_architecture() {
    let mut platform = PlatformInfo {
        os: std::env::consts::OS.into(),
        architecture: std::env::consts::ARCH.into(),
    };
    let status = UpdateStatus {
        check_state: UpdateCheckState::UpdateAvailable,
        channel: DEFAULT_CHANNEL.into(),
        latest_version: Some("0.1.1".into()),
        checked_at_ms: Some(100),
        release_notes_url: Some(format!("{ALLOWED_RELEASE_ORIGIN}tag/v0.1.1")),
    };
    assert_eq!(observed_status(&platform, Some(&status)), Some(&status));
    platform.architecture = "other".into();
    assert_eq!(observed_status(&platform, Some(&status)), None);
    platform.architecture = std::env::consts::ARCH.into();
    platform.os = "other".into();
    assert_eq!(observed_status(&platform, Some(&status)), None);
}

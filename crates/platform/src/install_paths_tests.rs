use super::*;
use std::ffi::OsStr;

#[test]
fn windows_install_root_uses_absolute_local_app_data() {
    #[cfg(windows)]
    {
        let root =
            canonical_windows_install_root(Some(OsStr::new(r"C:\Users\alice\AppData\Local")))
                .expect("absolute LOCALAPPDATA resolves");
        assert_eq!(
            root,
            PathBuf::from(r"C:\Users\alice\AppData\Local").join("Dissect3D")
        );
    }
    assert_eq!(
        canonical_windows_install_root(None),
        Err(PlatformError::InvalidPath)
    );
    assert_eq!(
        canonical_windows_install_root(Some(OsStr::new(""))),
        Err(PlatformError::InvalidPath)
    );
    assert_eq!(
        canonical_windows_install_root(Some(OsStr::new("relative\\dir"))),
        Err(PlatformError::InvalidPath)
    );
}

#[test]
fn macos_install_root_uses_absolute_home() {
    #[cfg(unix)]
    {
        let root =
            canonical_macos_install_root(Some(OsStr::new("/Users/alice"))).expect("absolute HOME");
        assert_eq!(
            root,
            PathBuf::from("/Users/alice/Library/Application Support/Dissect3D")
        );
    }
    assert_eq!(
        canonical_macos_install_root(None),
        Err(PlatformError::InvalidPath)
    );
    assert_eq!(
        canonical_macos_install_root(Some(OsStr::new(""))),
        Err(PlatformError::InvalidPath)
    );
    assert_eq!(
        canonical_macos_install_root(Some(OsStr::new("relative/home"))),
        Err(PlatformError::InvalidPath)
    );
}

#[test]
fn linux_install_root_ignores_relative_or_empty_xdg_and_rejects_missing_home() {
    #[cfg(unix)]
    {
        let from_xdg = canonical_linux_install_root(
            Some(OsStr::new("/var/tmp/xdg")),
            Some(OsStr::new("/home/alice")),
        )
        .expect("absolute XDG_DATA_HOME wins");
        assert_eq!(from_xdg, PathBuf::from("/var/tmp/xdg/dissect3d"));

        let fallback_empty =
            canonical_linux_install_root(Some(OsStr::new("")), Some(OsStr::new("/home/alice")))
                .expect("empty XDG_DATA_HOME falls back to HOME");
        assert_eq!(
            fallback_empty,
            PathBuf::from("/home/alice/.local/share/dissect3d")
        );

        let fallback_relative = canonical_linux_install_root(
            Some(OsStr::new("relative/xdg")),
            Some(OsStr::new("/home/alice")),
        )
        .expect("relative XDG_DATA_HOME falls back to HOME");
        assert_eq!(
            fallback_relative,
            PathBuf::from("/home/alice/.local/share/dissect3d")
        );

        let parent_traversal = canonical_linux_install_root(
            Some(OsStr::new("/var/tmp/../xdg")),
            Some(OsStr::new("/home/alice")),
        )
        .expect("parent-dir XDG_DATA_HOME is ignored in favor of HOME");
        assert_eq!(
            parent_traversal,
            PathBuf::from("/home/alice/.local/share/dissect3d")
        );
    }

    assert_eq!(
        canonical_linux_install_root(Some(OsStr::new("relative/xdg")), None),
        Err(PlatformError::InvalidPath)
    );
    assert_eq!(
        canonical_linux_install_root(None, Some(OsStr::new("relative/home"))),
        Err(PlatformError::InvalidPath)
    );
    assert_eq!(
        canonical_linux_install_root(None, None),
        Err(PlatformError::InvalidPath)
    );
}

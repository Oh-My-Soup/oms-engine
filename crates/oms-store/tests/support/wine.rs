//! Wine runs most Windows tests, but it has no `AppContainer`, so every native module is refused
//! there, and its test container has no Cargo.

use std::path::Path;

/// Whether to leave out a test that starts a native module or builds a component. On a real
/// Windows system such a test has to pass.
pub(crate) fn is_wine() -> bool {
    cfg!(windows) && Path::new(r"C:\windows\system32\winecfg.exe").exists()
}

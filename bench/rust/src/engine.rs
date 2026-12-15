//! Confirms the process loaded the engine the caller named.
use std::ffi::{CStr, c_char, c_void};
use std::path::Path;

#[repr(C)]
struct DlInfo {
    dli_fname: *const c_char,
    dli_fbase: *mut c_void,
    dli_sname: *const c_char,
    dli_saddr: *mut c_void,
}

const RTLD_DEFAULT: *mut c_void = -2isize as *mut c_void;

unsafe extern "C" {
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dladdr(addr: *const c_void, info: *mut DlInfo) -> i32;
}

/// Initialises the engine and panics unless the image the loader mapped is
/// `want`, so every number comes from that engine and not a stray build.
pub fn check(want: &str) -> String {
    cipherbird::init();
    assert_eq!(cipherbird::abi_major(), 4, "engine C ABI major version");
    let loaded = unsafe {
        let sym = dlsym(RTLD_DEFAULT, c"cipherbird_version".as_ptr());
        assert!(!sym.is_null(), "cipherbird_version is not loaded");
        let mut info = DlInfo {
            dli_fname: std::ptr::null(),
            dli_fbase: std::ptr::null_mut(),
            dli_sname: std::ptr::null(),
            dli_saddr: std::ptr::null_mut(),
        };
        assert!(dladdr(sym, &mut info) != 0, "dladdr failed");
        CStr::from_ptr(info.dli_fname).to_string_lossy().into_owned()
    };
    let got = Path::new(&loaded).canonicalize().expect("loaded engine path");
    let wanted = Path::new(want).canonicalize().expect("CIPHERBIRD_LIBRARY path");
    assert_eq!(got, wanted, "loaded a different engine");
    wanted.display().to_string()
}

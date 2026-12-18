//! Plain C ABI for NDK code. Returns 0 on success or a negative status.

use crate::error;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Reads the ESP SPI into `*out`.
///
/// # Safety
/// `packet` must be valid for `len` bytes, `out` valid for one `u32` write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn minivpn_esp_spi(packet: *const u8, len: usize, out: *mut u32) -> i32 {
    unsafe { read_u32(packet, len, out, esp::spi) }
}

/// Reads the ESP sequence number into `*out`.
///
/// # Safety
/// See `minivpn_esp_spi`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn minivpn_esp_sequence(packet: *const u8, len: usize, out: *mut u32) -> i32 {
    unsafe { read_u32(packet, len, out, esp::sequence) }
}

/// NUL-terminated crate version; static, do not free.
#[unsafe(no_mangle)]
pub extern "C" fn minivpn_version() -> *const core::ffi::c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

unsafe fn read_u32(
    packet: *const u8,
    len: usize,
    out: *mut u32,
    f: fn(&[u8]) -> Option<u32>,
) -> i32 {
    if out.is_null() || (packet.is_null() && len != 0) {
        return error::ERR_NULL_ARG;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let bytes: &[u8] = if len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(packet, len) }
        };
        match f(bytes) {
            Some(v) => {
                unsafe { out.write(v) };
                error::OK
            }
            None => error::ERR_NO_VALUE,
        }
    }))
    .unwrap_or(error::ERR_PANIC)
}

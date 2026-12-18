//! JNI helpers: panic guards and checked byte-array transfer.

use crate::error::{ERR_BAD_ARG, ERR_BUFFER_TOO_SMALL, ERR_NULL_ARG, ERR_PANIC};
use jni::objects::{JByteArray, JObject};
use jni::sys::{jint, jlong, jsize};
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};

pub type St<T> = Result<T, i32>;

pub fn guard64(f: impl FnOnce() -> St<jlong>) -> jlong {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or(Err(ERR_PANIC))
        .unwrap_or_else(|s| s as jlong)
}

pub fn guard32(f: impl FnOnce() -> St<jint>) -> jint {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or(Err(ERR_PANIC))
        .unwrap_or_else(|s| s)
}

pub fn is_null(a: &JByteArray) -> bool {
    let o: &JObject = a.as_ref();
    o.is_null()
}

fn as_i8(b: &[u8]) -> &[i8] {
    // SAFETY: u8 and i8 have identical size and alignment.
    unsafe { core::slice::from_raw_parts(b.as_ptr().cast(), b.len()) }
}

fn as_i8_mut(b: &mut [u8]) -> &mut [i8] {
    // SAFETY: as above.
    unsafe { core::slice::from_raw_parts_mut(b.as_mut_ptr().cast(), b.len()) }
}

pub fn array_len(env: &JNIEnv, a: &JByteArray) -> St<usize> {
    if is_null(a) {
        return Err(ERR_NULL_ARG);
    }
    let n = env.get_array_length(a).map_err(|_| ERR_BAD_ARG)?;
    usize::try_from(n).map_err(|_| ERR_BAD_ARG)
}

fn read(env: &JNIEnv, a: &JByteArray, off: usize, n: usize) -> St<Vec<u8>> {
    let mut v = vec![0u8; n];
    env.get_byte_array_region(a, off as jsize, as_i8_mut(&mut v))
        .map_err(|_| ERR_BAD_ARG)?;
    Ok(v)
}

/// The whole array.
pub fn bytes(env: &JNIEnv, a: &JByteArray) -> St<Vec<u8>> {
    let n = array_len(env, a)?;
    read(env, a, 0, n)
}

/// The whole array, or `None` for a Java `null`.
pub fn opt_bytes(env: &JNIEnv, a: &JByteArray) -> St<Option<Vec<u8>>> {
    if is_null(a) {
        Ok(None)
    } else {
        bytes(env, a).map(Some)
    }
}

/// `n` bytes starting at `off`, bounds-checked.
pub fn range(env: &JNIEnv, a: &JByteArray, off: jint, n: jint) -> St<Vec<u8>> {
    let total = array_len(env, a)?;
    if off < 0 || n < 0 || (off as usize).saturating_add(n as usize) > total {
        return Err(ERR_BAD_ARG);
    }
    read(env, a, off as usize, n as usize)
}

/// Writes `data` at the start of `a`; fails if `a` is too small.
pub fn put(env: &JNIEnv, a: &JByteArray, data: &[u8]) -> St<()> {
    if data.len() > array_len(env, a)? {
        return Err(ERR_BUFFER_TOO_SMALL);
    }
    env.set_byte_array_region(a, 0, as_i8(data))
        .map_err(|_| ERR_BAD_ARG)
}

/// A zeroed scratch buffer as large as the output array.
pub fn scratch(env: &JNIEnv, a: &JByteArray) -> St<Vec<u8>> {
    Ok(vec![0u8; array_len(env, a)?])
}

pub fn fixed<const N: usize>(v: &[u8]) -> St<[u8; N]> {
    v.try_into().map_err(|_| ERR_BAD_ARG)
}

pub fn byte(v: jint) -> St<u8> {
    u8::try_from(v).map_err(|_| ERR_BAD_ARG)
}

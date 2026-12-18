//! Opaque handles: `Box<Mutex<T>>` passed to the JVM as a positive `jlong`.
//!
//! Contract with the Kotlin side: a handle is used only with the functions of
//! its own type, and is not used after its `...Free` call. The mutex makes
//! concurrent use from several threads safe, but cannot detect a stale handle.

use crate::error::{ERR_NULL_ARG, ERR_PANIC};
use jni::sys::jlong;
use std::sync::Mutex;

pub fn new_handle<T>(value: T) -> jlong {
    Box::into_raw(Box::new(Mutex::new(value))) as usize as jlong
}

/// Runs `f` with exclusive access to the object behind `handle`.
pub fn with<T, R>(handle: jlong, f: impl FnOnce(&mut T) -> Result<R, i32>) -> Result<R, i32> {
    if handle <= 0 {
        return Err(ERR_NULL_ARG);
    }
    // SAFETY: the handle came from `new_handle::<T>` and was not freed (see module docs).
    let cell = unsafe { &*(handle as usize as *const Mutex<T>) };
    let mut guard = cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    f(&mut guard)
}

/// Drops the object. A zero or negative handle is ignored.
pub fn free<T>(handle: jlong) -> Result<(), i32> {
    if handle > 0 {
        // SAFETY: see `with`; the caller guarantees a single free.
        drop(unsafe { Box::from_raw(handle as usize as *mut Mutex<T>) });
    }
    Ok(())
}

#[allow(dead_code)]
pub const PANIC: i32 = ERR_PANIC;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let h = new_handle(5u32);
        assert!(h > 0);
        with::<u32, _>(h, |v| {
            *v += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(with::<u32, _>(h, |v| Ok(*v)), Ok(6));
        free::<u32>(h).unwrap();
    }

    #[test]
    fn rejects_zero() {
        assert_eq!(with::<u32, ()>(0, |_| Ok(())), Err(ERR_NULL_ARG));
    }
}

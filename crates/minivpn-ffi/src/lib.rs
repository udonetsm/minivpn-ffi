//! Single JNI / C ABI entry point for minivpn-core: builds `libminivpn_ffi.so`.
//!
//! Kotlin side: `com.minivpn.core.VpnBridge` (static methods, see `kotlin/VpnBridge.kt`).
//! A different package means renaming the `Java_com_minivpn_core_VpnBridge_*` symbols.
//!
//! Conventions:
//! * a call returns `>= 0` on success, a negative status on failure (see `error`);
//! * functions that create objects return a handle `> 0`, freed by the matching `...Free`;
//! * network and TUN I/O stay in Kotlin (`VpnService`); this crate only transforms bytes.

pub mod capi;
pub mod eap_api;
pub mod error;
pub mod esp_api;
pub mod handle;
pub mod ike_api;
pub mod jutil;

use jni::objects::JClass;
use jni::sys::{jint, jstring};
use jni::JNIEnv;

fn jstr(env: &JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|j| j.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeVersion<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    jstr(&env, env!("CARGO_PKG_VERSION"))
}

/// Text for a status returned by any native call (for logs).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeDescribe<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    status: jint,
) -> jstring {
    jstr(&env, error::describe(status))
}

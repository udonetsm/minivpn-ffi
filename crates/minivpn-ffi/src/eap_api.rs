//! EAP-MSCHAPv2 client side. The MSK it yields feeds `nativeIkeAuthFinalRequest`.

use crate::error::{eap_status, ERR_BAD_ARG};
use crate::handle::{free, new_handle, with};
use crate::ike_api::OsRandom;
use crate::jutil::*;
use eap_mschapv2::{Credentials, Packet, Session};
use ike::Random;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jint, jlong};
use jni::JNIEnv;

struct Eap {
    session: Session,
    username: Vec<u8>,
    password: String,
}

impl Drop for Eap {
    fn drop(&mut self) {
        // Best-effort wipe of secrets.
        for b in self.session.msk.iter_mut() {
            // SAFETY: valid exclusive reference.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        // SAFETY: zero bytes are valid UTF-8.
        for b in unsafe { self.password.as_bytes_mut() } {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

/// Starts a session from the server's 16-byte challenge; the peer challenge is random.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeMschapNew<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    username: JByteArray<'l>,
    password: JString<'l>,
    auth_challenge: JByteArray<'l>,
) -> jlong {
    guard64(|| {
        let username = bytes(&env, &username)?;
        let password: String = env
            .get_string(&password)
            .map_err(|_| ERR_BAD_ARG)?
            .into();
        let auth = fixed::<16>(&bytes(&env, &auth_challenge)?)?;
        let mut peer = [0u8; 16];
        OsRandom.fill(&mut peer);
        let session = Session::parse(
            &Credentials {
                username: &username,
                password: &password,
            },
            auth,
            peer,
        );
        Ok(new_handle(Eap {
            session,
            username,
            password,
        }))
    })
}

/// Parses an EAP-MSCHAPv2 packet body into `out`:
/// `[kind, id, ...]` with kind 1 = Challenge (16-byte challenge, then name),
/// 2 = Success (message), 3 = Failure (message). Returns the bytes written.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeMschapParse<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    type_data: JByteArray<'l>,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let data = bytes(&env, &type_data)?;
        let mut buf = Vec::new();
        match Packet::parse(&data).map_err(|e| eap_status(&e))? {
            Packet::Challenge { id, challenge, name } => {
                buf.extend([1, id]);
                buf.extend(challenge);
                buf.extend(name);
            }
            Packet::Success { id, message } => {
                buf.extend([2, id]);
                buf.extend(message);
            }
            Packet::Failure { id, message } => {
                buf.extend([3, id]);
                buf.extend(message);
            }
        }
        put(&env, &out, &buf)?;
        Ok(buf.len() as jint)
    })
}

/// Writes the Response packet body for the Challenge with this `id`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeMschapResponse<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    id: jint,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let id = byte(id)?;
        let mut buf = scratch(&env, &out)?;
        with::<Eap, _>(handle, |e| {
            let n = e
                .session
                .write_response(id, &e.username, &mut buf)
                .map_err(|x| eap_status(&x))?;
            put(&env, &out, &buf[..n])?;
            Ok(n as jint)
        })
    })
}

/// Checks the server's Success message (mutual authentication). 0 or a negative status.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeMschapVerifySuccess<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    message: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let msg = bytes(&env, &message)?;
        with::<Eap, _>(handle, |e| {
            let creds = Credentials {
                username: &e.username,
                password: &e.password,
            };
            e.session
                .verify_success(&creds, &msg)
                .map_err(|x| eap_status(&x))?;
            Ok(0)
        })
    })
}

/// The 64-byte MSK into `out`. Returns 64.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeMschapMsk<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        with::<Eap, _>(handle, |e| {
            put(&env, &out, &e.session.msk)?;
            Ok(64)
        })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeMschapFree<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) {
    let _ = guard32(|| free::<Eap>(handle).map(|_| 0));
}

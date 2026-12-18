//! IKEv2 exchanges: IKE_SA_INIT, IKE_AUTH and the configuration lease.
//!
//! The `ike` crate has no sockets: Kotlin sends and receives the datagrams, these
//! functions only build requests (written to `out`) and interpret responses.

use crate::error::{ike_status, ERR_BAD_ARG, ERR_NO_VALUE};
use crate::handle::{free, new_handle, with};
use crate::jutil::*;
use ike::auth::{Handshake, Login};
use ike::identity::Identity;
use ike::init::{Init, Params};
use ike::Random;
use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jint, jlong};
use jni::JNIEnv;
use std::fs::File;
use std::io::Read;

/// Wrapper around `Handshake` and configured identity for `IKE_AUTH`.
pub struct AuthState {
    pub handshake: Handshake,
    pub my_id: Vec<u8>,
}
/// Random source backed by `/dev/urandom` (always present on Android).
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, out: &mut [u8]) {
        // A failure here is fatal for key material; the panic is caught at the JNI edge.
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(out))
            .expect("/dev/urandom unavailable");
    }
}

// ---------------------------------------------------------------- IKE_SA_INIT

/// New IKE_SA_INIT state (generates the initiator SPI). Handle > 0 or a negative status.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeInitNew<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jlong {
    guard64(|| Ok(new_handle(Init::new(&mut OsRandom))))
}

/// Initiator SPI (8 bytes) into `out`. Returns 8.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeInitSpi<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        with::<Init, _>(handle, |i| {
            put(&env, &out, i.spi_i())?;
            Ok(8)
        })
    })
}

/// Builds the IKE_SA_INIT request. `ni` and `publicKey` come from the caller (see the
/// `Params` contract in `ike`). Returns the message length.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeInitRequest<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    dh_group: jint,
    ni: JByteArray<'l>,
    public_key: JByteArray<'l>,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let _group = u16::try_from(dh_group).map_err(|_| ERR_BAD_ARG)?;
        let _ni = bytes(&env, &ni)?;
        let _pk = bytes(&env, &public_key)?;
        let mut buf = scratch(&env, &out)?;
        with::<Init, _>(handle, |i| {
            let params = Params {
                cookie: None,
                nat_source: &[0u8; 20],
                nat_destination: &[0u8; 20],
                signature_hashes: None,
            };
            let n = i.request(&params, &mut buf).map_err(|e| ike_status(&e))?;
            put(&env, &out, &buf[..n])?;
            Ok(n as jint)
        })
    })
}
/// COOKIE from an IKE_SA_INIT response into `out`: returns its length, 0 if there is none.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeInitCookie<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    msg: JByteArray<'l>,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let msg = bytes(&env, &msg)?;
        with::<Init, _>(handle, |i| {
            match i.cookie(&msg).map_err(|e| ike_status(&e))? {
                Some(c) => {
                    put(&env, &out, c)?;
                    Ok(c.len() as jint)
                }
                None => Ok(0),
            }
        })
    })
}

/// NAT_DETECTION hashes of a response. `out` receives source then destination hash,
/// each 20 bytes (SHA-1). Returns a bit mask: 1 = source present, 2 = destination present.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeInitNatHashes<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    msg: JByteArray<'l>,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let msg = bytes(&env, &msg)?;
        with::<Init, _>(handle, |i| {
            let (src, dst) = i.nat_hashes(&msg).map_err(|e| ike_status(&e))?;
            let mut buf = [0u8; 40];
            let mut mask = 0;
            if let Some(h) = src {
                buf[..20].copy_from_slice(<&[u8; 20]>::try_from(h).map_err(|_| ERR_BAD_ARG)?);
                mask |= 1;
            }
            if let Some(h) = dst {
                buf[20..].copy_from_slice(<&[u8; 20]>::try_from(h).map_err(|_| ERR_BAD_ARG)?);
                mask |= 2;
            }
            put(&env, &out, &buf)?;
            Ok(mask)
        })
    })
}

/// Parses the IKE_SA_INIT response. Handle of the handshake result or a negative status.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeInitResponse<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    msg: JByteArray<'l>,
) -> jlong {
    guard64(|| {
        let msg = bytes(&env, &msg)?;
        let hs = with::<Init, _>(handle, |i| i.response(&msg).map_err(|e| ike_status(&e)))?;
        Ok(new_handle(Some(hs)))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeInitFree<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) {
    let _ = guard32(|| free::<Init>(handle).map(|_| 0));
}

/// Nonces `Ni || Nr` (64 bytes) of a handshake into `out`. Call before `nativeIkeAuthNew`,
/// which consumes the handshake. Returns 64.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeHandshakeNonces<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        with::<Option<Handshake>, _>(handle, |slot| {
            let hs = slot.as_ref().ok_or(ERR_NO_VALUE)?;
            let mut buf = [0u8; 64];
            let ni = hs.nonce_i();
            let nr = hs.nonce_r();
            let ni_len = ni.len().min(32);
            let nr_len = nr.len().min(32);
            buf[..ni_len].copy_from_slice(&ni[..ni_len]);
            buf[32..32 + nr_len].copy_from_slice(&nr[..nr_len]);
            put(&env, &out, &buf)?;
            Ok(64)
        })
    })
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeHandshakeFree<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) {
    let _ = guard32(|| free::<Option<Handshake>>(handle).map(|_| 0));
}

// ------------------------------------------------------------------ IKE_AUTH

/// Starts IKE_AUTH from a handshake (the handshake is consumed; free it anyway).
/// `spiIn` is the 4-byte SPI the peer will use towards us.
/// Starts IKE_AUTH from a handshake (the handshake is consumed; free it anyway).
/// `spiIn` is the 4-byte SPI the peer will use towards us.
/// Starts IKE_AUTH from a handshake (the handshake is consumed; free it anyway).
/// `spiIn` is the 4-byte SPI the peer will use towards us.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeAuthNew<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handshake: jlong,
    _spi_in: JByteArray<'l>,
    my_id: JByteArray<'l>,
) -> jlong {
    guard64(|| {
        let id = bytes(&env, &my_id)?;
        let hs = with::<Option<Handshake>, _>(handshake, |s| s.take().ok_or(ERR_NO_VALUE))?;
        Ok(new_handle(AuthState {
            handshake: hs,
            my_id: id,
        }))
    })
}

/// First IKE_AUTH request. `psk` may be null (EAP or certificate login).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeAuthFirstRequest<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    psk: JByteArray<'l>,
    mobike: jboolean,
    real_message1: JByteArray<'l>,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let psk = opt_bytes(&env, &psk)?;
        let m1 = bytes(&env, &real_message1)?;
        let mut buf = scratch(&env, &out)?;
        with::<AuthState, _>(handle, |a| {
            let login = Login {
                identity: Identity::parse(&a.my_id),
                psk: psk.as_deref(),
                mobike: mobike != 0,
            };
            let n = a
                .handshake
                .first_request(&login, &m1, &mut OsRandom, &mut buf)
                .map_err(|e| ike_status(&e))?;
            put(&env, &out, &buf[..n])?;
            Ok(n as jint)
        })
    })
}

/// Next request of an EAP exchange (`message` is the EAP message to carry).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeAuthEapRequest<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    message: JByteArray<'l>,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let msg = bytes(&env, &message)?;
        let mut buf = scratch(&env, &out)?;
        with::<AuthState, _>(handle, |a| {
            let n = a
                .handshake
                .eap_request(&msg, &mut OsRandom, &mut buf)
                .map_err(|e| ike_status(&e))?;
            put(&env, &out, &buf[..n])?;
            Ok(n as jint)
        })
    })
}

/// Final AUTH request once EAP has produced the MSK.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeAuthFinalRequest<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    msk: JByteArray<'l>,
    real_message1: JByteArray<'l>,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let msk = bytes(&env, &msk)?;
        let m1 = bytes(&env, &real_message1)?;
        let mut buf = scratch(&env, &out)?;
        with::<AuthState, _>(handle, |a| {
            let n = a
                .handshake
                .final_request(&msk, &m1, &mut OsRandom, &mut buf)
                .map_err(|e| ike_status(&e))?;
            put(&env, &out, &buf[..n])?;
            Ok(n as jint)
        })
    })
}

/// Decrypts and checks an IKE_AUTH response. Returns a bit mask:
/// 1 = AUTH payload present, 2 = EAP payload present, 4 = MOBIKE supported,
/// and the number of certificates in bits 8 and up (`mask >> 8`).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeAuthReply<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    msg: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let mut msg = bytes(&env, &msg)?;
        with::<AuthState, _>(handle, |a| {
            let r = a.handshake.reply(&mut msg).map_err(|e| ike_status(&e))?;
            let mut mask = 0;
            if r.auth().map_err(|e| ike_status(&e))?.is_some() {
                mask |= 1;
            }
            if r.eap().map_err(|e| ike_status(&e))?.is_some() {
                mask |= 2;
            }
            if r.mobike() {
                mask |= 4;
            }
            let certs = jint::try_from(r.certs().count().min(0xFFFFF)).unwrap_or(0);
            Ok(mask | (certs << 8))
        })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeAuthFree<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) {
    let _ = guard32(|| free::<AuthState>(handle).map(|_| 0));
}
// -------------------------------------------------------------- configuration

/// Parses a CFG_REPLY body. `out` receives the IPv4 address (4 bytes) followed by
/// 4 bytes per DNS server. Returns the number of bytes written.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeIkeLease<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    body: JByteArray<'l>,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let body = bytes(&env, &body)?;
        let lease = ike::config::lease(&body).map_err(|e| ike_status(&e))?;
        let mut buf = Vec::with_capacity(4 + 4 * ike::config::MAX_DNS);
        buf.extend_from_slice(&lease.address);
        for d in lease.dns.iter().take(lease.dns_len.min(ike::config::MAX_DNS)) {
            buf.extend_from_slice(d);
        }
        put(&env, &out, &buf)?;
        Ok(buf.len() as jint)
    })
}

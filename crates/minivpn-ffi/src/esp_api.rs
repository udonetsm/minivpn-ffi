//! ESP: one handle per direction (the two directions have different keys and SPIs).

use crate::error::{self, esp_status, ERR_NO_VALUE};
use crate::handle::{free, new_handle, with};
use crate::jutil::*;
use esp::{Builtin, Inbound, Open, Outbound, Seal};
use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jint, jlong};
use jni::JNIEnv;

type Out = Outbound<Builtin>;
type In = Inbound<Builtin>;

/// AES-128-GCM outbound SA from 20 bytes of keying material. Handle > 0 or a negative status.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspOutboundAes128Gcm<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    spi: jint,
    keymat: JByteArray<'l>,
) -> jlong {
    guard64(|| {
        let k = fixed::<{ esp::KEYMAT_LEN }>(&bytes(&env, &keymat)?)?;
        let o = Out::aes128gcm(spi as u32, &k).map_err(|e| esp_status(&e))?;
        Ok(new_handle(o))
    })
}

/// AES-128-GCM inbound SA. `antiReplay == false` disables the replay window.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspInboundAes128Gcm<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    spi: jint,
    keymat: JByteArray<'l>,
    anti_replay: jboolean,
) -> jlong {
    guard64(|| {
        let k = fixed::<{ esp::KEYMAT_LEN }>(&bytes(&env, &keymat)?)?;
        let mut i = In::aes128gcm(spi as u32, &k).map_err(|e| esp_status(&e))?;
        if anti_replay == 0 {
            i = i.without_anti_replay();
        }
        Ok(new_handle(i))
    })
}

/// Outbound SA with algorithms negotiated over IKE (IANA transform ids).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspOutboundNew<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    spi: jint,
    esn: jboolean,
    encr: jint,
    key_bits: jint,
    integ: jint,
    keymat: JByteArray<'l>,
) -> jlong {
    guard64(|| {
        let km = bytes(&env, &keymat)?;
        let t = builtin(encr, key_bits, integ, &km)?;
        let o = Outbound::new(spi as u32, esn != 0, t).map_err(|e| esp_status(&e))?;
        Ok(new_handle(o))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspInboundNew<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    spi: jint,
    esn: jboolean,
    encr: jint,
    key_bits: jint,
    integ: jint,
    keymat: JByteArray<'l>,
    anti_replay: jboolean,
) -> jlong {
    guard64(|| {
        let km = bytes(&env, &keymat)?;
        let t = builtin(encr, key_bits, integ, &km)?;
        let mut i = Inbound::new(spi as u32, esn != 0, t).map_err(|e| esp_status(&e))?;
        if anti_replay == 0 {
            i = i.without_anti_replay();
        }
        Ok(new_handle(i))
    })
}

fn builtin(encr: jint, key_bits: jint, integ: jint, km: &[u8]) -> St<Builtin> {
    let (e, k, i) = (
        u16::try_from(encr),
        u16::try_from(key_bits),
        u16::try_from(integ),
    );
    match (e, k, i) {
        (Ok(e), Ok(k), Ok(i)) => Builtin::new(e, k, i, km).map_err(|e| esp_status(&e)),
        _ => Err(error::ERR_BAD_ARG),
    }
}

/// ESP packet length for a payload of `payloadLen` bytes, or a negative status.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspPacketLen<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    payload_len: jint,
) -> jint {
    guard32(|| {
        if payload_len < 0 {
            return Err(error::ERR_BAD_ARG);
        }
        with::<Out, _>(handle, |o| {
            let n = o.packet_len(payload_len as usize).map_err(|e| esp_status(&e))?;
            jint::try_from(n).map_err(|_| error::ERR_BAD_ARG)
        })
    })
}

/// Protects `payload[off, off+len)` and writes the ESP packet to the start of `out`.
/// Returns the packet length or a negative status.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspSeal<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    next_header: jint,
    payload: JByteArray<'l>,
    off: jint,
    len: jint,
    out: JByteArray<'l>,
) -> jint {
    guard32(|| {
        let nh = byte(next_header)?;
        let data = range(&env, &payload, off, len)?;
        with::<Out, _>(handle, |o| {
            let n = o.packet_len(data.len()).map_err(|e| esp_status(&e))?;
            let mut buf = vec![0u8; n];
            let w = o.seal(nh, &data, &mut buf).map_err(|e| esp_status(&e))?;
            put(&env, &out, &buf[..w])?;
            jint::try_from(w).map_err(|_| error::ERR_BAD_ARG)
        })
    })
}

/// Verifies and decrypts `packet[off, off+len)`; writes the inner IP packet to the start
/// of `out`. Returns `(nextHeader << 32) | innerLength`, `ERR_NO_VALUE` (-3) when the
/// packet is valid but carries nothing to deliver, or another negative status.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspOpen<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    packet: JByteArray<'l>,
    off: jint,
    len: jint,
    out: JByteArray<'l>,
) -> jlong {
    guard64(|| {
        let mut pkt = range(&env, &packet, off, len)?;
        with::<In, _>(handle, |i| {
            let opened = i
                .open(&mut pkt)
                .map_err(|e| esp_status(&e))?
                .ok_or(ERR_NO_VALUE)?;
            let inner = opened.inner_packet().map_err(|e| esp_status(&e))?;
            put(&env, &out, inner)?;
            Ok(((opened.next_header as jlong) << 32) | inner.len() as jlong)
        })
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspOutboundFree<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) {
    let _ = guard32(|| free::<Out>(handle).map(|_| 0));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspInboundFree<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) {
    let _ = guard32(|| free::<In>(handle).map(|_| 0));
}

/// SPI of an ESP packet (unsigned in a Long), or a negative status.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspSpi<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    packet: JByteArray<'l>,
) -> jlong {
    guard64(|| {
        let b = bytes(&env, &packet)?;
        esp::spi(&b).map(|v| v as jlong).ok_or(ERR_NO_VALUE)
    })
}

/// Sequence number field of an ESP packet (unsigned in a Long), or a negative status.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_minivpn_core_VpnBridge_nativeEspSequence<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    packet: JByteArray<'l>,
) -> jlong {
    guard64(|| {
        let b = bytes(&env, &packet)?;
        esp::sequence(&b).map(|v| v as jlong).ok_or(ERR_NO_VALUE)
    })
}

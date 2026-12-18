//! Stable numeric status codes shared by the JNI and C interfaces.
//!
//! A call returns `>= 0` on success and a negative status on failure.
//! Functions that return a handle return a value `> 0` for success.
//!
//! For a failure status `s < 0` let `c = -s`:
//!   * `c & 0xFFF` - code (see `describe`)
//!   * `c >> 12`   - 16-bit payload (`InvalidKe` group, `Peer` notify type), else 0

pub const OK: i32 = 0;
pub const ERR_NULL_ARG: i32 = -1;
pub const ERR_PANIC: i32 = -2;
pub const ERR_NO_VALUE: i32 = -3;
pub const ERR_BAD_ARG: i32 = -4;
pub const ERR_BUFFER_TOO_SMALL: i32 = -5;

pub const IKE_BASE: u32 = 1000;
pub const ESP_BASE: u32 = 2000;
pub const EAP_BASE: u32 = 3000;

fn pack(code: u32, payload: u16) -> i32 {
    -((((payload as u32) << 12) | code) as i32)
}

/// Splits a failure status into `(code, payload)`.
pub fn unpack(status: i32) -> Option<(u32, u16)> {
    if status >= 0 {
        return None;
    }
    let c = status.unsigned_abs();
    Some((c & 0xFFF, (c >> 12) as u16))
}

pub fn ike_status(e: &ike::Error) -> i32 {
    use ike::Error as E;
    let b = IKE_BASE;
    match e {
        E::Wire(_) => pack(b + 1, 0),
        E::Crypto(_) => pack(b + 2, 0),
        E::NotOne => pack(b + 3, 0),
        E::NotOffered => pack(b + 4, 0),
        E::Duplicate => pack(b + 5, 0),
        E::Missing => pack(b + 6, 0),
        E::SpiLength => pack(b + 7, 0),
        E::NotNarrowed => pack(b + 8, 0),
        E::TooMany => pack(b + 9, 0),
        E::NotReply => pack(b + 10, 0),
        E::Attribute => pack(b + 11, 0),
        E::BadHeader => pack(b + 12, 0),
        E::InvalidKe(group) => pack(b + 13, *group),
        E::Peer(notify) => pack(b + 14, *notify),
        E::Incomplete => pack(b + 15, 0),
        E::AuthFailed => pack(b + 16, 0),
        E::Unsupported => pack(b + 17, 0),
        E::BufferTooSmall => pack(b + 18, 0),
        #[allow(unreachable_patterns)]
        _ => pack(b + 999, 0),
    }
}

pub fn esp_status(e: &esp::Error) -> i32 {
    use esp::Error as E;
    let b = ESP_BASE;
    match e {
        E::Malformed => pack(b + 1, 0),
        E::BufferTooSmall => pack(b + 2, 0),
        E::SequenceOverflow => pack(b + 3, 0),
        E::Replay => pack(b + 4, 0),
        E::Integrity => pack(b + 5, 0),
        E::Padding => pack(b + 6, 0),
        E::Spi => pack(b + 7, 0),
        E::Unsupported => pack(b + 8, 0),
        E::KeyLength => pack(b + 9, 0),
        E::Random => pack(b + 10, 0),
        #[allow(unreachable_patterns)]
        _ => pack(b + 999, 0),
    }
}

/// eap-mschapv2 errors are reported as one code (its variants are not in the spec).
pub fn eap_status(_e: &eap_mschapv2::Error) -> i32 {
    pack(EAP_BASE + 1, 0)
}

/// Text for a status, for logs rather than for the UI.
pub fn describe(status: i32) -> &'static str {
    let Some((code, _)) = unpack(status) else {
        return "ok";
    };
    match code {
        1 => "null argument",
        2 => "internal panic",
        3 => "no value (nothing to return)",
        4 => "bad argument (range or length)",
        5 => "output array too small",
        1001 => "ike: message failed to parse",
        1002 => "ike: key derivation, protection or DH failed",
        1003 => "ike: response does not hold exactly one proposal",
        1004 => "ike: response chose something that was not offered",
        1005 => "ike: duplicate transform type",
        1006 => "ike: required transform or configuration value is absent",
        1007 => "ike: wrong SPI size",
        1008 => "ike: selector is wider than the request",
        1009 => "ike: output has no room for all results",
        1010 => "ike: configuration payload is not a CFG_REPLY",
        1011 => "ike: configuration attribute has wrong size",
        1012 => "ike: message does not belong to this IKE SA or exchange",
        1013 => "ike: peer wants another DH group (payload = group)",
        1014 => "ike: peer error notification (payload = type)",
        1015 => "ike: required payload is absent",
        1016 => "ike: AUTH payload does not match",
        1017 => "ike: algorithm, method or group not supported",
        1018 => "ike: output buffer too small",
        2001 => "esp: packet too short or badly aligned",
        2002 => "esp: output buffer too small",
        2003 => "esp: sequence number would cycle",
        2004 => "esp: replay",
        2005 => "esp: integrity check failed",
        2006 => "esp: invalid padding",
        2007 => "esp: SPI reserved or belongs to another SA",
        2008 => "esp: algorithm or key size not built in",
        2009 => "esp: wrong keying material length",
        2010 => "esp: system random source failed",
        3001 => "eap-mschapv2: error",
        _ => "unknown error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_roundtrip() {
        let s = ike_status(&ike::Error::InvalidKe(19));
        assert_eq!(unpack(s), Some((IKE_BASE + 13, 19)));
        let s = ike_status(&ike::Error::Peer(0xFFFF));
        assert_eq!(unpack(s), Some((IKE_BASE + 14, 0xFFFF)));
    }

    #[test]
    fn esp_codes_are_negative_and_described() {
        let s = esp_status(&esp::Error::Replay);
        assert!(s < 0);
        assert_eq!(describe(s), "esp: replay");
    }

    #[test]
    fn local_codes() {
        assert_eq!(describe(ERR_BUFFER_TOO_SMALL), "output array too small");
        assert_eq!(unpack(OK), None);
    }
}

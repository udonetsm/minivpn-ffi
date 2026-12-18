package com.minivpn.core

/**
 * Binding over libminivpn_ffi.so. All methods are static.
 *
 * Results: `>= 0` is success, a negative value is a status (see [Status]).
 * `...New` / `...Response` functions return a handle > 0; free it with the matching `...Free`
 * exactly once, and do not use it afterwards.
 *
 * Network and TUN I/O stay on this side (VpnService): read a datagram, pass it in,
 * send what comes out.
 */
class VpnBridge private constructor() {
    companion object {
        init {
            System.loadLibrary("minivpn_ffi")
        }

        @JvmStatic external fun nativeVersion(): String
        @JvmStatic external fun nativeDescribe(status: Int): String

        // ---- ESP (one handle per direction) -----------------------------------------
        @JvmStatic external fun nativeEspOutboundAes128Gcm(spi: Int, keymat: ByteArray): Long
        @JvmStatic external fun nativeEspInboundAes128Gcm(spi: Int, keymat: ByteArray, antiReplay: Boolean): Long
        @JvmStatic external fun nativeEspOutboundNew(spi: Int, esn: Boolean, encr: Int, keyBits: Int, integ: Int, keymat: ByteArray): Long
        @JvmStatic external fun nativeEspInboundNew(spi: Int, esn: Boolean, encr: Int, keyBits: Int, integ: Int, keymat: ByteArray, antiReplay: Boolean): Long
        @JvmStatic external fun nativeEspPacketLen(handle: Long, payloadLen: Int): Int

        /** Returns ESP packet length written to [out]. */
        @JvmStatic external fun nativeEspSeal(handle: Long, nextHeader: Int, payload: ByteArray, off: Int, len: Int, out: ByteArray): Int

        /**
         * Returns `(nextHeader shl 32) or innerLength`, [Status.NO_VALUE] when there is
         * nothing to deliver, or another negative status. Inner IP packet is in [out].
         */
        @JvmStatic external fun nativeEspOpen(handle: Long, packet: ByteArray, off: Int, len: Int, out: ByteArray): Long
        @JvmStatic external fun nativeEspOutboundFree(handle: Long)
        @JvmStatic external fun nativeEspInboundFree(handle: Long)
        @JvmStatic external fun nativeEspSpi(packet: ByteArray): Long
        @JvmStatic external fun nativeEspSequence(packet: ByteArray): Long

        // ---- IKE_SA_INIT -------------------------------------------------------------
        @JvmStatic external fun nativeIkeInitNew(): Long
        @JvmStatic external fun nativeIkeInitSpi(handle: Long, out: ByteArray): Int
        @JvmStatic external fun nativeIkeInitRequest(handle: Long, dhGroup: Int, ni: ByteArray, publicKey: ByteArray, out: ByteArray): Int
        @JvmStatic external fun nativeIkeInitCookie(handle: Long, msg: ByteArray, out: ByteArray): Int

        /** [out] >= 40 bytes: source hash, destination hash. Result mask: 1 = src, 2 = dst. */
        @JvmStatic external fun nativeIkeInitNatHashes(handle: Long, msg: ByteArray, out: ByteArray): Int
        @JvmStatic external fun nativeIkeInitResponse(handle: Long, msg: ByteArray): Long
        @JvmStatic external fun nativeIkeInitFree(handle: Long)
        @JvmStatic external fun nativeIkeHandshakeNonces(handle: Long, out: ByteArray): Int
        @JvmStatic external fun nativeIkeHandshakeFree(handle: Long)

        // ---- IKE_AUTH ----------------------------------------------------------------
        @JvmStatic external fun nativeIkeAuthNew(handshake: Long, spiIn: ByteArray, myId: ByteArray): Long
        @JvmStatic external fun nativeIkeAuthFirstRequest(handle: Long, psk: ByteArray?, mobike: Boolean, realMessage1: ByteArray, out: ByteArray): Int
        @JvmStatic external fun nativeIkeAuthEapRequest(handle: Long, message: ByteArray, out: ByteArray): Int
        @JvmStatic external fun nativeIkeAuthFinalRequest(handle: Long, msk: ByteArray, realMessage1: ByteArray, out: ByteArray): Int

        /** Mask: 1 = AUTH, 2 = EAP, 4 = MOBIKE; certificate count is `mask shr 8`. */
        @JvmStatic external fun nativeIkeAuthReply(handle: Long, msg: ByteArray): Int
        @JvmStatic external fun nativeIkeAuthFree(handle: Long)

        /** [out]: IPv4 address (4 bytes) then 4 bytes per DNS server. */
        @JvmStatic external fun nativeIkeLease(body: ByteArray, out: ByteArray): Int

        // ---- EAP-MSCHAPv2 ------------------------------------------------------------
        @JvmStatic external fun nativeMschapNew(username: ByteArray, password: String, authChallenge: ByteArray): Long

        /** [out]: kind (1 challenge, 2 success, 3 failure), id, then the payload. */
        @JvmStatic external fun nativeMschapParse(typeData: ByteArray, out: ByteArray): Int
        @JvmStatic external fun nativeMschapResponse(handle: Long, id: Int, out: ByteArray): Int
        @JvmStatic external fun nativeMschapVerifySuccess(handle: Long, message: ByteArray): Int
        @JvmStatic external fun nativeMschapMsk(handle: Long, out: ByteArray): Int
        @JvmStatic external fun nativeMschapFree(handle: Long)
    }
}

object Status {
    const val OK = 0
    const val NULL_ARG = -1
    const val PANIC = -2
    const val NO_VALUE = -3
    const val BAD_ARG = -4
    const val BUFFER_TOO_SMALL = -5

    /** Low 12 bits: code (1xxx ike, 2xxx esp, 3xxx eap-mschapv2). */
    fun code(status: Int): Int = (-status) and 0xFFF

    /** DH group for ike 1013 (InvalidKe), notify type for ike 1014 (Peer). */
    fun payload(status: Int): Int = (-status) shr 12
}

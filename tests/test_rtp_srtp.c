#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "../engine/codec_opus.h"
#include "../engine/rtp.h"
#include "../engine/srtp.h"

static void test_rfc3711_kdf_vector(void) {
    /* RFC 3711 Appendix B.3 Key Derivation Test Vectors */
    const uint8_t master_key[16] = {
        0xE1, 0xF9, 0x7A, 0x0D, 0x3E, 0x01, 0x8B, 0xE0,
        0xD6, 0x4F, 0xA3, 0x2C, 0x06, 0xDE, 0x41, 0x39
    };
    const uint8_t master_salt[14] = {
        0x0E, 0xC6, 0x75, 0xAD, 0x49, 0x8A, 0xFE,
        0xEB, 0xB6, 0x96, 0x0B, 0x3A, 0xAB, 0xE6
    };
    const uint8_t expected_ke[16] = {
        0xC6, 0x1E, 0x7A, 0x93, 0x74, 0x4F, 0x39, 0xEE,
        0x10, 0x73, 0x4A, 0xFE, 0x3F, 0xF7, 0xA0, 0x87
    };
    const uint8_t expected_ks[14] = {
        0x30, 0xCB, 0xBC, 0x08, 0x86, 0x3D, 0x8C,
        0x85, 0xD4, 0x9D, 0xB3, 0x4A, 0x9A, 0xE1
    };
    const uint8_t expected_ka[20] = {
        0xCE, 0xBE, 0x32, 0x1F, 0x6F, 0xF7, 0x71, 0x6B, 0x6F, 0xD4,
        0xAB, 0x49, 0xAF, 0x25, 0x6A, 0x15, 0x6D, 0x38, 0xBA, 0xA4
    };

    srtp_ctx_t ctx;
    assert(srtp_init(&ctx, master_key, master_salt) == 0);
    assert(memcmp(ctx.k_e, expected_ke, sizeof(expected_ke)) == 0);
    assert(memcmp(ctx.k_s, expected_ks, sizeof(expected_ks)) == 0);
    assert(memcmp(ctx.k_a, expected_ka, sizeof(expected_ka)) == 0);
    srtp_destroy(&ctx);
    printf("[PASS] RFC 3711 Appendix B.3 KDF test vector\n");
}

static void test_rtp_srtp_roundtrip_tamper_replay_roc(void) {
    srtp_x25519_keypair_t kp_a, kp_b;
    assert(srtp_x25519_generate(&kp_a) == 0);
    assert(srtp_x25519_generate(&kp_b) == 0);

    srtp_ctx_t tx_a, rx_a, tx_b, rx_b;
    char sas_a[16], sas_b[16];
    assert(srtp_derive_session_keys(&kp_a, kp_b.pub, 1, &tx_a, &rx_a, sas_a) == 0);
    assert(srtp_derive_session_keys(&kp_b, kp_a.pub, 0, &tx_b, &rx_b, sas_b) == 0);
    assert(strcmp(sas_a, sas_b) == 0);
    assert(memcmp(tx_a.k_e, rx_b.k_e, SRTP_SESSION_ENC_KEY_LEN) == 0);
    assert(memcmp(tx_b.k_e, rx_a.k_e, SRTP_SESSION_ENC_KEY_LEN) == 0);

    rtp_session_t rtp_tx;
    rtp_session_init(&rtp_tx, 0x12345678, 48000);
    rtp_tx.seq = 65534; /* Test seq wrap across 0xFFFF -> 0x0000 */

    for (int iter = 0; iter < 5; ++iter) {
        uint8_t payload[64];
        for (size_t i = 0; i < sizeof(payload); ++i) payload[i] = (uint8_t)(iter * 17 + i);

        uint8_t rtp_pkt[256];
        int rtp_len = rtp_pack(&rtp_tx, payload, sizeof(payload), 960, 0,
                               RTP_PAYLOAD_TYPE_OPUS, rtp_pkt, sizeof(rtp_pkt));
        assert(rtp_len == RTP_HEADER_LEN + (int)sizeof(payload));

        uint8_t srtp_pkt[256];
        size_t srtp_len = 0;
        assert(srtp_protect(&tx_a, rtp_pkt, (size_t)rtp_len,
                            srtp_pkt, sizeof(srtp_pkt), &srtp_len) == 0);
        assert(srtp_len == (size_t)rtp_len + SRTP_AUTH_TAG_LEN);

        /* Verify payload is actually encrypted */
        assert(memcmp(srtp_pkt + RTP_HEADER_LEN, payload, sizeof(payload)) != 0);

        /* Tamper rejection */
        uint8_t tampered[256];
        memcpy(tampered, srtp_pkt, srtp_len);
        tampered[RTP_HEADER_LEN + 3] ^= 0x01;
        uint8_t plain[256];
        size_t plain_len = 0;
        assert(srtp_unprotect(&rx_b, tampered, srtp_len, plain, sizeof(plain), &plain_len) == -1);

        /* Valid decrypt */
        assert(srtp_unprotect(&rx_b, srtp_pkt, srtp_len, plain, sizeof(plain), &plain_len) == 0);
        assert(plain_len == (size_t)rtp_len);
        rtp_header_t hdr;
        const uint8_t *out_pay = NULL;
        size_t out_pay_len = 0;
        assert(rtp_unpack(plain, plain_len, &hdr, &out_pay, &out_pay_len) == 0);
        assert(out_pay_len == sizeof(payload));
        assert(memcmp(out_pay, payload, sizeof(payload)) == 0);

        /* Replay rejection */
        assert(srtp_unprotect(&rx_b, srtp_pkt, srtp_len, plain, sizeof(plain), &plain_len) == -1);
    }

    assert(tx_a.roc == 1);
    assert(rx_b.roc == 1);
    assert(rx_b.auth_failures == 5);
    assert(rx_b.replay_drops == 5);

    srtp_destroy(&tx_a);
    srtp_destroy(&rx_a);
    srtp_destroy(&tx_b);
    srtp_destroy(&rx_b);
    printf("[PASS] X25519+HKDF, RTP/SRTP roundtrip, tamper, replay, and ROC rollover\n");
}

static void test_opus_roundtrip(void) {
    opus_codec_t c;
    assert(opus_codec_init(&c, VOIP_SAMPLE_RATE, VOIP_CHANNELS, VOIP_DEFAULT_BITRATE) == 0);

    int16_t pcm_in[VOIP_FRAME_SAMPLES];
    for (int i = 0; i < VOIP_FRAME_SAMPLES; ++i) {
        pcm_in[i] = (int16_t)(10000.0 * sin(2.0 * 3.1415926535 * 440.0 * i / 48000.0));
    }

    uint8_t enc[512];
    int enc_len = opus_codec_encode(&c, pcm_in, VOIP_FRAME_SAMPLES, enc, sizeof(enc));
    assert(enc_len > 0 && enc_len < 512);

    int16_t pcm_out[VOIP_FRAME_SAMPLES * 2];
    int dec_samples = opus_codec_decode(&c, enc, (size_t)enc_len, pcm_out, VOIP_FRAME_SAMPLES * 2);
    assert(dec_samples == VOIP_FRAME_SAMPLES);

    int plc_samples = opus_codec_plc(&c, pcm_out, VOIP_FRAME_SAMPLES);
    assert(plc_samples == VOIP_FRAME_SAMPLES);

    opus_codec_destroy(&c);
    printf("[PASS] Opus encode/decode & PLC roundtrip (%d bytes)\n", enc_len);
}

int main(void) {
    test_rfc3711_kdf_vector();
    test_rtp_srtp_roundtrip_tamper_replay_roc();
    test_opus_roundtrip();
    printf("ALL C PROTOCOL & CODEC TESTS PASSED\n");
    return 0;
}

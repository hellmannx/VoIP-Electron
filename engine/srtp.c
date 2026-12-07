#include "srtp.h"
#include "rtp.h"

#include <arpa/inet.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

static int aes128_cm_crypt(const uint8_t key[16], const uint8_t iv[16],
                           const uint8_t *in, size_t len, uint8_t *out) {
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    if (!cctx) return -1;

    int ok = 0;
    int outl1 = 0, outl2 = 0;
    if (EVP_EncryptInit_ex(cctx, EVP_aes_128_ctr(), NULL, key, iv) != 1) {
        goto done;
    }
    if (len > 0) {
        if (EVP_EncryptUpdate(cctx, out, &outl1, in, (int)len) != 1) {
            goto done;
        }
    }
    if (EVP_EncryptFinal_ex(cctx, out + outl1, &outl2) != 1) {
        goto done;
    }
    ok = 1;

done:
    EVP_CIPHER_CTX_free(cctx);
    return ok ? 0 : -1;
}

/*
 * RFC 3711 Section 4.3.1 Key Derivation Function (key_derivation_rate = 0).
 *   key_id = label (1 byte) || r (6 zero bytes)
 *   x = key_id XOR master_salt (right-aligned in 14 bytes)
 *   IV = x || 0x0000
 */
static int srtp_kdf_label(const uint8_t master_key[SRTP_MASTER_KEY_LEN],
                          const uint8_t master_salt[SRTP_MASTER_SALT_LEN],
                          uint8_t label, uint8_t *out, size_t out_len) {
    uint8_t iv[16];
    uint8_t zeros[32];
    if (out_len > sizeof(zeros)) return -1;

    memset(iv, 0, sizeof(iv));
    memcpy(iv, master_salt, SRTP_MASTER_SALT_LEN);
    iv[7] ^= label;
    memset(zeros, 0, out_len);

    return aes128_cm_crypt(master_key, iv, zeros, out_len, out);
}

static void build_packet_iv(const uint8_t k_s[SRTP_SESSION_SALT_LEN],
                            uint32_t ssrc, uint32_t roc, uint16_t seq,
                            uint8_t iv_out[16]) {
    memset(iv_out, 0, 16);
    memcpy(iv_out, k_s, SRTP_SESSION_SALT_LEN);

    uint32_t ssrc_be = htonl(ssrc);
    uint32_t roc_be  = htonl(roc);
    uint16_t seq_be  = htons(seq);

    uint8_t *p_ssrc = (uint8_t *)&ssrc_be;
    uint8_t *p_roc  = (uint8_t *)&roc_be;
    uint8_t *p_seq  = (uint8_t *)&seq_be;

    for (int i = 0; i < 4; ++i) iv_out[4 + i]  ^= p_ssrc[i];
    for (int i = 0; i < 4; ++i) iv_out[8 + i]  ^= p_roc[i];
    for (int i = 0; i < 2; ++i) iv_out[12 + i] ^= p_seq[i];
}

static int parse_rtp_hdr_len(const uint8_t *buf, size_t len, size_t *hdr_len_out,
                             uint16_t *seq_out, uint32_t *ssrc_out) {
    if (len < RTP_HEADER_LEN) return -1;
    uint8_t vpxcc = buf[0];
    if (((vpxcc >> 6) & 0x03) != RTP_VERSION) return -1;

    size_t hdr_len = RTP_HEADER_LEN + (size_t)(vpxcc & 0x0F) * 4;
    if (vpxcc & 0x10) {
        if (len < hdr_len + 4) return -1;
        uint16_t ext_words;
        memcpy(&ext_words, buf + hdr_len + 2, 2);
        hdr_len += 4 + (size_t)ntohs(ext_words) * 4;
    }
    if (len < hdr_len) return -1;

    uint16_t seq_be;
    uint32_t ssrc_be;
    memcpy(&seq_be, buf + 2, 2);
    memcpy(&ssrc_be, buf + 8, 4);

    *hdr_len_out = hdr_len;
    *seq_out = ntohs(seq_be);
    *ssrc_out = ntohl(ssrc_be);
    return 0;
}

static int compute_hmac_tag(const uint8_t k_a[SRTP_SESSION_AUTH_KEY_LEN],
                            const uint8_t *auth_part, size_t auth_len,
                            uint32_t roc, uint8_t tag_out[SRTP_AUTH_TAG_LEN]) {
    if (auth_len > RTP_MAX_PACKET_SIZE + 64) return -1;
    uint8_t auth_buf[RTP_MAX_PACKET_SIZE + 68];
    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    uint32_t roc_be = htonl(roc);

    memcpy(auth_buf, auth_part, auth_len);
    memcpy(auth_buf + auth_len, &roc_be, 4);

    if (!HMAC(EVP_sha1(), k_a, SRTP_SESSION_AUTH_KEY_LEN,
              auth_buf, auth_len + 4, digest, &dlen)) {
        return -1;
    }
    if (dlen < SRTP_AUTH_TAG_LEN) return -1;
    memcpy(tag_out, digest, SRTP_AUTH_TAG_LEN);
    return 0;
}

int srtp_init(srtp_ctx_t *ctx, const uint8_t master_key[SRTP_MASTER_KEY_LEN],
              const uint8_t master_salt[SRTP_MASTER_SALT_LEN]) {
    if (!ctx || !master_key || !master_salt) return -1;
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->master_key, master_key, SRTP_MASTER_KEY_LEN);
    memcpy(ctx->master_salt, master_salt, SRTP_MASTER_SALT_LEN);

    if (srtp_kdf_label(master_key, master_salt, 0x00, ctx->k_e, SRTP_SESSION_ENC_KEY_LEN) != 0)
        return -1;
    if (srtp_kdf_label(master_key, master_salt, 0x01, ctx->k_a, SRTP_SESSION_AUTH_KEY_LEN) != 0)
        return -1;
    if (srtp_kdf_label(master_key, master_salt, 0x02, ctx->k_s, SRTP_SESSION_SALT_LEN) != 0)
        return -1;

    ctx->initialized = 1;
    return 0;
}

void srtp_destroy(srtp_ctx_t *ctx) {
    if (ctx) {
        OPENSSL_cleanse(ctx, sizeof(*ctx));
    }
}

int srtp_protect(srtp_ctx_t *ctx, const uint8_t *rtp_buf, size_t rtp_len,
                 uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (!ctx || !ctx->initialized || !rtp_buf || !out_buf || !out_len) return -1;
    if (out_cap < rtp_len + SRTP_AUTH_TAG_LEN) return -1;

    size_t hdr_len = 0;
    uint16_t seq = 0;
    uint32_t ssrc = 0;
    if (parse_rtp_hdr_len(rtp_buf, rtp_len, &hdr_len, &seq, &ssrc) != 0) return -1;

    uint32_t pkt_roc = ctx->roc;
    if (!ctx->has_s_l) {
        ctx->has_s_l = 1;
        ctx->s_l = seq;
    } else {
        if (ctx->s_l >= 32768 && seq < (uint16_t)(ctx->s_l - 32768)) {
            pkt_roc = ctx->roc + 1;
            ctx->roc = pkt_roc;
        }
        if ((int16_t)(seq - ctx->s_l) > 0) {
            ctx->s_l = seq;
        }
    }

    /* Copy RTP header verbatim */
    memcpy(out_buf, rtp_buf, hdr_len);

    /* Encrypt RTP payload with AES-128-CM */
    uint8_t iv[16];
    build_packet_iv(ctx->k_s, ssrc, pkt_roc, seq, iv);
    size_t payload_len = rtp_len - hdr_len;
    if (aes128_cm_crypt(ctx->k_e, iv, rtp_buf + hdr_len, payload_len,
                        out_buf + hdr_len) != 0) {
        return -1;
    }

    /* Compute HMAC-SHA1-80 over (RTP_header || encrypted_payload || ROC) */
    if (compute_hmac_tag(ctx->k_a, out_buf, rtp_len, pkt_roc,
                         out_buf + rtp_len) != 0) {
        return -1;
    }

    *out_len = rtp_len + SRTP_AUTH_TAG_LEN;
    ctx->packets_ok++;
    return 0;
}

int srtp_unprotect(srtp_ctx_t *ctx, const uint8_t *srtp_buf, size_t srtp_len,
                   uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (!ctx || !ctx->initialized || !srtp_buf || !out_buf || !out_len) return -1;
    if (srtp_len < RTP_HEADER_LEN + SRTP_AUTH_TAG_LEN) return -1;

    size_t rtp_len = srtp_len - SRTP_AUTH_TAG_LEN;
    if (out_cap < rtp_len) return -1;

    size_t hdr_len = 0;
    uint16_t seq = 0;
    uint32_t ssrc = 0;
    if (parse_rtp_hdr_len(srtp_buf, rtp_len, &hdr_len, &seq, &ssrc) != 0) return -1;

    /* RFC 3711 Appendix A: estimate packet index i = (v << 16) | seq */
    uint32_t v = ctx->roc;
    if (ctx->has_s_l) {
        if (ctx->s_l < 32768) {
            if ((uint16_t)(seq - ctx->s_l) > 32768) {
                if (ctx->roc == 0) {
                    ctx->replay_drops++;
                    return -1;
                }
                v = ctx->roc - 1;
            }
        } else {
            if ((uint16_t)(ctx->s_l - 32768) > seq) {
                v = ctx->roc + 1;
            }
        }
    }

    int64_t diff = 0;
    if (ctx->has_s_l) {
        uint64_t cand_idx = ((uint64_t)v << 16) | seq;
        uint64_t top_idx  = ((uint64_t)ctx->roc << 16) | ctx->s_l;
        diff = (int64_t)cand_idx - (int64_t)top_idx;
        if (diff <= -64) {
            ctx->replay_drops++;
            return -1;
        }
        if (diff <= 0) {
            uint64_t shift = (uint64_t)(-diff);
            if ((ctx->replay_window >> shift) & 1ULL) {
                ctx->replay_drops++;
                return -1;
            }
        }
    }

    /* Verify HMAC-SHA1-80 tag before updating replay state or decrypting */
    uint8_t expected_tag[SRTP_AUTH_TAG_LEN];
    if (compute_hmac_tag(ctx->k_a, srtp_buf, rtp_len, v, expected_tag) != 0) {
        return -1;
    }
    if (CRYPTO_memcmp(expected_tag, srtp_buf + rtp_len, SRTP_AUTH_TAG_LEN) != 0) {
        ctx->auth_failures++;
        return -1;
    }

    /* Decrypt RTP payload */
    memcpy(out_buf, srtp_buf, hdr_len);
    uint8_t iv[16];
    build_packet_iv(ctx->k_s, ssrc, v, seq, iv);
    if (aes128_cm_crypt(ctx->k_e, iv, srtp_buf + hdr_len, rtp_len - hdr_len,
                        out_buf + hdr_len) != 0) {
        return -1;
    }

    /* Commit replay window and ROC/s_l */
    if (!ctx->has_s_l) {
        ctx->has_s_l = 1;
        ctx->roc = v;
        ctx->s_l = seq;
        ctx->replay_window = 1ULL;
    } else if (diff > 0) {
        if (diff >= 64) {
            ctx->replay_window = 1ULL;
        } else {
            ctx->replay_window = (ctx->replay_window << (uint64_t)diff) | 1ULL;
        }
        ctx->roc = v;
        ctx->s_l = seq;
    } else {
        ctx->replay_window |= (1ULL << (uint64_t)(-diff));
    }

    *out_len = rtp_len;
    ctx->packets_ok++;
    return 0;
}

int srtp_x25519_generate(srtp_x25519_keypair_t *kp) {
    if (!kp) return -1;
    memset(kp, 0, sizeof(*kp));

    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY *pkey = NULL;
    if (!pctx) return -1;

    int ok = 0;
    size_t priv_len = 32, pub_len = 32;
    if (EVP_PKEY_keygen_init(pctx) != 1) goto done;
    if (EVP_PKEY_keygen(pctx, &pkey) != 1) goto done;
    if (EVP_PKEY_get_raw_private_key(pkey, kp->priv, &priv_len) != 1 || priv_len != 32) goto done;
    if (EVP_PKEY_get_raw_public_key(pkey, kp->pub, &pub_len) != 1 || pub_len != 32) goto done;
    ok = 1;

done:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return ok ? 0 : -1;
}

int srtp_derive_session_keys(const srtp_x25519_keypair_t *local_kp,
                             const uint8_t peer_pub[SRTP_X25519_PUB_LEN],
                             int is_initiator,
                             srtp_ctx_t *tx_ctx,
                             srtp_ctx_t *rx_ctx,
                             char sas_out[16]) {
    if (!local_kp || !peer_pub || !tx_ctx || !rx_ctx) return -1;

    EVP_PKEY *priv = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, local_kp->priv, 32);
    EVP_PKEY *pub  = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, 32);
    EVP_PKEY_CTX *dctx = NULL;
    EVP_PKEY_CTX *kctx = NULL;

    uint8_t shared[32];
    size_t shared_len = sizeof(shared);
    uint8_t material[64]; /* 2*(16+14) = 60 bytes SRTP + 4 bytes SAS */
    size_t mat_len = sizeof(material);
    int ok = 0;

    if (!priv || !pub) goto done;
    dctx = EVP_PKEY_CTX_new(priv, NULL);
    if (!dctx) goto done;
    if (EVP_PKEY_derive_init(dctx) != 1) goto done;
    if (EVP_PKEY_derive_set_peer(dctx, pub) != 1) goto done;
    if (EVP_PKEY_derive(dctx, shared, &shared_len) != 1 || shared_len != 32) goto done;

    /* HKDF-SHA256 with salt="VoIP-SRTP-v1" and info="AES128_CM_HMAC_SHA1_80" */
    kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!kctx) goto done;
    if (EVP_PKEY_derive_init(kctx) != 1) goto done;
    if (EVP_PKEY_CTX_set_hkdf_md(kctx, EVP_sha256()) != 1) goto done;
    if (EVP_PKEY_CTX_set1_hkdf_salt(kctx, (const unsigned char *)"VoIP-SRTP-v1", 12) != 1) goto done;
    if (EVP_PKEY_CTX_set1_hkdf_key(kctx, shared, (int)shared_len) != 1) goto done;
    if (EVP_PKEY_CTX_add1_hkdf_info(kctx, (const unsigned char *)"AES128_CM_HMAC_SHA1_80", 22) != 1) goto done;
    if (EVP_PKEY_derive(kctx, material, &mat_len) != 1 || mat_len != sizeof(material)) goto done;

    /*
     * Direction 0 (material[0..29]):  Initiator -> Responder
     * Direction 1 (material[30..59]): Responder -> Initiator
     */
    const uint8_t *tx_mat = is_initiator ? &material[0] : &material[30];
    const uint8_t *rx_mat = is_initiator ? &material[30] : &material[0];

    if (srtp_init(tx_ctx, tx_mat, tx_mat + SRTP_MASTER_KEY_LEN) != 0) goto done;
    if (srtp_init(rx_ctx, rx_mat, rx_mat + SRTP_MASTER_KEY_LEN) != 0) goto done;

    if (sas_out) {
        snprintf(sas_out, 16, "%02X%02X-%02X%02X",
                 material[60], material[61], material[62], material[63]);
    }
    ok = 1;

done:
    OPENSSL_cleanse(shared, sizeof(shared));
    OPENSSL_cleanse(material, sizeof(material));
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(priv);
    return ok ? 0 : -1;
}

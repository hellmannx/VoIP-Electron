#ifndef VOIP_SRTP_H
#define VOIP_SRTP_H

#include <stddef.h>
#include <stdint.h>

#define SRTP_MASTER_KEY_LEN 16
#define SRTP_MASTER_SALT_LEN 14
#define SRTP_SESSION_ENC_KEY_LEN 16
#define SRTP_SESSION_AUTH_KEY_LEN 20
#define SRTP_SESSION_SALT_LEN 14
#define SRTP_AUTH_TAG_LEN 10

#define SRTP_X25519_PUB_LEN 32

typedef struct {
    uint8_t master_key[SRTP_MASTER_KEY_LEN];
    uint8_t master_salt[SRTP_MASTER_SALT_LEN];

    uint8_t k_e[SRTP_SESSION_ENC_KEY_LEN];
    uint8_t k_a[SRTP_SESSION_AUTH_KEY_LEN];
    uint8_t k_s[SRTP_SESSION_SALT_LEN];

    int      initialized;
    int      has_s_l;
    uint32_t roc;
    uint16_t s_l;
    uint64_t replay_window;

    uint64_t packets_ok;
    uint64_t auth_failures;
    uint64_t replay_drops;
} srtp_ctx_t;

/* Initialize SRTP context using RFC 3711 AES-128-CM + HMAC-SHA1-80 KDF. */
int srtp_init(srtp_ctx_t *ctx, const uint8_t master_key[SRTP_MASTER_KEY_LEN],
              const uint8_t master_salt[SRTP_MASTER_SALT_LEN]);

void srtp_destroy(srtp_ctx_t *ctx);

/*
 * Protect an RTP packet in rtp_buf[0..rtp_len) into out_buf[0..out_cap).
 * Appends 10-byte HMAC-SHA1-80 tag. out_len receives total SRTP length.
 * Returns 0 on success, -1 on error.
 */
int srtp_protect(srtp_ctx_t *ctx, const uint8_t *rtp_buf, size_t rtp_len,
                 uint8_t *out_buf, size_t out_cap, size_t *out_len);

/*
 * Unprotect and authenticate an SRTP packet in srtp_buf[0..srtp_len).
 * Writes plaintext RTP packet into out_buf[0..out_cap).
 * Returns 0 on success, -1 on invalid/replay/auth failure.
 */
int srtp_unprotect(srtp_ctx_t *ctx, const uint8_t *srtp_buf, size_t srtp_len,
                   uint8_t *out_buf, size_t out_cap, size_t *out_len);

/* Ephemeral X25519 keypair + HKDF-SHA256 derivation for bidirectional SRTP. */
typedef struct {
    uint8_t priv[32];
    uint8_t pub[SRTP_X25519_PUB_LEN];
} srtp_x25519_keypair_t;

int srtp_x25519_generate(srtp_x25519_keypair_t *kp);

/*
 * Derive TX and RX SRTP contexts from local X25519 private key and peer's
 * public key. `is_initiator` must be 1 for Caller and 0 for Callee so both
 * sides use distinct directional keys. `sas_out` receives an 8-char hex SAS.
 */
int srtp_derive_session_keys(const srtp_x25519_keypair_t *local_kp,
                             const uint8_t peer_pub[SRTP_X25519_PUB_LEN],
                             int is_initiator,
                             srtp_ctx_t *tx_ctx,
                             srtp_ctx_t *rx_ctx,
                             char sas_out[16]);

#endif /* VOIP_SRTP_H */

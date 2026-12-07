#ifndef VOIP_RTP_H
#define VOIP_RTP_H

#include <stddef.h>
#include <stdint.h>

#define RTP_VERSION           2
#define RTP_HEADER_LEN        12
#define RTP_MAX_PAYLOAD       1500
#define RTP_MAX_PACKET_SIZE   (RTP_HEADER_LEN + RTP_MAX_PAYLOAD)
#define RTP_PAYLOAD_TYPE_OPUS 120
#define RTP_SAMPLE_RATE       48000

typedef struct {
    uint8_t  vpxcc;
    uint8_t  mpt;
    uint16_t seq;
    uint32_t ts;
    uint32_t ssrc;
} rtp_header_t;

typedef struct {
    uint32_t ssrc;
    uint16_t seq;
    uint32_t timestamp;
    uint32_t clock_rate;

    /* TX stats */
    uint64_t packets_sent;
    uint64_t bytes_sent;

    /* RX stats & RFC 3550 jitter estimation */
    int      rx_initialized;
    uint16_t rx_max_seq;
    uint32_t rx_packets;
    uint32_t rx_lost;
    uint64_t rx_bytes;
    uint32_t rx_last_transit;
    double   jitter; /* in timestamp units */
} rtp_session_t;

void rtp_session_init(rtp_session_t *sess, uint32_t ssrc, uint32_t clock_rate);

/*
 * Build and serialize an RTP packet into out_buf.
 * Advances sess->seq by 1 and sess->timestamp by frame_samples.
 * Returns total serialized byte length, or -1 on error.
 */
int rtp_pack(rtp_session_t *sess, const uint8_t *payload, size_t payload_len,
             uint32_t frame_samples, int marker, uint8_t payload_type,
             uint8_t *out_buf, size_t out_cap);

/*
 * Parse and validate an RTP header from in_buf.
 * Outputs header fields and pointer/length to payload inside in_buf.
 * Returns 0 on success, -1 on invalid packet.
 */
int rtp_unpack(const uint8_t *in_buf, size_t in_len, rtp_header_t *hdr,
               const uint8_t **payload_out, size_t *payload_len_out);

/* Update RX packet loss & RFC 3550 interarrival jitter stats. */
void rtp_session_update_rx(rtp_session_t *sess, const rtp_header_t *hdr,
                           size_t payload_len, uint64_t arrival_ms);

uint64_t voip_now_ms(void);

#endif /* VOIP_RTP_H */

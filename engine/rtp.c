#define _POSIX_C_SOURCE 200809L

#include "rtp.h"

#include <arpa/inet.h>
#include <math.h>
#include <string.h>
#include <time.h>

uint64_t voip_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

void rtp_session_init(rtp_session_t *sess, uint32_t ssrc, uint32_t clock_rate) {
    memset(sess, 0, sizeof(*sess));
    sess->ssrc = ssrc;
    sess->clock_rate = clock_rate ? clock_rate : RTP_SAMPLE_RATE;
    sess->seq = 1;
    sess->timestamp = 0;
}

int rtp_pack(rtp_session_t *sess, const uint8_t *payload, size_t payload_len,
             uint32_t frame_samples, int marker, uint8_t payload_type,
             uint8_t *out_buf, size_t out_cap) {
    if (!sess || !payload || !out_buf) return -1;
    if (payload_len > RTP_MAX_PAYLOAD) return -1;
    if (out_cap < RTP_HEADER_LEN + payload_len) return -1;

    uint8_t vpxcc = (uint8_t)((RTP_VERSION << 6) & 0xC0);
    uint8_t mpt   = (uint8_t)(((marker ? 1 : 0) << 7) | (payload_type & 0x7F));
    uint16_t seq_be = htons(sess->seq);
    uint32_t ts_be  = htonl(sess->timestamp);
    uint32_t ssrc_be = htonl(sess->ssrc);

    out_buf[0] = vpxcc;
    out_buf[1] = mpt;
    memcpy(out_buf + 2, &seq_be, 2);
    memcpy(out_buf + 4, &ts_be, 4);
    memcpy(out_buf + 8, &ssrc_be, 4);
    if (payload_len > 0) {
        memcpy(out_buf + RTP_HEADER_LEN, payload, payload_len);
    }

    sess->seq = (uint16_t)(sess->seq + 1);
    sess->timestamp += frame_samples;
    sess->packets_sent++;
    sess->bytes_sent += RTP_HEADER_LEN + payload_len;

    return (int)(RTP_HEADER_LEN + payload_len);
}

int rtp_unpack(const uint8_t *in_buf, size_t in_len, rtp_header_t *hdr,
               const uint8_t **payload_out, size_t *payload_len_out) {
    if (!in_buf || !hdr || in_len < RTP_HEADER_LEN) return -1;

    uint8_t vpxcc = in_buf[0];
    if (((vpxcc >> 6) & 0x03) != RTP_VERSION) return -1;

    uint8_t cc = vpxcc & 0x0F;
    size_t hdr_len = RTP_HEADER_LEN + (size_t)cc * 4;

    /* Handle RTP header extension bit X if set */
    if (vpxcc & 0x10) {
        if (in_len < hdr_len + 4) return -1;
        uint16_t ext_words;
        memcpy(&ext_words, in_buf + hdr_len + 2, 2);
        hdr_len += 4 + (size_t)ntohs(ext_words) * 4;
    }

    if (in_len < hdr_len) return -1;

    size_t pad_len = 0;
    if (vpxcc & 0x20) {
        pad_len = in_buf[in_len - 1];
        if (pad_len == 0 || in_len - hdr_len < pad_len) return -1;
    }

    uint16_t seq_be;
    uint32_t ts_be, ssrc_be;
    memcpy(&seq_be, in_buf + 2, 2);
    memcpy(&ts_be, in_buf + 4, 4);
    memcpy(&ssrc_be, in_buf + 8, 4);

    hdr->vpxcc = vpxcc;
    hdr->mpt   = in_buf[1];
    hdr->seq   = ntohs(seq_be);
    hdr->ts    = ntohl(ts_be);
    hdr->ssrc  = ntohl(ssrc_be);

    if (payload_out) *payload_out = in_buf + hdr_len;
    if (payload_len_out) *payload_len_out = in_len - hdr_len - pad_len;
    return 0;
}

void rtp_session_update_rx(rtp_session_t *sess, const rtp_header_t *hdr,
                           size_t payload_len, uint64_t arrival_ms) {
    uint32_t arrival_ts = (uint32_t)((arrival_ms * (uint64_t)sess->clock_rate) / 1000ULL);
    uint32_t transit = arrival_ts - hdr->ts;

    if (!sess->rx_initialized) {
        sess->rx_initialized = 1;
        sess->rx_max_seq = hdr->seq;
        sess->rx_last_transit = transit;
        sess->jitter = 0.0;
    } else {
        int32_t d = (int32_t)(transit - sess->rx_last_transit);
        if (d < 0) d = -d;
        sess->jitter += ((double)d - sess->jitter) / 16.0;
        sess->rx_last_transit = transit;

        int16_t delta = (int16_t)(hdr->seq - sess->rx_max_seq);
        if (delta > 1) {
            sess->rx_lost += (uint32_t)(delta - 1);
        }
        if (delta > 0) {
            sess->rx_max_seq = hdr->seq;
        }
    }

    sess->rx_packets++;
    sess->rx_bytes += RTP_HEADER_LEN + payload_len;
}

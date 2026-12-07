#include "codec_opus.h"

#include <stdio.h>
#include <string.h>

int opus_codec_init(opus_codec_t *c, int sample_rate, int channels, int bitrate) {
    if (!c) return -1;
    memset(c, 0, sizeof(*c));
    c->sample_rate = sample_rate > 0 ? sample_rate : VOIP_SAMPLE_RATE;
    c->channels = (channels == 1 || channels == 2) ? channels : VOIP_CHANNELS;
    c->bitrate = bitrate > 0 ? bitrate : VOIP_DEFAULT_BITRATE;

    int err = 0;
    c->enc = opus_encoder_create(c->sample_rate, c->channels, OPUS_APPLICATION_VOIP, &err);
    if (!c->enc || err != OPUS_OK) {
        fprintf(stderr, "[opus] encoder create failed: %s\n", opus_strerror(err));
        return -1;
    }

    opus_encoder_ctl(c->enc, OPUS_SET_SIGNAL(OPUS_SIGNAL_VOICE));
    opus_encoder_ctl(c->enc, OPUS_SET_BITRATE(c->bitrate));
    opus_encoder_ctl(c->enc, OPUS_SET_COMPLEXITY(8));
    opus_encoder_ctl(c->enc, OPUS_SET_INBAND_FEC(1));
    opus_encoder_ctl(c->enc, OPUS_SET_PACKET_LOSS_PERC(5));

    c->dec = opus_decoder_create(c->sample_rate, c->channels, &err);
    if (!c->dec || err != OPUS_OK) {
        fprintf(stderr, "[opus] decoder create failed: %s\n", opus_strerror(err));
        opus_encoder_destroy(c->enc);
        c->enc = NULL;
        return -1;
    }

    return 0;
}

void opus_codec_destroy(opus_codec_t *c) {
    if (!c) return;
    if (c->enc) opus_encoder_destroy(c->enc);
    if (c->dec) opus_decoder_destroy(c->dec);
    memset(c, 0, sizeof(*c));
}

int opus_codec_set_bitrate(opus_codec_t *c, int bitrate) {
    if (!c || !c->enc || bitrate < 6000 || bitrate > 510000) return -1;
    if (opus_encoder_ctl(c->enc, OPUS_SET_BITRATE(bitrate)) != OPUS_OK) return -1;
    c->bitrate = bitrate;
    return 0;
}

int opus_codec_encode(opus_codec_t *c, const int16_t *pcm, int frame_samples,
                      uint8_t *out, size_t out_cap) {
    if (!c || !c->enc || !pcm || !out) return -1;
    opus_int32 n = opus_encode(c->enc, pcm, frame_samples, out, (opus_int32)out_cap);
    return (n < 0) ? -1 : (int)n;
}

int opus_codec_decode(opus_codec_t *c, const uint8_t *pkt, size_t pkt_len,
                      int16_t *pcm_out, int max_samples) {
    if (!c || !c->dec || !pkt || !pcm_out) return -1;
    int n = opus_decode(c->dec, pkt, (opus_int32)pkt_len, pcm_out, max_samples, 0);
    return (n < 0) ? -1 : n;
}

int opus_codec_plc(opus_codec_t *c, int16_t *pcm_out, int frame_samples) {
    if (!c || !c->dec || !pcm_out) return -1;
    int n = opus_decode(c->dec, NULL, 0, pcm_out, frame_samples, 0);
    return (n < 0) ? -1 : n;
}

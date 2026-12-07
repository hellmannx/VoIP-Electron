#ifndef VOIP_CODEC_OPUS_H
#define VOIP_CODEC_OPUS_H

#include <opus/opus.h>
#include <stddef.h>
#include <stdint.h>

#define VOIP_SAMPLE_RATE    48000
#define VOIP_CHANNELS       1
#define VOIP_FRAME_SAMPLES  960  /* 20 ms at 48 kHz */
#define VOIP_DEFAULT_BITRATE 32000

typedef struct {
    OpusEncoder *enc;
    OpusDecoder *dec;
    int sample_rate;
    int channels;
    int bitrate;
} opus_codec_t;

int  opus_codec_init(opus_codec_t *c, int sample_rate, int channels, int bitrate);
void opus_codec_destroy(opus_codec_t *c);
int  opus_codec_set_bitrate(opus_codec_t *c, int bitrate);

int opus_codec_encode(opus_codec_t *c, const int16_t *pcm, int frame_samples,
                      uint8_t *out, size_t out_cap);

int opus_codec_decode(opus_codec_t *c, const uint8_t *pkt, size_t pkt_len,
                      int16_t *pcm_out, int max_samples);

int opus_codec_plc(opus_codec_t *c, int16_t *pcm_out, int frame_samples);

#endif /* VOIP_CODEC_OPUS_H */

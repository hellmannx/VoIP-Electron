#ifndef VOIP_AUDIO_H
#define VOIP_AUDIO_H

#include <poll.h>
#include <stdint.h>

typedef enum {
    AUDIO_BACKEND_AUTO = 0,
    AUDIO_BACKEND_ALSA,
    AUDIO_BACKEND_COREAUDIO,
    AUDIO_BACKEND_TONE
} audio_backend_t;

typedef struct {
    char id[128];
    char name[128];
} audio_device_info_t;

typedef struct audio_ctx audio_ctx_t;

/* List available audio devices for the active platform or requested backend. */
int audio_list_devices(audio_backend_t backend, audio_device_info_t *out, int max_count);

/* Open capture + playback audio stream. */
audio_ctx_t *audio_open(audio_backend_t backend, const char *device_id,
                        int sample_rate, int channels, int frame_samples);

int  audio_start(audio_ctx_t *ctx);
void audio_stop(audio_ctx_t *ctx);
void audio_close(audio_ctx_t *ctx);

/* Populate pollfd entries for capture readiness; returns number of fds added. */
int audio_get_poll_fds(audio_ctx_t *ctx, struct pollfd *pfds, int max_fds);

/* Returns 1 if poll results indicate capture frame(s) are ready, 0 otherwise. */
int audio_capture_ready(audio_ctx_t *ctx, const struct pollfd *pfds, int nfds);

/* Read up to frame_samples; returns frame_samples, 0 if not ready, or -1 on error. */
int audio_read(audio_ctx_t *ctx, int16_t *pcm_out, int frame_samples);

/* Write frame_samples to playback; returns >=0 on success or -1 on error. */
int audio_write(audio_ctx_t *ctx, const int16_t *pcm_in, int frame_samples);

const char *audio_backend_name(const audio_ctx_t *ctx);

/* Compute normalized RMS level in [0.0, 1.0]. */
double audio_compute_rms(const int16_t *pcm, int count);

#endif /* VOIP_AUDIO_H */

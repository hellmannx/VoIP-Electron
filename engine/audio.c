#include "audio_impl.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static audio_backend_t resolve_backend(audio_backend_t req) {
    if (req == AUDIO_BACKEND_TONE) return AUDIO_BACKEND_TONE;
#ifdef __linux__
    if (req == AUDIO_BACKEND_AUTO || req == AUDIO_BACKEND_ALSA) return AUDIO_BACKEND_ALSA;
#endif
#ifdef __APPLE__
    if (req == AUDIO_BACKEND_AUTO || req == AUDIO_BACKEND_COREAUDIO) return AUDIO_BACKEND_COREAUDIO;
#endif
    return AUDIO_BACKEND_TONE;
}

int audio_list_devices(audio_backend_t backend, audio_device_info_t *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    audio_backend_t b = resolve_backend(backend);
    int n = 0;

    if (b == AUDIO_BACKEND_ALSA) {
#ifdef __linux__
        n = alsa_list_devices(out, max_count);
#endif
    } else if (b == AUDIO_BACKEND_COREAUDIO) {
#ifdef __APPLE__
        n = coreaudio_list_devices(out, max_count);
#endif
    }
    if (n < max_count) {
        snprintf(out[n].id, sizeof(out[n].id), "tone:440");
        snprintf(out[n].name, sizeof(out[n].name), "Synthetic 440Hz Test Tone");
        n++;
    }
    return n;
}

audio_ctx_t *audio_open(audio_backend_t backend, const char *device_id,
                        int sample_rate, int channels, int frame_samples) {
    audio_backend_t b = resolve_backend(backend);
    if (device_id && strncmp(device_id, "tone:", 5) == 0) {
        b = AUDIO_BACKEND_TONE;
    }

    audio_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    ctx->backend = b;
    ctx->sample_rate = sample_rate;
    ctx->channels = channels;
    ctx->frame_samples = frame_samples;

    switch (b) {
#ifdef __linux__
    case AUDIO_BACKEND_ALSA:
        ctx->impl = alsa_open_impl(device_id, sample_rate, channels, frame_samples);
        break;
#endif
#ifdef __APPLE__
    case AUDIO_BACKEND_COREAUDIO:
        ctx->impl = coreaudio_open_impl(device_id, sample_rate, channels, frame_samples);
        break;
#endif
    case AUDIO_BACKEND_TONE:
    default:
        ctx->backend = AUDIO_BACKEND_TONE;
        ctx->impl = tone_open_impl(device_id, sample_rate, channels, frame_samples);
        break;
    }

    if (!ctx->impl) {
        free(ctx);
        return NULL;
    }
    return ctx;
}

int audio_start(audio_ctx_t *ctx) {
    if (!ctx) return -1;
    switch (ctx->backend) {
#ifdef __linux__
    case AUDIO_BACKEND_ALSA: return alsa_start_impl(ctx->impl);
#endif
#ifdef __APPLE__
    case AUDIO_BACKEND_COREAUDIO: return coreaudio_start_impl(ctx->impl);
#endif
    case AUDIO_BACKEND_TONE: return tone_start_impl(ctx->impl);
    default: return -1;
    }
}

void audio_stop(audio_ctx_t *ctx) {
    if (!ctx) return;
    switch (ctx->backend) {
#ifdef __linux__
    case AUDIO_BACKEND_ALSA: alsa_stop_impl(ctx->impl); break;
#endif
#ifdef __APPLE__
    case AUDIO_BACKEND_COREAUDIO: coreaudio_stop_impl(ctx->impl); break;
#endif
    case AUDIO_BACKEND_TONE: tone_stop_impl(ctx->impl); break;
    default: break;
    }
}

void audio_close(audio_ctx_t *ctx) {
    if (!ctx) return;
    switch (ctx->backend) {
#ifdef __linux__
    case AUDIO_BACKEND_ALSA: alsa_close_impl(ctx->impl); break;
#endif
#ifdef __APPLE__
    case AUDIO_BACKEND_COREAUDIO: coreaudio_close_impl(ctx->impl); break;
#endif
    case AUDIO_BACKEND_TONE: tone_close_impl(ctx->impl); break;
    default: break;
    }
    free(ctx);
}

int audio_get_poll_fds(audio_ctx_t *ctx, struct pollfd *pfds, int max_fds) {
    if (!ctx) return 0;
    switch (ctx->backend) {
#ifdef __linux__
    case AUDIO_BACKEND_ALSA: return alsa_get_poll_fds_impl(ctx->impl, pfds, max_fds);
#endif
#ifdef __APPLE__
    case AUDIO_BACKEND_COREAUDIO: return coreaudio_get_poll_fds_impl(ctx->impl, pfds, max_fds);
#endif
    case AUDIO_BACKEND_TONE: return tone_get_poll_fds_impl(ctx->impl, pfds, max_fds);
    default: return 0;
    }
}

int audio_capture_ready(audio_ctx_t *ctx, const struct pollfd *pfds, int nfds) {
    if (!ctx) return 0;
    switch (ctx->backend) {
#ifdef __linux__
    case AUDIO_BACKEND_ALSA: return alsa_capture_ready_impl(ctx->impl, pfds, nfds);
#endif
#ifdef __APPLE__
    case AUDIO_BACKEND_COREAUDIO: return coreaudio_capture_ready_impl(ctx->impl, pfds, nfds);
#endif
    case AUDIO_BACKEND_TONE: return tone_capture_ready_impl(ctx->impl, pfds, nfds);
    default: return 0;
    }
}

int audio_read(audio_ctx_t *ctx, int16_t *pcm_out, int frame_samples) {
    if (!ctx) return -1;
    switch (ctx->backend) {
#ifdef __linux__
    case AUDIO_BACKEND_ALSA: return alsa_read_impl(ctx->impl, pcm_out, frame_samples);
#endif
#ifdef __APPLE__
    case AUDIO_BACKEND_COREAUDIO: return coreaudio_read_impl(ctx->impl, pcm_out, frame_samples);
#endif
    case AUDIO_BACKEND_TONE: return tone_read_impl(ctx->impl, pcm_out, frame_samples);
    default: return -1;
    }
}

int audio_write(audio_ctx_t *ctx, const int16_t *pcm_in, int frame_samples) {
    if (!ctx) return -1;
    switch (ctx->backend) {
#ifdef __linux__
    case AUDIO_BACKEND_ALSA: return alsa_write_impl(ctx->impl, pcm_in, frame_samples);
#endif
#ifdef __APPLE__
    case AUDIO_BACKEND_COREAUDIO: return coreaudio_write_impl(ctx->impl, pcm_in, frame_samples);
#endif
    case AUDIO_BACKEND_TONE: return tone_write_impl(ctx->impl, pcm_in, frame_samples);
    default: return -1;
    }
}

const char *audio_backend_name(const audio_ctx_t *ctx) {
    if (!ctx) return "none";
    switch (ctx->backend) {
    case AUDIO_BACKEND_ALSA: return "alsa";
    case AUDIO_BACKEND_COREAUDIO: return "coreaudio";
    case AUDIO_BACKEND_TONE: return "tone";
    default: return "unknown";
    }
}

double audio_compute_rms(const int16_t *pcm, int count) {
    if (!pcm || count <= 0) return 0.0;
    double sum = 0.0;
    for (int i = 0; i < count; ++i) {
        double v = (double)pcm[i] / 32768.0;
        sum += v * v;
    }
    return sqrt(sum / (double)count);
}

#ifdef __linux__

#include "audio_impl.h"

#include <alsa/asoundlib.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    snd_pcm_t *capture;
    snd_pcm_t *playback;
    int sample_rate;
    int channels;
    int frame_samples;
    int nfds_capture;
    int started;
} alsa_state_t;

static int alsa_configure_pcm(snd_pcm_t *handle, int sample_rate, int channels,
                              int frame_samples, int is_playback) {
    snd_pcm_hw_params_t *hw = NULL;
    snd_pcm_sw_params_t *sw = NULL;
    int err;

    if ((err = snd_pcm_hw_params_malloc(&hw)) < 0) goto fail;
    if ((err = snd_pcm_hw_params_any(handle, hw)) < 0) goto fail;
    if ((err = snd_pcm_hw_params_set_access(handle, hw, SND_PCM_ACCESS_RW_INTERLEAVED)) < 0) goto fail;
    if ((err = snd_pcm_hw_params_set_format(handle, hw, SND_PCM_FORMAT_S16_LE)) < 0) goto fail;

    unsigned int rate = (unsigned int)sample_rate;
    if ((err = snd_pcm_hw_params_set_rate_near(handle, hw, &rate, 0)) < 0) goto fail;
    if ((err = snd_pcm_hw_params_set_channels(handle, hw, (unsigned int)channels)) < 0) goto fail;

    snd_pcm_uframes_t period = (snd_pcm_uframes_t)frame_samples;
    int dir = 0;
    if ((err = snd_pcm_hw_params_set_period_size_near(handle, hw, &period, &dir)) < 0) goto fail;

    snd_pcm_uframes_t buffer_frames = period * 8;
    if ((err = snd_pcm_hw_params_set_buffer_size_near(handle, hw, &buffer_frames)) < 0) goto fail;
    if ((err = snd_pcm_hw_params(handle, hw)) < 0) goto fail;

    snd_pcm_uframes_t actual_period = period;
    snd_pcm_hw_params_get_period_size(hw, &actual_period, &dir);
    snd_pcm_hw_params_free(hw);
    hw = NULL;

    if ((err = snd_pcm_sw_params_malloc(&sw)) < 0) goto fail;
    if ((err = snd_pcm_sw_params_current(handle, sw)) < 0) goto fail;
    if ((err = snd_pcm_sw_params_set_avail_min(handle, sw, actual_period)) < 0) goto fail;

    snd_pcm_uframes_t start_thresh = is_playback ? (actual_period * 2) : 1;
    if ((err = snd_pcm_sw_params_set_start_threshold(handle, sw, start_thresh)) < 0) goto fail;
    if ((err = snd_pcm_sw_params(handle, sw)) < 0) goto fail;

    snd_pcm_sw_params_free(sw);
    return 0;

fail:
    fprintf(stderr, "[alsa] config error: %s\n", snd_strerror(err));
    if (hw) snd_pcm_hw_params_free(hw);
    if (sw) snd_pcm_sw_params_free(sw);
    return -1;
}

int alsa_list_devices(audio_device_info_t *out, int max_count) {
    int count = 0;
    if (count < max_count) {
        snprintf(out[count].id, sizeof(out[count].id), "default");
        snprintf(out[count].name, sizeof(out[count].name), "ALSA Default Audio Device");
        count++;
    }

    void **hints = NULL;
    if (snd_device_name_hint(-1, "pcm", &hints) == 0 && hints) {
        for (void **n = hints; *n != NULL && count < max_count; ++n) {
            char *name = snd_device_name_get_hint(*n, "NAME");
            char *desc = snd_device_name_get_hint(*n, "DESC");
            if (name && strcmp(name, "null") != 0 && strcmp(name, "default") != 0) {
                snprintf(out[count].id, sizeof(out[count].id), "%s", name);
                if (desc) {
                    char *nl = strchr(desc, '\n');
                    if (nl) *nl = '\0';
                    snprintf(out[count].name, sizeof(out[count].name), "%s (%s)", name, desc);
                } else {
                    snprintf(out[count].name, sizeof(out[count].name), "%s", name);
                }
                count++;
            }
            free(name);
            free(desc);
        }
        snd_device_name_free_hint(hints);
    }
    return count;
}

void *alsa_open_impl(const char *device_id, int sample_rate, int channels, int frame_samples) {
    const char *dev = (device_id && device_id[0]) ? device_id : "default";
    alsa_state_t *st = calloc(1, sizeof(*st));
    if (!st) return NULL;
    st->sample_rate = sample_rate;
    st->channels = channels;
    st->frame_samples = frame_samples;

    int err = snd_pcm_open(&st->playback, dev, SND_PCM_STREAM_PLAYBACK, SND_PCM_NONBLOCK);
    if (err < 0) {
        fprintf(stderr, "[alsa] cannot open playback %s: %s\n", dev, snd_strerror(err));
        free(st);
        return NULL;
    }
    if (alsa_configure_pcm(st->playback, sample_rate, channels, frame_samples, 1) != 0) {
        snd_pcm_close(st->playback);
        free(st);
        return NULL;
    }

    err = snd_pcm_open(&st->capture, dev, SND_PCM_STREAM_CAPTURE, SND_PCM_NONBLOCK);
    if (err < 0) {
        fprintf(stderr, "[alsa] cannot open capture %s: %s\n", dev, snd_strerror(err));
        snd_pcm_close(st->playback);
        free(st);
        return NULL;
    }
    if (alsa_configure_pcm(st->capture, sample_rate, channels, frame_samples, 0) != 0) {
        snd_pcm_close(st->capture);
        snd_pcm_close(st->playback);
        free(st);
        return NULL;
    }

    st->nfds_capture = snd_pcm_poll_descriptors_count(st->capture);
    return st;
}

int alsa_start_impl(void *impl) {
    alsa_state_t *st = (alsa_state_t *)impl;
    if (!st || st->started) return 0;
    snd_pcm_prepare(st->playback);
    snd_pcm_prepare(st->capture);
    int err = snd_pcm_start(st->capture);
    if (err < 0) {
        fprintf(stderr, "[alsa] capture start error: %s\n", snd_strerror(err));
        return -1;
    }
    st->started = 1;
    return 0;
}

void alsa_stop_impl(void *impl) {
    alsa_state_t *st = (alsa_state_t *)impl;
    if (!st || !st->started) return;
    snd_pcm_drop(st->capture);
    snd_pcm_drop(st->playback);
    st->started = 0;
}

void alsa_close_impl(void *impl) {
    alsa_state_t *st = (alsa_state_t *)impl;
    if (!st) return;
    alsa_stop_impl(st);
    if (st->capture) snd_pcm_close(st->capture);
    if (st->playback) snd_pcm_close(st->playback);
    free(st);
}

int alsa_get_poll_fds_impl(void *impl, struct pollfd *pfds, int max_fds) {
    alsa_state_t *st = (alsa_state_t *)impl;
    if (!st || st->nfds_capture <= 0 || st->nfds_capture > max_fds) return 0;
    int got = snd_pcm_poll_descriptors(st->capture, pfds, (unsigned int)st->nfds_capture);
    return got > 0 ? got : 0;
}

int alsa_capture_ready_impl(void *impl, const struct pollfd *pfds, int nfds) {
    alsa_state_t *st = (alsa_state_t *)impl;
    if (!st || nfds <= 0) return 0;
    unsigned short revents = 0;
    if (snd_pcm_poll_descriptors_revents(st->capture, (struct pollfd *)pfds,
                                         (unsigned int)nfds, &revents) < 0) {
        return 0;
    }
    if (revents & POLLERR) {
        snd_pcm_prepare(st->capture);
        snd_pcm_start(st->capture);
        return 0;
    }
    return (revents & POLLIN) ? 1 : 0;
}

int alsa_read_impl(void *impl, int16_t *pcm_out, int frame_samples) {
    alsa_state_t *st = (alsa_state_t *)impl;
    if (!st) return -1;

    snd_pcm_sframes_t n = snd_pcm_readi(st->capture, pcm_out, (snd_pcm_uframes_t)frame_samples);
    if (n == -EAGAIN) return 0;
    if (n < 0) {
        if (n == -EPIPE || n == -ESTRPIPE) {
            snd_pcm_prepare(st->capture);
            snd_pcm_start(st->capture);
            return 0;
        }
        return -1;
    }
    return (int)n;
}

int alsa_write_impl(void *impl, const int16_t *pcm_in, int frame_samples) {
    alsa_state_t *st = (alsa_state_t *)impl;
    if (!st) return -1;

    snd_pcm_sframes_t n = snd_pcm_writei(st->playback, pcm_in, (snd_pcm_uframes_t)frame_samples);
    if (n == -EAGAIN) return 0;
    if (n < 0) {
        if (n == -EPIPE || n == -ESTRPIPE) {
            snd_pcm_prepare(st->playback);
            n = snd_pcm_writei(st->playback, pcm_in, (snd_pcm_uframes_t)frame_samples);
            if (n < 0 && n != -EAGAIN) return -1;
            return (n > 0) ? (int)n : 0;
        }
        return -1;
    }
    return (int)n;
}

#endif /* __linux__ */

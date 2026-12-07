#define _POSIX_C_SOURCE 200809L

#include "audio_impl.h"

#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

typedef struct {
    int sample_rate;
    int channels;
    int frame_samples;
    double phase;
    int wake_pipe[2];
    pthread_t thr;
    volatile int running;
    int started;
} tone_state_t;

static void *tone_timer_thread(void *arg) {
    tone_state_t *st = (tone_state_t *)arg;
    struct timespec ts;
    long ns = (long)(((double)st->frame_samples / (double)st->sample_rate) * 1e9);
    ts.tv_sec = ns / 1000000000L;
    ts.tv_nsec = ns % 1000000000L;

    while (st->running) {
        nanosleep(&ts, NULL);
        if (!st->running) break;
        uint8_t b = 1;
        ssize_t wr = write(st->wake_pipe[1], &b, 1);
        (void)wr;
    }
    return NULL;
}

void *tone_open_impl(const char *device_id, int sample_rate, int channels, int frame_samples) {
    (void)device_id;
    tone_state_t *st = calloc(1, sizeof(*st));
    if (!st) return NULL;
    st->sample_rate = sample_rate;
    st->channels = channels;
    st->frame_samples = frame_samples;
    if (pipe(st->wake_pipe) != 0) {
        free(st);
        return NULL;
    }
    fcntl(st->wake_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(st->wake_pipe[1], F_SETFL, O_NONBLOCK);
    return st;
}

int tone_start_impl(void *impl) {
    tone_state_t *st = (tone_state_t *)impl;
    if (!st || st->started) return 0;
    st->running = 1;
    st->started = 1;
    if (pthread_create(&st->thr, NULL, tone_timer_thread, st) != 0) {
        st->running = 0;
        st->started = 0;
        return -1;
    }
    return 0;
}

void tone_stop_impl(void *impl) {
    tone_state_t *st = (tone_state_t *)impl;
    if (!st || !st->started) return;
    st->running = 0;
    pthread_join(st->thr, NULL);
    st->started = 0;
}

void tone_close_impl(void *impl) {
    tone_state_t *st = (tone_state_t *)impl;
    if (!st) return;
    tone_stop_impl(st);
    close(st->wake_pipe[0]);
    close(st->wake_pipe[1]);
    free(st);
}

int tone_get_poll_fds_impl(void *impl, struct pollfd *pfds, int max_fds) {
    tone_state_t *st = (tone_state_t *)impl;
    if (!st || max_fds < 1) return 0;
    pfds[0].fd = st->wake_pipe[0];
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    return 1;
}

int tone_capture_ready_impl(void *impl, const struct pollfd *pfds, int nfds) {
    (void)impl;
    if (nfds < 1) return 0;
    return (pfds[0].revents & POLLIN) ? 1 : 0;
}

int tone_read_impl(void *impl, int16_t *pcm_out, int frame_samples) {
    tone_state_t *st = (tone_state_t *)impl;
    if (!st) return -1;

    uint8_t b;
    ssize_t rd = read(st->wake_pipe[0], &b, 1);
    if (rd <= 0) return 0;

    double step = 2.0 * M_PI * 440.0 / (double)st->sample_rate;
    for (int i = 0; i < frame_samples; ++i) {
        int16_t sample = (int16_t)(8000.0 * sin(st->phase));
        st->phase += step;
        if (st->phase >= 2.0 * M_PI) st->phase -= 2.0 * M_PI;
        for (int ch = 0; ch < st->channels; ++ch) {
            pcm_out[i * st->channels + ch] = sample;
        }
    }
    return frame_samples;
}

int tone_write_impl(void *impl, const int16_t *pcm_in, int frame_samples) {
    (void)impl;
    (void)pcm_in;
    return frame_samples;
}

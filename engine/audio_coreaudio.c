#ifdef __APPLE__

#include "audio_impl.h"

#include <AudioToolbox/AudioToolbox.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CA_NUM_BUFFERS 6
#define CA_RING_FRAMES 16

typedef struct {
    int sample_rate;
    int channels;
    int frame_samples;
    int frame_bytes;

    AudioQueueRef in_queue;
    AudioQueueRef out_queue;
    AudioQueueBufferRef in_bufs[CA_NUM_BUFFERS];
    AudioQueueBufferRef out_bufs[CA_NUM_BUFFERS];

    pthread_mutex_t in_mtx;
    int16_t *in_ring;
    int in_head;
    int in_tail;
    int in_count;

    pthread_mutex_t out_mtx;
    int16_t *out_ring;
    int out_head;
    int out_tail;
    int out_count;

    int wake_pipe[2];
    int started;
} ca_state_t;

static void ca_input_cb(void *user_data, AudioQueueRef aq, AudioQueueBufferRef buf,
                        const AudioTimeStamp *start_time, UInt32 num_packets,
                        const AudioStreamPacketDescription *pkt_desc) {
    (void)start_time;
    (void)num_packets;
    (void)pkt_desc;
    ca_state_t *st = (ca_state_t *)user_data;

    if (st->started && (int)buf->mAudioDataByteSize >= st->frame_bytes) {
        pthread_mutex_lock(&st->in_mtx);
        if (st->in_count < CA_RING_FRAMES) {
            memcpy(st->in_ring + (size_t)st->in_tail * (size_t)(st->frame_samples * st->channels),
                   buf->mAudioData, (size_t)st->frame_bytes);
            st->in_tail = (st->in_tail + 1) % CA_RING_FRAMES;
            st->in_count++;
            uint8_t b = 1;
            ssize_t wr = write(st->wake_pipe[1], &b, 1);
            (void)wr;
        }
        pthread_mutex_unlock(&st->in_mtx);
    }

    if (st->started) {
        AudioQueueEnqueueBuffer(aq, buf, 0, NULL);
    }
}

static void ca_output_cb(void *user_data, AudioQueueRef aq, AudioQueueBufferRef buf) {
    ca_state_t *st = (ca_state_t *)user_data;

    pthread_mutex_lock(&st->out_mtx);
    if (st->out_count > 0) {
        memcpy(buf->mAudioData,
               st->out_ring + (size_t)st->out_head * (size_t)(st->frame_samples * st->channels),
               (size_t)st->frame_bytes);
        st->out_head = (st->out_head + 1) % CA_RING_FRAMES;
        st->out_count--;
    } else {
        memset(buf->mAudioData, 0, (size_t)st->frame_bytes);
    }
    pthread_mutex_unlock(&st->out_mtx);

    buf->mAudioDataByteSize = (UInt32)st->frame_bytes;
    if (st->started) {
        AudioQueueEnqueueBuffer(aq, buf, 0, NULL);
    }
}

int coreaudio_list_devices(audio_device_info_t *out, int max_count) {
    if (max_count <= 0) return 0;
    snprintf(out[0].id, sizeof(out[0].id), "default");
    snprintf(out[0].name, sizeof(out[0].name), "macOS CoreAudio Default Device");
    return 1;
}

void *coreaudio_open_impl(const char *device_id, int sample_rate, int channels, int frame_samples) {
    (void)device_id;
    ca_state_t *st = calloc(1, sizeof(*st));
    if (!st) return NULL;

    st->sample_rate = sample_rate;
    st->channels = channels;
    st->frame_samples = frame_samples;
    st->frame_bytes = frame_samples * channels * (int)sizeof(int16_t);

    pthread_mutex_init(&st->in_mtx, NULL);
    pthread_mutex_init(&st->out_mtx, NULL);
    st->in_ring  = calloc((size_t)CA_RING_FRAMES * (size_t)(frame_samples * channels), sizeof(int16_t));
    st->out_ring = calloc((size_t)CA_RING_FRAMES * (size_t)(frame_samples * channels), sizeof(int16_t));
    if (!st->in_ring || !st->out_ring || pipe(st->wake_pipe) != 0) {
        free(st->in_ring);
        free(st->out_ring);
        free(st);
        return NULL;
    }
    fcntl(st->wake_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(st->wake_pipe[1], F_SETFL, O_NONBLOCK);

    AudioStreamBasicDescription fmt;
    memset(&fmt, 0, sizeof(fmt));
    fmt.mSampleRate       = (Float64)sample_rate;
    fmt.mFormatID         = kAudioFormatLinearPCM;
    fmt.mFormatFlags      = kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked;
    fmt.mFramesPerPacket  = 1;
    fmt.mChannelsPerFrame = (UInt32)channels;
    fmt.mBitsPerChannel   = 16;
    fmt.mBytesPerFrame    = (UInt32)(channels * sizeof(int16_t));
    fmt.mBytesPerPacket   = fmt.mBytesPerFrame;

    OSStatus s1 = AudioQueueNewInput(&fmt, ca_input_cb, st, NULL, NULL, 0, &st->in_queue);
    OSStatus s2 = AudioQueueNewOutput(&fmt, ca_output_cb, st, NULL, NULL, 0, &st->out_queue);
    if (s1 != noErr || s2 != noErr) {
        fprintf(stderr, "[coreaudio] AudioQueueNew failed (%d, %d)\n", (int)s1, (int)s2);
        if (st->in_queue) AudioQueueDispose(st->in_queue, true);
        if (st->out_queue) AudioQueueDispose(st->out_queue, true);
        close(st->wake_pipe[0]);
        close(st->wake_pipe[1]);
        free(st->in_ring);
        free(st->out_ring);
        free(st);
        return NULL;
    }

    for (int i = 0; i < CA_NUM_BUFFERS; ++i) {
        AudioQueueAllocateBuffer(st->in_queue, (UInt32)st->frame_bytes, &st->in_bufs[i]);
        AudioQueueAllocateBuffer(st->out_queue, (UInt32)st->frame_bytes, &st->out_bufs[i]);
    }

    return st;
}

int coreaudio_start_impl(void *impl) {
    ca_state_t *st = (ca_state_t *)impl;
    if (!st || st->started) return 0;
    st->started = 1;

    for (int i = 0; i < CA_NUM_BUFFERS; ++i) {
        AudioQueueEnqueueBuffer(st->in_queue, st->in_bufs[i], 0, NULL);
        memset(st->out_bufs[i]->mAudioData, 0, (size_t)st->frame_bytes);
        st->out_bufs[i]->mAudioDataByteSize = (UInt32)st->frame_bytes;
        AudioQueueEnqueueBuffer(st->out_queue, st->out_bufs[i], 0, NULL);
    }

    OSStatus s1 = AudioQueueStart(st->in_queue, NULL);
    OSStatus s2 = AudioQueueStart(st->out_queue, NULL);
    if (s1 != noErr || s2 != noErr) {
        fprintf(stderr, "[coreaudio] AudioQueueStart failed (%d, %d)\n", (int)s1, (int)s2);
        st->started = 0;
        return -1;
    }
    return 0;
}

void coreaudio_stop_impl(void *impl) {
    ca_state_t *st = (ca_state_t *)impl;
    if (!st || !st->started) return;
    st->started = 0;
    AudioQueueStop(st->in_queue, true);
    AudioQueueStop(st->out_queue, true);
}

void coreaudio_close_impl(void *impl) {
    ca_state_t *st = (ca_state_t *)impl;
    if (!st) return;
    coreaudio_stop_impl(st);
    AudioQueueDispose(st->in_queue, true);
    AudioQueueDispose(st->out_queue, true);
    close(st->wake_pipe[0]);
    close(st->wake_pipe[1]);
    pthread_mutex_destroy(&st->in_mtx);
    pthread_mutex_destroy(&st->out_mtx);
    free(st->in_ring);
    free(st->out_ring);
    free(st);
}

int coreaudio_get_poll_fds_impl(void *impl, struct pollfd *pfds, int max_fds) {
    ca_state_t *st = (ca_state_t *)impl;
    if (!st || max_fds < 1) return 0;
    pfds[0].fd = st->wake_pipe[0];
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    return 1;
}

int coreaudio_capture_ready_impl(void *impl, const struct pollfd *pfds, int nfds) {
    (void)impl;
    if (nfds < 1) return 0;
    return (pfds[0].revents & POLLIN) ? 1 : 0;
}

int coreaudio_read_impl(void *impl, int16_t *pcm_out, int frame_samples) {
    ca_state_t *st = (ca_state_t *)impl;
    if (!st) return -1;

    uint8_t drain[32];
    ssize_t dr = read(st->wake_pipe[0], drain, sizeof(drain));
    (void)dr;

    pthread_mutex_lock(&st->in_mtx);
    if (st->in_count == 0) {
        pthread_mutex_unlock(&st->in_mtx);
        return 0;
    }
    int n = (frame_samples < st->frame_samples) ? frame_samples : st->frame_samples;
    memcpy(pcm_out,
           st->in_ring + (size_t)st->in_head * (size_t)(st->frame_samples * st->channels),
           (size_t)(n * st->channels) * sizeof(int16_t));
    st->in_head = (st->in_head + 1) % CA_RING_FRAMES;
    st->in_count--;
    if (st->in_count > 0) {
        uint8_t b = 1;
        ssize_t wr = write(st->wake_pipe[1], &b, 1);
        (void)wr;
    }
    pthread_mutex_unlock(&st->in_mtx);
    return n;
}

int coreaudio_write_impl(void *impl, const int16_t *pcm_in, int frame_samples) {
    ca_state_t *st = (ca_state_t *)impl;
    if (!st) return -1;
    int n = (frame_samples < st->frame_samples) ? frame_samples : st->frame_samples;

    pthread_mutex_lock(&st->out_mtx);
    if (st->out_count >= CA_RING_FRAMES) {
        /* Drop oldest frame to keep latency low */
        st->out_head = (st->out_head + 1) % CA_RING_FRAMES;
        st->out_count--;
    }
    int16_t *dst = st->out_ring + (size_t)st->out_tail * (size_t)(st->frame_samples * st->channels);
    memset(dst, 0, (size_t)st->frame_bytes);
    memcpy(dst, pcm_in, (size_t)(n * st->channels) * sizeof(int16_t));
    st->out_tail = (st->out_tail + 1) % CA_RING_FRAMES;
    st->out_count++;
    pthread_mutex_unlock(&st->out_mtx);
    return n;
}

#endif /* __APPLE__ */

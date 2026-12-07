#ifndef VOIP_AUDIO_IMPL_H
#define VOIP_AUDIO_IMPL_H

#include "audio.h"

struct audio_ctx {
    audio_backend_t backend;
    int sample_rate;
    int channels;
    int frame_samples;
    void *impl;
};

#ifdef __linux__
int   alsa_list_devices(audio_device_info_t *out, int max_count);
void *alsa_open_impl(const char *device_id, int sample_rate, int channels, int frame_samples);
int   alsa_start_impl(void *impl);
void  alsa_stop_impl(void *impl);
void  alsa_close_impl(void *impl);
int   alsa_get_poll_fds_impl(void *impl, struct pollfd *pfds, int max_fds);
int   alsa_capture_ready_impl(void *impl, const struct pollfd *pfds, int nfds);
int   alsa_read_impl(void *impl, int16_t *pcm_out, int frame_samples);
int   alsa_write_impl(void *impl, const int16_t *pcm_in, int frame_samples);
#endif

#ifdef __APPLE__
int   coreaudio_list_devices(audio_device_info_t *out, int max_count);
void *coreaudio_open_impl(const char *device_id, int sample_rate, int channels, int frame_samples);
int   coreaudio_start_impl(void *impl);
void  coreaudio_stop_impl(void *impl);
void  coreaudio_close_impl(void *impl);
int   coreaudio_get_poll_fds_impl(void *impl, struct pollfd *pfds, int max_fds);
int   coreaudio_capture_ready_impl(void *impl, const struct pollfd *pfds, int nfds);
int   coreaudio_read_impl(void *impl, int16_t *pcm_out, int frame_samples);
int   coreaudio_write_impl(void *impl, const int16_t *pcm_in, int frame_samples);
#endif

void *tone_open_impl(const char *device_id, int sample_rate, int channels, int frame_samples);
int   tone_start_impl(void *impl);
void  tone_stop_impl(void *impl);
void  tone_close_impl(void *impl);
int   tone_get_poll_fds_impl(void *impl, struct pollfd *pfds, int max_fds);
int   tone_capture_ready_impl(void *impl, const struct pollfd *pfds, int nfds);
int   tone_read_impl(void *impl, int16_t *pcm_out, int frame_samples);
int   tone_write_impl(void *impl, const int16_t *pcm_in, int frame_samples);

#endif /* VOIP_AUDIO_IMPL_H */

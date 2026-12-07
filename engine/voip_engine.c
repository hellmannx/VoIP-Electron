#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/rand.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "../common/protocol.h"
#include "audio.h"
#include "codec_opus.h"
#include "json_mini.h"
#include "rtp.h"
#include "srtp.h"

typedef enum {
    CALL_IDLE = 0,
    CALL_OUTGOING,
    CALL_INCOMING_RINGING,
    CALL_PUNCHING,
    CALL_CONNECTED
} call_state_t;

typedef struct {
    int running;
    int stdin_eof;

    /* Network connection to signaling + hole-punching server */
    int connected;
    int registered;
    int tcp_fd;
    int udp_fd;
    char server_host[128];
    uint16_t server_udp_port;
    uint16_t server_sig_port;
    struct sockaddr_in server_udp_addr;

    char peer_id[MAX_PEER_ID_LEN];
    uint8_t punch_token[PUNCH_TOKEN_BYTES];
    char local_ip[INET_ADDRSTRLEN];
    uint16_t local_udp_port;
    char pub_ip[INET_ADDRSTRLEN];
    uint16_t pub_udp_port;

    char tcp_inbuf[MAX_SIG_LINE_LEN * 2];
    size_t tcp_inlen;
    char stdin_inbuf[4096];
    size_t stdin_inlen;

    /* Call state */
    call_state_t call_state;
    char remote_peer[MAX_PEER_ID_LEN];
    int is_initiator;
    uint32_t local_ssrc;
    uint32_t remote_ssrc;
    srtp_x25519_keypair_t local_kp;
    uint8_t remote_x25519_pub[SRTP_X25519_PUB_LEN];
    char sas_code[16];

    struct sockaddr_in peer_pub_addr;
    int has_peer_pub;
    struct sockaddr_in peer_local_addr;
    int has_peer_local;
    struct sockaddr_in active_peer_addr;
    int has_active_peer;

    /* Media + crypto */
    rtp_session_t rtp_tx;
    rtp_session_t rtp_rx;
    srtp_ctx_t srtp_tx;
    srtp_ctx_t srtp_rx;
    opus_codec_t opus;
    int opus_ready;
    audio_ctx_t *audio;

    char audio_device[128];
    audio_backend_t audio_backend;
    int bitrate;
    int muted;
    int deafened;

    /* Telemetry & timers */
    uint64_t last_punch_reg_ms;
    uint64_t last_peer_ping_ms;
    uint64_t punch_start_ms;
    uint64_t last_stats_ms;
    uint32_t ping_seq;
    double rtt_ms;
    double mic_rms;
    double spk_rms;
    uint64_t prev_tx_bytes;
    uint64_t prev_rx_bytes;
} engine_t;

static volatile sig_atomic_t g_sig_stop = 0;

static void on_sig(int s) {
    (void)s;
    g_sig_stop = 1;
}

static void emit_log(const char *level, const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    char esc[1024];
    json_escape(msg, esc, sizeof(esc));
    printf("{\"event\":\"log\",\"level\":\"%s\",\"msg\":\"%s\"}\n", level, esc);
    fflush(stdout);
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = hex[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t expected_bytes) {
    if (!hex || strlen(hex) != expected_bytes * 2) return -1;
    for (size_t i = 0; i < expected_bytes; ++i) {
        unsigned int v = 0;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static const char *call_state_str(call_state_t st) {
    switch (st) {
    case CALL_IDLE: return "idle";
    case CALL_OUTGOING: return "calling";
    case CALL_INCOMING_RINGING: return "ringing";
    case CALL_PUNCHING: return "punching";
    case CALL_CONNECTED: return "connected";
    default: return "idle";
    }
}

static void emit_call_state(const engine_t *e, const char *override_state, const char *reason) {
    const char *st = override_state ? override_state : call_state_str(e->call_state);
    char peer_esc[128], reason_esc[256];
    json_escape(e->remote_peer, peer_esc, sizeof(peer_esc));
    json_escape(reason ? reason : "", reason_esc, sizeof(reason_esc));
    printf("{\"event\":\"call_state\",\"state\":\"%s\",\"peer\":\"%s\",\"reason\":\"%s\","
           "\"sas\":\"%s\",\"local_ssrc\":\"%08x\",\"peer_ssrc\":\"%08x\","
           "\"cipher\":\"SRTP_AES128_CM_HMAC_SHA1_80\",\"kex\":\"X25519-HKDF-SHA256\","
           "\"backend\":\"%s\"}\n",
           st, peer_esc, reason_esc,
           e->sas_code, e->local_ssrc, e->remote_ssrc,
           e->audio ? audio_backend_name(e->audio) : "none");
    fflush(stdout);
}

static int tcp_send_line(int fd, const char *line) {
    if (fd < 0) return -1;
    size_t len = strlen(line);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, line + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd p = { .fd = fd, .events = POLLOUT };
                if (poll(&p, 1, 500) <= 0) return -1;
                continue;
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static void stop_media(engine_t *e) {
    if (e->audio) {
        audio_close(e->audio);
        e->audio = NULL;
    }
    if (e->opus_ready) {
        opus_codec_destroy(&e->opus);
        e->opus_ready = 0;
    }
    srtp_destroy(&e->srtp_tx);
    srtp_destroy(&e->srtp_rx);
}

static void reset_call(engine_t *e, const char *reason, int emit_ended) {
    stop_media(e);
    if (emit_ended) {
        emit_call_state(e, "ended", reason);
    }
    e->call_state = CALL_IDLE;
    e->remote_peer[0] = '\0';
    e->is_initiator = 0;
    e->local_ssrc = 0;
    e->remote_ssrc = 0;
    e->sas_code[0] = '\0';
    e->has_peer_pub = 0;
    e->has_peer_local = 0;
    e->has_active_peer = 0;
    e->rtt_ms = 0.0;
    e->mic_rms = 0.0;
    e->spk_rms = 0.0;
    e->prev_tx_bytes = 0;
    e->prev_rx_bytes = 0;
    if (emit_ended) {
        emit_call_state(e, "idle", reason);
    }
}

static int start_media(engine_t *e) {
    if (opus_codec_init(&e->opus, VOIP_SAMPLE_RATE, VOIP_CHANNELS, e->bitrate) != 0) {
        emit_log("error", "Failed to initialize Opus codec");
        return -1;
    }
    e->opus_ready = 1;

    e->audio = audio_open(e->audio_backend, e->audio_device,
                          VOIP_SAMPLE_RATE, VOIP_CHANNELS, VOIP_FRAME_SAMPLES);
    if (!e->audio) {
        emit_log("warn", "Primary audio device failed; falling back to synthetic tone mode");
        e->audio = audio_open(AUDIO_BACKEND_TONE, "tone:440",
                              VOIP_SAMPLE_RATE, VOIP_CHANNELS, VOIP_FRAME_SAMPLES);
        if (!e->audio) {
            opus_codec_destroy(&e->opus);
            e->opus_ready = 0;
            return -1;
        }
    }
    if (audio_start(e->audio) != 0) {
        emit_log("error", "Failed to start audio stream");
        stop_media(e);
        return -1;
    }

    rtp_session_init(&e->rtp_tx, e->local_ssrc, VOIP_SAMPLE_RATE);
    rtp_session_init(&e->rtp_rx, e->remote_ssrc, VOIP_SAMPLE_RATE);
    e->prev_tx_bytes = 0;
    e->prev_rx_bytes = 0;
    e->last_stats_ms = voip_now_ms();
    return 0;
}

static void send_punch_reg(engine_t *e) {
    if (!e->registered || e->udp_fd < 0) return;

    uint8_t pkt[UDP_PUNCH_REG_SIZE];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = UDP_CTRL_VERSION;
    pkt[1] = UDP_MSG_PUNCH_REG;
    snprintf((char *)(pkt + 2), MAX_PEER_ID_LEN, "%s", e->peer_id);
    memcpy(pkt + 34, e->punch_token, PUNCH_TOKEN_BYTES);

    struct in_addr lip;
    if (inet_pton(AF_INET, e->local_ip, &lip) != 1) lip.s_addr = 0;
    uint16_t lport_be = htons(e->local_udp_port);
    memcpy(pkt + 50, &lip.s_addr, 4);
    memcpy(pkt + 54, &lport_be, 2);

    sendto(e->udp_fd, pkt, sizeof(pkt), 0,
           (struct sockaddr *)&e->server_udp_addr, sizeof(e->server_udp_addr));
    e->last_punch_reg_ms = voip_now_ms();
}

static void send_peer_ctrl(engine_t *e, const struct sockaddr_in *dst,
                           uint8_t msg_type, uint32_t seq, uint64_t ts_ms) {
    if (e->udp_fd < 0 || !dst) return;
    uint8_t pkt[UDP_PEER_PING_SIZE];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = UDP_CTRL_VERSION;
    pkt[1] = msg_type;

    uint32_t seq_be = htonl(seq);
    memcpy(pkt + 2, &seq_be, 4);
    snprintf((char *)(pkt + 6), MAX_PEER_ID_LEN, "%s", e->peer_id);

    uint32_t hi = htonl((uint32_t)(ts_ms >> 32));
    uint32_t lo = htonl((uint32_t)(ts_ms & 0xFFFFFFFFULL));
    memcpy(pkt + 38, &hi, 4);
    memcpy(pkt + 42, &lo, 4);

    sendto(e->udp_fd, pkt, sizeof(pkt), 0, (const struct sockaddr *)dst, sizeof(*dst));
}

static void send_punch_probes(engine_t *e) {
    uint64_t now = voip_now_ms();
    e->ping_seq++;
    if (e->has_active_peer) {
        send_peer_ctrl(e, &e->active_peer_addr, UDP_MSG_PEER_PING, e->ping_seq, now);
    } else {
        if (e->has_peer_pub) {
            send_peer_ctrl(e, &e->peer_pub_addr, UDP_MSG_PEER_PING, e->ping_seq, now);
        }
        if (e->has_peer_local &&
            (!e->has_peer_pub ||
             e->peer_local_addr.sin_addr.s_addr != e->peer_pub_addr.sin_addr.s_addr ||
             e->peer_local_addr.sin_port != e->peer_pub_addr.sin_port)) {
            send_peer_ctrl(e, &e->peer_local_addr, UDP_MSG_PEER_PING, e->ping_seq, now);
        }
    }
    e->last_peer_ping_ms = now;
}

static void disconnect_server(engine_t *e, const char *reason) {
    if (e->call_state != CALL_IDLE) {
        if (e->connected && e->remote_peer[0]) {
            char line[128];
            snprintf(line, sizeof(line), "BYE %s\n", e->remote_peer);
            tcp_send_line(e->tcp_fd, line);
        }
        reset_call(e, reason, 1);
    }
    if (e->tcp_fd >= 0) { close(e->tcp_fd); e->tcp_fd = -1; }
    if (e->udp_fd >= 0) { close(e->udp_fd); e->udp_fd = -1; }
    e->connected = 0;
    e->registered = 0;
    e->tcp_inlen = 0;

    char esc[256];
    json_escape(reason ? reason : "disconnected", esc, sizeof(esc));
    printf("{\"event\":\"disconnected\",\"reason\":\"%s\"}\n", esc);
    fflush(stdout);
}

static int resolve_host(const char *host, uint16_t port, struct sockaddr_in *out) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", port);
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) return -1;
    memcpy(out, res->ai_addr, sizeof(*out));
    freeaddrinfo(res);
    return 0;
}

static void determine_local_ip(const struct sockaddr_in *server_addr,
                               char ip_out[INET_ADDRSTRLEN]) {
    int probe = socket(AF_INET, SOCK_DGRAM, 0);
    if (probe >= 0) {
        struct sockaddr_in dst = *server_addr;
        dst.sin_port = htons(9);
        if (connect(probe, (struct sockaddr *)&dst, sizeof(dst)) == 0) {
            struct sockaddr_in local;
            socklen_t len = sizeof(local);
            if (getsockname(probe, (struct sockaddr *)&local, &len) == 0) {
                inet_ntop(AF_INET, &local.sin_addr, ip_out, INET_ADDRSTRLEN);
                close(probe);
                return;
            }
        }
        close(probe);
    }
    snprintf(ip_out, INET_ADDRSTRLEN, "127.0.0.1");
}

static int connect_to_server(engine_t *e, const char *host, uint16_t udp_port,
                             uint16_t sig_port, const char *peer_id) {
    if (e->connected) {
        disconnect_server(e, "reconnecting");
    }

    struct sockaddr_in sig_addr;
    if (resolve_host(host, sig_port, &sig_addr) != 0) {
        emit_log("error", "Could not resolve signaling host %s", host);
        return -1;
    }

    e->server_udp_addr = sig_addr;
    e->server_udp_addr.sin_port = htons(udp_port);

    e->udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (e->udp_fd < 0) {
        emit_log("error", "Failed to create UDP socket");
        return -1;
    }
    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = 0;
    if (bind(e->udp_fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        emit_log("error", "Failed to bind UDP socket");
        close(e->udp_fd);
        e->udp_fd = -1;
        return -1;
    }
    socklen_t blen = sizeof(bind_addr);
    getsockname(e->udp_fd, (struct sockaddr *)&bind_addr, &blen);
    e->local_udp_port = ntohs(bind_addr.sin_port);
    determine_local_ip(&sig_addr, e->local_ip);
    fcntl(e->udp_fd, F_SETFL, O_NONBLOCK);

    e->tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (e->tcp_fd < 0) {
        emit_log("error", "Failed to create TCP signaling socket");
        close(e->udp_fd);
        e->udp_fd = -1;
        return -1;
    }
    if (connect(e->tcp_fd, (struct sockaddr *)&sig_addr, sizeof(sig_addr)) < 0) {
        emit_log("error", "Failed to connect to signaling server %s:%u (%s)",
                 host, sig_port, strerror(errno));
        close(e->tcp_fd);
        close(e->udp_fd);
        e->tcp_fd = -1;
        e->udp_fd = -1;
        return -1;
    }
    fcntl(e->tcp_fd, F_SETFL, O_NONBLOCK);

    snprintf(e->server_host, sizeof(e->server_host), "%s", host);
    e->server_udp_port = udp_port;
    e->server_sig_port = sig_port;
    snprintf(e->peer_id, sizeof(e->peer_id), "%s", peer_id);
    e->connected = 1;
    e->registered = 0;

    char reg_line[256];
    snprintf(reg_line, sizeof(reg_line), "REGISTER %s %s %u\n",
             e->peer_id, e->local_ip, e->local_udp_port);
    tcp_send_line(e->tcp_fd, reg_line);
    return 0;
}

static void parse_endpoint(const char *ip_s, const char *port_s,
                           struct sockaddr_in *out, int *has_flag) {
    uint16_t port = (uint16_t)atoi(port_s ? port_s : "0");
    if (!ip_s || port == 0 || strcmp(ip_s, "0.0.0.0") == 0) {
        *has_flag = 0;
        return;
    }
    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons(port);
    if (inet_pton(AF_INET, ip_s, &out->sin_addr) == 1) {
        *has_flag = 1;
    } else {
        *has_flag = 0;
    }
}

static void handle_server_line(engine_t *e, char *line) {
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n')) {
        line[--len] = '\0';
    }
    if (len == 0) return;

    char *saveptr = NULL;
    char *cmd = strtok_r(line, " ", &saveptr);
    if (!cmd) return;

    if (strcmp(cmd, "REGISTERED") == 0) {
        char *pid = strtok_r(NULL, " ", &saveptr);
        char *tok_hex = strtok_r(NULL, " ", &saveptr);
        if (!pid || !tok_hex || hex_to_bytes(tok_hex, e->punch_token, PUNCH_TOKEN_BYTES) != 0) {
            emit_log("error", "Malformed REGISTERED response");
            return;
        }
        e->registered = 1;
        printf("{\"event\":\"registered\",\"peer_id\":\"%s\",\"server\":\"%s\"}\n",
               pid, e->server_host);
        fflush(stdout);
        emit_log("info", "Registered as %s; probing UDP hole-punching server...", pid);
        send_punch_reg(e);
        return;
    }

    if (strcmp(cmd, "PUB_ENDPOINT") == 0) {
        char *ip = strtok_r(NULL, " ", &saveptr);
        char *port_s = strtok_r(NULL, " ", &saveptr);
        if (ip && port_s) {
            snprintf(e->pub_ip, sizeof(e->pub_ip), "%s", ip);
            e->pub_udp_port = (uint16_t)atoi(port_s);
            printf("{\"event\":\"pub_endpoint\",\"ip\":\"%s\",\"port\":%u,"
                   "\"local_ip\":\"%s\",\"local_port\":%u}\n",
                   e->pub_ip, e->pub_udp_port, e->local_ip, e->local_udp_port);
            fflush(stdout);
        }
        return;
    }

    if (strcmp(cmd, "PEERS") == 0) {
        char *csv = strtok_r(NULL, " ", &saveptr);
        printf("{\"event\":\"peers\",\"peers\":[");
        if (csv && strcmp(csv, "-") != 0) {
            int first = 1;
            char *p_save = NULL;
            char *tok = strtok_r(csv, ",", &p_save);
            while (tok) {
                char esc[128];
                json_escape(tok, esc, sizeof(esc));
                printf("%s\"%s\"", first ? "" : ",", esc);
                first = 0;
                tok = strtok_r(NULL, ",", &p_save);
            }
        }
        printf("]}\n");
        fflush(stdout);
        return;
    }

    if (strcmp(cmd, "INCOMING") == 0) {
        char *from = strtok_r(NULL, " ", &saveptr);
        char *ssrc_s = strtok_r(NULL, " ", &saveptr);
        char *pub_hex = strtok_r(NULL, " ", &saveptr);
        char *pub_ip = strtok_r(NULL, " ", &saveptr);
        char *pub_port = strtok_r(NULL, " ", &saveptr);
        char *loc_ip = strtok_r(NULL, " ", &saveptr);
        char *loc_port = strtok_r(NULL, " ", &saveptr);
        if (!from || !ssrc_s || !pub_hex) return;

        if (e->call_state != CALL_IDLE) {
            char rej[128];
            snprintf(rej, sizeof(rej), "REJECT %s busy\n", from);
            tcp_send_line(e->tcp_fd, rej);
            return;
        }

        if (hex_to_bytes(pub_hex, e->remote_x25519_pub, SRTP_X25519_PUB_LEN) != 0) {
            return;
        }

        snprintf(e->remote_peer, sizeof(e->remote_peer), "%s", from);
        e->remote_ssrc = (uint32_t)strtoul(ssrc_s, NULL, 16);
        e->is_initiator = 0;
        parse_endpoint(pub_ip, pub_port, &e->peer_pub_addr, &e->has_peer_pub);
        parse_endpoint(loc_ip, loc_port, &e->peer_local_addr, &e->has_peer_local);
        e->has_active_peer = 0;
        e->call_state = CALL_INCOMING_RINGING;

        char ring[128];
        snprintf(ring, sizeof(ring), "RINGING %s\n", from);
        tcp_send_line(e->tcp_fd, ring);

        emit_call_state(e, NULL, "incoming");
        printf("{\"event\":\"incoming_call\",\"from\":\"%s\",\"pub_ip\":\"%s\",\"pub_port\":%d}\n",
               from, pub_ip ? pub_ip : "0.0.0.0", pub_port ? atoi(pub_port) : 0);
        fflush(stdout);
        return;
    }

    if (strcmp(cmd, "RINGING") == 0) {
        char *from = strtok_r(NULL, " ", &saveptr);
        if (from && e->call_state == CALL_OUTGOING && strcmp(from, e->remote_peer) == 0) {
            emit_call_state(e, "ringing", "peer_ringing");
        }
        return;
    }

    if (strcmp(cmd, "ACCEPTED") == 0) {
        char *from = strtok_r(NULL, " ", &saveptr);
        char *ssrc_s = strtok_r(NULL, " ", &saveptr);
        char *pub_hex = strtok_r(NULL, " ", &saveptr);
        char *pub_ip = strtok_r(NULL, " ", &saveptr);
        char *pub_port = strtok_r(NULL, " ", &saveptr);
        char *loc_ip = strtok_r(NULL, " ", &saveptr);
        char *loc_port = strtok_r(NULL, " ", &saveptr);

        if (!from || !ssrc_s || !pub_hex || e->call_state != CALL_OUTGOING) return;
        if (strcmp(from, e->remote_peer) != 0) return;
        if (hex_to_bytes(pub_hex, e->remote_x25519_pub, SRTP_X25519_PUB_LEN) != 0) return;

        e->remote_ssrc = (uint32_t)strtoul(ssrc_s, NULL, 16);
        parse_endpoint(pub_ip, pub_port, &e->peer_pub_addr, &e->has_peer_pub);
        parse_endpoint(loc_ip, loc_port, &e->peer_local_addr, &e->has_peer_local);
        e->has_active_peer = 0;

        if (srtp_derive_session_keys(&e->local_kp, e->remote_x25519_pub, 1,
                                     &e->srtp_tx, &e->srtp_rx, e->sas_code) != 0) {
            emit_log("error", "SRTP key derivation failed");
            reset_call(e, "srtp_key_error", 1);
            return;
        }

        e->call_state = CALL_PUNCHING;
        e->punch_start_ms = voip_now_ms();
        emit_call_state(e, "punching", "hole_punching");
        emit_log("info", "Call accepted by %s (SAS %s). Starting UDP hole punching...",
                 from, e->sas_code);
        send_punch_probes(e);
        return;
    }

    if (strcmp(cmd, "PEER_ENDPOINT") == 0) {
        char *pid = strtok_r(NULL, " ", &saveptr);
        char *pub_ip = strtok_r(NULL, " ", &saveptr);
        char *pub_port = strtok_r(NULL, " ", &saveptr);
        char *loc_ip = strtok_r(NULL, " ", &saveptr);
        char *loc_port = strtok_r(NULL, " ", &saveptr);
        if (pid && strcmp(pid, e->remote_peer) == 0) {
            parse_endpoint(pub_ip, pub_port, &e->peer_pub_addr, &e->has_peer_pub);
            parse_endpoint(loc_ip, loc_port, &e->peer_local_addr, &e->has_peer_local);
        }
        return;
    }

    if (strcmp(cmd, "REJECTED") == 0) {
        char *from = strtok_r(NULL, " ", &saveptr);
        char *reason = strtok_r(NULL, " ", &saveptr);
        if (from && strcmp(from, e->remote_peer) == 0) {
            emit_log("warn", "Call rejected by %s (%s)", from, reason ? reason : "declined");
            reset_call(e, reason ? reason : "rejected", 1);
        }
        return;
    }

    if (strcmp(cmd, "BYE") == 0) {
        char *from = strtok_r(NULL, " ", &saveptr);
        if (from && strcmp(from, e->remote_peer) == 0) {
            emit_log("info", "Peer %s hung up", from);
            reset_call(e, "remote_hangup", 1);
        }
        return;
    }

    if (strcmp(cmd, "ERR") == 0) {
        char *msg = strtok_r(NULL, "", &saveptr);
        emit_log("error", "Server error: %s", msg ? msg : "unknown");
    }
}

static void complete_punch_and_connect(engine_t *e, const struct sockaddr_in *peer_addr) {
    e->active_peer_addr = *peer_addr;
    e->has_active_peer = 1;
    if (e->call_state == CALL_PUNCHING) {
        if (start_media(e) != 0) {
            reset_call(e, "media_init_failed", 1);
            return;
        }
        e->call_state = CALL_CONNECTED;
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &peer_addr->sin_addr, ip, sizeof(ip));
        emit_log("info", "UDP hole punched! Direct P2P SRTP stream with %s:%u",
                 ip, ntohs(peer_addr->sin_port));
        emit_call_state(e, "connected", "srtp_active");
    }
}

static void handle_udp_rx(engine_t *e) {
    uint8_t buf[2048];
    struct sockaddr_in src;
    socklen_t slen = sizeof(src);
    ssize_t n;

    while ((n = recvfrom(e->udp_fd, buf, sizeof(buf), 0,
                         (struct sockaddr *)&src, &slen)) > 0) {
        if (is_udp_ctrl_packet(buf, (size_t)n)) {
            uint8_t mtype = buf[1];
            if (mtype == UDP_MSG_PUNCH_REG_ACK && n >= UDP_PUNCH_REG_ACK_SIZE) {
                struct in_addr obs_ip;
                uint16_t obs_port_be;
                memcpy(&obs_ip.s_addr, buf + 2, 4);
                memcpy(&obs_port_be, buf + 6, 2);
                inet_ntop(AF_INET, &obs_ip, e->pub_ip, sizeof(e->pub_ip));
                e->pub_udp_port = ntohs(obs_port_be);
            } else if ((mtype == UDP_MSG_PEER_PING || mtype == UDP_MSG_PEER_PONG) &&
                       n >= UDP_PEER_PING_SIZE &&
                       (e->call_state == CALL_PUNCHING || e->call_state == CALL_CONNECTED)) {
                uint32_t seq_be, hi_be, lo_be;
                memcpy(&seq_be, buf + 2, 4);
                memcpy(&hi_be, buf + 38, 4);
                memcpy(&lo_be, buf + 42, 4);
                uint32_t seq = ntohl(seq_be);
                uint64_t ts_ms = ((uint64_t)ntohl(hi_be) << 32) | (uint64_t)ntohl(lo_be);

                if (mtype == UDP_MSG_PEER_PING) {
                    send_peer_ctrl(e, &src, UDP_MSG_PEER_PONG, seq, ts_ms);
                    if (e->call_state == CALL_PUNCHING && !e->has_active_peer) {
                        /* Also send a ping directly back to src to open our side fast */
                        send_peer_ctrl(e, &src, UDP_MSG_PEER_PING, ++e->ping_seq, voip_now_ms());
                    }
                } else {
                    uint64_t now = voip_now_ms();
                    if (now >= ts_ms && now - ts_ms < 5000) {
                        e->rtt_ms = (double)(now - ts_ms);
                    }
                    if (e->call_state == CALL_PUNCHING) {
                        complete_punch_and_connect(e, &src);
                    }
                }
            }
            slen = sizeof(src);
            continue;
        }

        if ((e->call_state == CALL_CONNECTED || e->call_state == CALL_PUNCHING) &&
            is_rtp_or_srtp_packet(buf, (size_t)n)) {
            uint8_t rtp_plain[RTP_MAX_PACKET_SIZE + 64];
            size_t rtp_len = 0;
            if (srtp_unprotect(&e->srtp_rx, buf, (size_t)n,
                               rtp_plain, sizeof(rtp_plain), &rtp_len) != 0) {
                continue;
            }
            if (e->call_state == CALL_PUNCHING) {
                complete_punch_and_connect(e, &src);
            }
            if (!e->opus_ready || !e->audio) continue;

            rtp_header_t hdr;
            const uint8_t *payload = NULL;
            size_t payload_len = 0;
            if (rtp_unpack(rtp_plain, rtp_len, &hdr, &payload, &payload_len) != 0) {
                continue;
            }

            /* Conceal missing packets with Opus PLC (capped at 4 frames) */
            if (e->rtp_rx.rx_initialized) {
                int16_t gap = (int16_t)(hdr.seq - e->rtp_rx.rx_max_seq);
                if (gap > 1 && gap <= 5) {
                    int16_t plc_pcm[VOIP_FRAME_SAMPLES * VOIP_CHANNELS];
                    for (int g = 1; g < gap; ++g) {
                        int n_plc = opus_codec_plc(&e->opus, plc_pcm, VOIP_FRAME_SAMPLES);
                        if (n_plc > 0 && !e->deafened) {
                            audio_write(e->audio, plc_pcm, n_plc);
                        }
                    }
                }
            }

            rtp_session_update_rx(&e->rtp_rx, &hdr, payload_len, voip_now_ms());

            int16_t pcm_out[VOIP_FRAME_SAMPLES * 6 * VOIP_CHANNELS];
            int decoded = opus_codec_decode(&e->opus, payload, payload_len,
                                            pcm_out, VOIP_FRAME_SAMPLES * 6);
            if (decoded > 0) {
                e->spk_rms = e->deafened ? 0.0 : audio_compute_rms(pcm_out, decoded * VOIP_CHANNELS);
                if (!e->deafened) {
                    audio_write(e->audio, pcm_out, decoded);
                }
            }
        }
        slen = sizeof(src);
    }
}

static void handle_audio_capture(engine_t *e) {
    if (!e->audio || !e->opus_ready || e->call_state != CALL_CONNECTED || !e->has_active_peer) {
        return;
    }

    int16_t pcm_in[VOIP_FRAME_SAMPLES * VOIP_CHANNELS];
    int n_read;
    while ((n_read = audio_read(e->audio, pcm_in, VOIP_FRAME_SAMPLES)) > 0) {
        if (e->muted) {
            e->mic_rms = 0.0;
            continue;
        }
        e->mic_rms = audio_compute_rms(pcm_in, n_read * VOIP_CHANNELS);

        uint8_t opus_pkt[RTP_MAX_PAYLOAD];
        int enc_len = opus_codec_encode(&e->opus, pcm_in, n_read, opus_pkt, sizeof(opus_pkt));
        if (enc_len <= 0) continue;

        uint8_t rtp_pkt[RTP_MAX_PACKET_SIZE];
        int rtp_len = rtp_pack(&e->rtp_tx, opus_pkt, (size_t)enc_len,
                               (uint32_t)n_read, 0, RTP_PAYLOAD_TYPE_OPUS,
                               rtp_pkt, sizeof(rtp_pkt));
        if (rtp_len <= 0) continue;

        uint8_t srtp_pkt[RTP_MAX_PACKET_SIZE + SRTP_AUTH_TAG_LEN + 16];
        size_t srtp_len = 0;
        if (srtp_protect(&e->srtp_tx, rtp_pkt, (size_t)rtp_len,
                         srtp_pkt, sizeof(srtp_pkt), &srtp_len) == 0) {
            sendto(e->udp_fd, srtp_pkt, srtp_len, 0,
                   (struct sockaddr *)&e->active_peer_addr, sizeof(e->active_peer_addr));
        }
    }
}

static void handle_gui_command(engine_t *e, const char *line) {
    char cmd[64] = {0};
    if (json_get_str(line, "cmd", cmd, sizeof(cmd)) != 0) return;

    if (strcmp(cmd, "list_devices") == 0) {
        audio_device_info_t devs[32];
        int n = audio_list_devices(e->audio_backend, devs, 32);
        const char *bname =
#ifdef __linux__
            "alsa";
#elif defined(__APPLE__)
            "coreaudio";
#else
            "tone";
#endif
        printf("{\"event\":\"devices\",\"backend\":\"%s\",\"devices\":[", bname);
        for (int i = 0; i < n; ++i) {
            char id_esc[256], name_esc[256];
            json_escape(devs[i].id, id_esc, sizeof(id_esc));
            json_escape(devs[i].name, name_esc, sizeof(name_esc));
            printf("%s{\"id\":\"%s\",\"name\":\"%s\"}",
                   i ? "," : "", id_esc, name_esc);
        }
        printf("]}\n");
        fflush(stdout);
        return;
    }

    if (strcmp(cmd, "connect") == 0) {
        char srv[128] = "127.0.0.1";
        char pid[MAX_PEER_ID_LEN] = "user1";
        int udp_p = DEFAULT_UDP_PORT;
        int sig_p = DEFAULT_SIG_PORT;
        json_get_str(line, "server", srv, sizeof(srv));
        json_get_str(line, "peer_id", pid, sizeof(pid));
        json_get_int(line, "udp_port", &udp_p);
        json_get_int(line, "sig_port", &sig_p);
        connect_to_server(e, srv, (uint16_t)udp_p, (uint16_t)sig_p, pid);
        return;
    }

    if (strcmp(cmd, "disconnect") == 0) {
        disconnect_server(e, "user_disconnect");
        return;
    }

    if (strcmp(cmd, "call") == 0) {
        if (!e->registered || e->call_state != CALL_IDLE) {
            emit_log("warn", "Cannot place call right now");
            return;
        }
        char target[MAX_PEER_ID_LEN] = {0};
        if (json_get_str(line, "peer_id", target, sizeof(target)) != 0 || !target[0]) return;
        json_get_str(line, "device", e->audio_device, sizeof(e->audio_device));
        int br = e->bitrate;
        if (json_get_int(line, "bitrate", &br) == 0 && br >= 6000) e->bitrate = br;

        if (srtp_x25519_generate(&e->local_kp) != 0 ||
            RAND_bytes((unsigned char *)&e->local_ssrc, 4) != 1) {
            emit_log("error", "Crypto initialization failed");
            return;
        }
        snprintf(e->remote_peer, sizeof(e->remote_peer), "%s", target);
        e->is_initiator = 1;
        e->call_state = CALL_OUTGOING;

        char pub_hex[X25519_HEX_LEN + 1];
        bytes_to_hex(e->local_kp.pub, SRTP_X25519_PUB_LEN, pub_hex);
        char msg[256];
        snprintf(msg, sizeof(msg), "INVITE %s %08x %s\n",
                 e->remote_peer, e->local_ssrc, pub_hex);
        tcp_send_line(e->tcp_fd, msg);
        emit_call_state(e, "calling", "invite_sent");
        emit_log("info", "Calling %s...", e->remote_peer);
        return;
    }

    if (strcmp(cmd, "accept") == 0) {
        if (!e->registered || e->call_state != CALL_INCOMING_RINGING) return;
        json_get_str(line, "device", e->audio_device, sizeof(e->audio_device));
        int br = e->bitrate;
        if (json_get_int(line, "bitrate", &br) == 0 && br >= 6000) e->bitrate = br;

        if (srtp_x25519_generate(&e->local_kp) != 0 ||
            RAND_bytes((unsigned char *)&e->local_ssrc, 4) != 1) {
            emit_log("error", "Crypto initialization failed");
            return;
        }
        if (srtp_derive_session_keys(&e->local_kp, e->remote_x25519_pub, 0,
                                     &e->srtp_tx, &e->srtp_rx, e->sas_code) != 0) {
            emit_log("error", "SRTP key derivation failed");
            reset_call(e, "srtp_key_error", 1);
            return;
        }

        char pub_hex[X25519_HEX_LEN + 1];
        bytes_to_hex(e->local_kp.pub, SRTP_X25519_PUB_LEN, pub_hex);
        char msg[256];
        snprintf(msg, sizeof(msg), "ACCEPT %s %08x %s\n",
                 e->remote_peer, e->local_ssrc, pub_hex);
        tcp_send_line(e->tcp_fd, msg);

        e->call_state = CALL_PUNCHING;
        e->punch_start_ms = voip_now_ms();
        emit_call_state(e, "punching", "hole_punching");
        emit_log("info", "Accepted call from %s (SAS %s). Starting UDP hole punching...",
                 e->remote_peer, e->sas_code);
        send_punch_probes(e);
        return;
    }

    if (strcmp(cmd, "reject") == 0) {
        if (e->call_state == CALL_INCOMING_RINGING) {
            char reason[64] = "declined";
            json_get_str(line, "reason", reason, sizeof(reason));
            char msg[160];
            snprintf(msg, sizeof(msg), "REJECT %s %s\n", e->remote_peer, reason);
            tcp_send_line(e->tcp_fd, msg);
            reset_call(e, reason, 1);
        }
        return;
    }

    if (strcmp(cmd, "hangup") == 0) {
        if (e->call_state != CALL_IDLE) {
            if (e->connected && e->remote_peer[0]) {
                char msg[128];
                snprintf(msg, sizeof(msg), "BYE %s\n", e->remote_peer);
                tcp_send_line(e->tcp_fd, msg);
            }
            reset_call(e, "local_hangup", 1);
        }
        return;
    }

    if (strcmp(cmd, "set_mute") == 0) {
        json_get_bool(line, "muted", &e->muted);
        return;
    }

    if (strcmp(cmd, "set_deafen") == 0) {
        json_get_bool(line, "deafened", &e->deafened);
        return;
    }

    if (strcmp(cmd, "set_bitrate") == 0) {
        int br = 0;
        if (json_get_int(line, "bitrate", &br) == 0 && br >= 6000) {
            e->bitrate = br;
            if (e->opus_ready) opus_codec_set_bitrate(&e->opus, br);
        }
        return;
    }

    if (strcmp(cmd, "quit") == 0) {
        e->running = 0;
    }
}

static void emit_stats_if_due(engine_t *e, uint64_t now) {
    if (e->call_state != CALL_CONNECTED) return;
    if (now < e->last_stats_ms || now - e->last_stats_ms < 250) return;

    double dt = (double)(now - e->last_stats_ms) / 1000.0;
    if (dt <= 0.0) dt = 0.25;

    uint64_t tx_delta = e->rtp_tx.bytes_sent - e->prev_tx_bytes;
    uint64_t rx_delta = e->rtp_rx.rx_bytes - e->prev_rx_bytes;
    e->prev_tx_bytes = e->rtp_tx.bytes_sent;
    e->prev_rx_bytes = e->rtp_rx.rx_bytes;
    e->last_stats_ms = now;

    double tx_kbps = ((double)tx_delta * 8.0) / (dt * 1000.0);
    double rx_kbps = ((double)rx_delta * 8.0) / (dt * 1000.0);
    double jitter_ms = (e->rtp_rx.jitter * 1000.0) / (double)VOIP_SAMPLE_RATE;

    printf("{\"event\":\"stats\",\"tx_pkts\":%llu,\"rx_pkts\":%llu,\"lost\":%u,"
           "\"jitter_ms\":%.2f,\"rtt_ms\":%.1f,\"tx_kbps\":%.1f,\"rx_kbps\":%.1f,"
           "\"mic_rms\":%.3f,\"spk_rms\":%.3f,"
           "\"srtp_tx_ok\":%llu,\"srtp_rx_ok\":%llu,"
           "\"srtp_auth_fail\":%llu,\"srtp_replay_drop\":%llu,"
           "\"tx_roc\":%u,\"rx_roc\":%u}\n",
           (unsigned long long)e->rtp_tx.packets_sent,
           (unsigned long long)e->rtp_rx.rx_packets,
           e->rtp_rx.rx_lost,
           jitter_ms, e->rtt_ms, tx_kbps, rx_kbps,
           e->mic_rms, e->spk_rms,
           (unsigned long long)e->srtp_tx.packets_ok,
           (unsigned long long)e->srtp_rx.packets_ok,
           (unsigned long long)e->srtp_rx.auth_failures,
           (unsigned long long)e->srtp_rx.replay_drops,
           e->srtp_tx.roc, e->srtp_rx.roc);
    fflush(stdout);
}

int main(int argc, char *argv[]) {
    engine_t e;
    memset(&e, 0, sizeof(e));
    e.running = 1;
    e.tcp_fd = -1;
    e.udp_fd = -1;
    e.bitrate = VOIP_DEFAULT_BITRATE;
    e.audio_backend = AUDIO_BACKEND_AUTO;
    snprintf(e.audio_device, sizeof(e.audio_device), "default");

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--tone") == 0) {
            e.audio_backend = AUDIO_BACKEND_TONE;
            snprintf(e.audio_device, sizeof(e.audio_device), "tone:440");
        } else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) {
            snprintf(e.audio_device, sizeof(e.audio_device), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--bitrate") == 0 && i + 1 < argc) {
            e.bitrate = atoi(argv[++i]);
        }
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    fcntl(STDIN_FILENO, F_SETFL, O_NONBLOCK);

    const char *plat =
#ifdef __linux__
        "linux";
    const char *def_backend = (e.audio_backend == AUDIO_BACKEND_TONE) ? "tone" : "alsa";
#elif defined(__APPLE__)
        "darwin";
    const char *def_backend = (e.audio_backend == AUDIO_BACKEND_TONE) ? "tone" : "coreaudio";
#else
        "unix";
    const char *def_backend = "tone";
#endif
    printf("{\"event\":\"ready\",\"platform\":\"%s\",\"default_backend\":\"%s\"}\n",
           plat, def_backend);
    fflush(stdout);

    while (e.running && !g_sig_stop) {
        struct pollfd pfds[16];
        int nfds = 0;
        int stdin_idx = -1, tcp_idx = -1, udp_idx = -1, audio_start_idx = -1, audio_nfds = 0;

        if (!e.stdin_eof) {
            stdin_idx = nfds;
            pfds[nfds].fd = STDIN_FILENO;
            pfds[nfds].events = POLLIN;
            nfds++;
        }
        if (e.tcp_fd >= 0) {
            tcp_idx = nfds;
            pfds[nfds].fd = e.tcp_fd;
            pfds[nfds].events = POLLIN;
            nfds++;
        }
        if (e.udp_fd >= 0) {
            udp_idx = nfds;
            pfds[nfds].fd = e.udp_fd;
            pfds[nfds].events = POLLIN;
            nfds++;
        }
        if (e.audio && e.call_state == CALL_CONNECTED) {
            audio_start_idx = nfds;
            audio_nfds = audio_get_poll_fds(e.audio, &pfds[nfds], 16 - nfds);
            nfds += audio_nfds;
        }

        int timeout_ms = (e.call_state == CALL_PUNCHING) ? 50 : 100;
        int pr = poll(pfds, (nfds_t)nfds, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        uint64_t now = voip_now_ms();

        /* Process stdin NDJSON commands */
        if (stdin_idx >= 0 && (pfds[stdin_idx].revents & (POLLIN | POLLHUP))) {
            ssize_t n = read(STDIN_FILENO, e.stdin_inbuf + e.stdin_inlen,
                             sizeof(e.stdin_inbuf) - 1 - e.stdin_inlen);
            if (n > 0) {
                e.stdin_inlen += (size_t)n;
                e.stdin_inbuf[e.stdin_inlen] = '\0';
                char *start = e.stdin_inbuf;
                char *nl;
                while ((nl = strchr(start, '\n')) != NULL) {
                    *nl = '\0';
                    handle_gui_command(&e, start);
                    start = nl + 1;
                }
                size_t rem = strlen(start);
                if (rem > 0 && start != e.stdin_inbuf) memmove(e.stdin_inbuf, start, rem);
                e.stdin_inlen = rem;
                e.stdin_inbuf[e.stdin_inlen] = '\0';
            } else if (n == 0) {
                e.stdin_eof = 1;
                e.running = 0;
            }
        }

        /* Process TCP signaling messages */
        if (tcp_idx >= 0 && (pfds[tcp_idx].revents & (POLLERR | POLLHUP | POLLNVAL))) {
            disconnect_server(&e, "signaling_connection_lost");
        } else if (tcp_idx >= 0 && (pfds[tcp_idx].revents & POLLIN)) {
            ssize_t n = recv(e.tcp_fd, e.tcp_inbuf + e.tcp_inlen,
                             sizeof(e.tcp_inbuf) - 1 - e.tcp_inlen, 0);
            if (n <= 0) {
                if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    disconnect_server(&e, "signaling_eof");
                }
            } else {
                e.tcp_inlen += (size_t)n;
                e.tcp_inbuf[e.tcp_inlen] = '\0';
                char *start = e.tcp_inbuf;
                char *nl;
                while ((nl = strchr(start, '\n')) != NULL) {
                    *nl = '\0';
                    handle_server_line(&e, start);
                    start = nl + 1;
                }
                size_t rem = strlen(start);
                if (rem > 0 && start != e.tcp_inbuf) memmove(e.tcp_inbuf, start, rem);
                e.tcp_inlen = rem;
                e.tcp_inbuf[e.tcp_inlen] = '\0';
            }
        }

        /* Process incoming UDP (hole punching + SRTP audio) */
        if (udp_idx >= 0 && (pfds[udp_idx].revents & POLLIN)) {
            handle_udp_rx(&e);
        }

        /* Process captured audio -> Opus -> RTP -> SRTP -> UDP */
        if (audio_start_idx >= 0 && audio_nfds > 0 &&
            audio_capture_ready(e.audio, &pfds[audio_start_idx], audio_nfds)) {
            handle_audio_capture(&e);
        }

        /* Periodic NAT hole-punching keepalives */
        now = voip_now_ms();
        if (e.registered && now >= e.last_punch_reg_ms && now - e.last_punch_reg_ms >= 15000) {
            send_punch_reg(&e);
        }
        if (e.call_state == CALL_PUNCHING) {
            if (now >= e.last_peer_ping_ms && now - e.last_peer_ping_ms >= 100) {
                send_punch_probes(&e);
            }
            if (now >= e.punch_start_ms && now - e.punch_start_ms >= 15000) {
                emit_log("error", "UDP hole punching timed out after 15s");
                char msg[128];
                snprintf(msg, sizeof(msg), "BYE %s\n", e.remote_peer);
                tcp_send_line(e.tcp_fd, msg);
                reset_call(&e, "punch_timeout", 1);
            }
        } else if (e.call_state == CALL_CONNECTED &&
                   now >= e.last_peer_ping_ms && now - e.last_peer_ping_ms >= 2000) {
            send_punch_probes(&e);
        }

        emit_stats_if_due(&e, now);
    }

    disconnect_server(&e, "shutdown");
    return 0;
}

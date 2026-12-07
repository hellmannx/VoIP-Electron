#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "../common/protocol.h"

#define MAX_CLIENTS 64

typedef struct {
    int active;
    int tcp_fd;
    int registered;
    char peer_id[MAX_PEER_ID_LEN];
    uint8_t punch_token[PUNCH_TOKEN_BYTES];

    struct sockaddr_in pub_addr;
    int has_pub_addr;

    char local_ip[INET_ADDRSTRLEN];
    uint16_t local_port;

    char inbuf[MAX_SIG_LINE_LEN * 2];
    size_t inlen;
} peer_client_t;

static volatile sig_atomic_t g_running = 1;
static peer_client_t g_clients[MAX_CLIENTS];

static void on_signal(int sig) {
    (void)sig;
    g_running = 0;
}

static int gen_random_bytes(uint8_t *out, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = hex[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static int valid_peer_id(const char *id) {
    size_t len = strlen(id);
    if (len == 0 || len >= MAX_PEER_ID_LEN) return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)id[i];
        if (!isalnum(c) && c != '_' && c != '-') return 0;
    }
    return 1;
}

static int send_line(int fd, const char *line) {
    size_t len = strlen(line);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, line + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                /* Wait briefly for socket writability */
                struct pollfd p = { .fd = fd, .events = POLLOUT };
                if (poll(&p, 1, 200) <= 0) return -1;
                continue;
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static peer_client_t *find_peer_by_id(const char *peer_id) {
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (g_clients[i].active && g_clients[i].registered &&
            strcmp(g_clients[i].peer_id, peer_id) == 0) {
            return &g_clients[i];
        }
    }
    return NULL;
}

static void broadcast_peers(void) {
    char msg[MAX_SIG_LINE_LEN * 2];
    int pos = snprintf(msg, sizeof(msg), "PEERS ");
    int first = 1;
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (g_clients[i].active && g_clients[i].registered) {
            int rem = (int)sizeof(msg) - pos - 4;
            if (rem <= (int)MAX_PEER_ID_LEN) break;
            if (!first) {
                msg[pos++] = ',';
            }
            pos += snprintf(msg + pos, (size_t)rem, "%s", g_clients[i].peer_id);
            first = 0;
        }
    }
    if (first) {
        pos += snprintf(msg + pos, sizeof(msg) - (size_t)pos, "-");
    }
    msg[pos++] = '\n';
    msg[pos] = '\0';

    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (g_clients[i].active && g_clients[i].registered) {
            send_line(g_clients[i].tcp_fd, msg);
        }
    }
}

static void send_peers_to(peer_client_t *c) {
    char msg[MAX_SIG_LINE_LEN * 2];
    int pos = snprintf(msg, sizeof(msg), "PEERS ");
    int first = 1;
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (g_clients[i].active && g_clients[i].registered) {
            int rem = (int)sizeof(msg) - pos - 4;
            if (rem <= (int)MAX_PEER_ID_LEN) break;
            if (!first) msg[pos++] = ',';
            pos += snprintf(msg + pos, (size_t)rem, "%s", g_clients[i].peer_id);
            first = 0;
        }
    }
    if (first) {
        pos += snprintf(msg + pos, sizeof(msg) - (size_t)pos, "-");
    }
    msg[pos++] = '\n';
    msg[pos] = '\0';
    send_line(c->tcp_fd, msg);
}

static void remove_client(int idx) {
    peer_client_t *c = &g_clients[idx];
    if (!c->active) return;
    int was_reg = c->registered;
    if (was_reg) {
        fprintf(stderr, "[server] Peer disconnected: %s\n", c->peer_id);
    }
    close(c->tcp_fd);
    memset(c, 0, sizeof(*c));
    if (was_reg) {
        broadcast_peers();
    }
}

static void format_endpoints(const peer_client_t *p, char *pub_ip, size_t pub_sz,
                             uint16_t *pub_port, char *loc_ip, size_t loc_sz,
                             uint16_t *loc_port) {
    if (p->has_pub_addr) {
        inet_ntop(AF_INET, &p->pub_addr.sin_addr, pub_ip, (socklen_t)pub_sz);
        *pub_port = ntohs(p->pub_addr.sin_port);
    } else {
        snprintf(pub_ip, pub_sz, "0.0.0.0");
        *pub_port = 0;
    }
    if (p->local_ip[0] != '\0') {
        snprintf(loc_ip, loc_sz, "%s", p->local_ip);
        *loc_port = p->local_port;
    } else {
        snprintf(loc_ip, loc_sz, "0.0.0.0");
        *loc_port = 0;
    }
}

static void handle_sig_line(peer_client_t *c, char *line) {
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n')) {
        line[--len] = '\0';
    }
    if (len == 0) return;

    char *saveptr = NULL;
    char *cmd = strtok_r(line, " ", &saveptr);
    if (!cmd) return;

    if (strcmp(cmd, "PING") == 0) {
        send_line(c->tcp_fd, "PONG\n");
        return;
    }

    if (strcmp(cmd, "REGISTER") == 0) {
        char *peer_id = strtok_r(NULL, " ", &saveptr);
        char *local_ip = strtok_r(NULL, " ", &saveptr);
        char *local_port_s = strtok_r(NULL, " ", &saveptr);

        if (!peer_id || !valid_peer_id(peer_id)) {
            send_line(c->tcp_fd, "ERR invalid_peer_id\n");
            return;
        }
        peer_client_t *existing = find_peer_by_id(peer_id);
        if (existing && existing != c) {
            send_line(c->tcp_fd, "ERR peer_id_in_use\n");
            return;
        }
        snprintf(c->peer_id, sizeof(c->peer_id), "%s", peer_id);
        if (local_ip && strlen(local_ip) < sizeof(c->local_ip)) {
            snprintf(c->local_ip, sizeof(c->local_ip), "%s", local_ip);
        } else {
            snprintf(c->local_ip, sizeof(c->local_ip), "0.0.0.0");
        }
        c->local_port = local_port_s ? (uint16_t)atoi(local_port_s) : 0;

        if (gen_random_bytes(c->punch_token, PUNCH_TOKEN_BYTES) != 0) {
            send_line(c->tcp_fd, "ERR token_gen_failed\n");
            return;
        }
        c->registered = 1;

        char tok_hex[PUNCH_TOKEN_HEX_LEN + 1];
        bytes_to_hex(c->punch_token, PUNCH_TOKEN_BYTES, tok_hex);

        char reply[256];
        snprintf(reply, sizeof(reply), "REGISTERED %s %s\n", c->peer_id, tok_hex);
        send_line(c->tcp_fd, reply);

        fprintf(stderr, "[server] Peer registered: %s (local %s:%u)\n",
                c->peer_id, c->local_ip, c->local_port);
        broadcast_peers();
        return;
    }

    if (!c->registered) {
        send_line(c->tcp_fd, "ERR not_registered\n");
        return;
    }

    if (strcmp(cmd, "LIST") == 0) {
        send_peers_to(c);
        return;
    }

    if (strcmp(cmd, "INVITE") == 0) {
        char *to_id = strtok_r(NULL, " ", &saveptr);
        char *ssrc_hex = strtok_r(NULL, " ", &saveptr);
        char *pub_hex = strtok_r(NULL, " ", &saveptr);
        if (!to_id || !ssrc_hex || !pub_hex) {
            send_line(c->tcp_fd, "ERR bad_invite\n");
            return;
        }
        if (strcmp(to_id, c->peer_id) == 0) {
            send_line(c->tcp_fd, "ERR cannot_call_self\n");
            return;
        }
        peer_client_t *target = find_peer_by_id(to_id);
        if (!target) {
            char msg[128];
            snprintf(msg, sizeof(msg), "REJECTED %s offline\n", to_id);
            send_line(c->tcp_fd, msg);
            return;
        }

        char pub_ip[INET_ADDRSTRLEN], loc_ip[INET_ADDRSTRLEN];
        uint16_t pub_port = 0, loc_port = 0;
        format_endpoints(c, pub_ip, sizeof(pub_ip), &pub_port,
                         loc_ip, sizeof(loc_ip), &loc_port);

        char fwd[MAX_SIG_LINE_LEN];
        snprintf(fwd, sizeof(fwd), "INCOMING %s %s %s %s %u %s %u\n",
                 c->peer_id, ssrc_hex, pub_hex, pub_ip, pub_port, loc_ip, loc_port);
        send_line(target->tcp_fd, fwd);
        fprintf(stderr, "[server] INVITE %s -> %s (caller pub %s:%u)\n",
                c->peer_id, to_id, pub_ip, pub_port);
        return;
    }

    if (strcmp(cmd, "RINGING") == 0) {
        char *to_id = strtok_r(NULL, " ", &saveptr);
        if (!to_id) return;
        peer_client_t *target = find_peer_by_id(to_id);
        if (target) {
            char fwd[128];
            snprintf(fwd, sizeof(fwd), "RINGING %s\n", c->peer_id);
            send_line(target->tcp_fd, fwd);
        }
        return;
    }

    if (strcmp(cmd, "ACCEPT") == 0) {
        char *to_id = strtok_r(NULL, " ", &saveptr);
        char *ssrc_hex = strtok_r(NULL, " ", &saveptr);
        char *pub_hex = strtok_r(NULL, " ", &saveptr);
        if (!to_id || !ssrc_hex || !pub_hex) {
            send_line(c->tcp_fd, "ERR bad_accept\n");
            return;
        }
        peer_client_t *target = find_peer_by_id(to_id);
        if (!target) {
            char msg[128];
            snprintf(msg, sizeof(msg), "BYE %s\n", to_id);
            send_line(c->tcp_fd, msg);
            return;
        }

        char c_pub_ip[INET_ADDRSTRLEN], c_loc_ip[INET_ADDRSTRLEN];
        uint16_t c_pub_port = 0, c_loc_port = 0;
        format_endpoints(c, c_pub_ip, sizeof(c_pub_ip), &c_pub_port,
                         c_loc_ip, sizeof(c_loc_ip), &c_loc_port);

        char fwd[MAX_SIG_LINE_LEN];
        snprintf(fwd, sizeof(fwd), "ACCEPTED %s %s %s %s %u %s %u\n",
                 c->peer_id, ssrc_hex, pub_hex, c_pub_ip, c_pub_port, c_loc_ip, c_loc_port);
        send_line(target->tcp_fd, fwd);

        /* Also send caller's latest endpoint to callee in case NAT mapped it after INVITE */
        char t_pub_ip[INET_ADDRSTRLEN], t_loc_ip[INET_ADDRSTRLEN];
        uint16_t t_pub_port = 0, t_loc_port = 0;
        format_endpoints(target, t_pub_ip, sizeof(t_pub_ip), &t_pub_port,
                         t_loc_ip, sizeof(t_loc_ip), &t_loc_port);

        char ep[MAX_SIG_LINE_LEN];
        snprintf(ep, sizeof(ep), "PEER_ENDPOINT %s %s %u %s %u\n",
                 target->peer_id, t_pub_ip, t_pub_port, t_loc_ip, t_loc_port);
        send_line(c->tcp_fd, ep);

        fprintf(stderr, "[server] ACCEPT %s -> %s (punch pair %s:%u <-> %s:%u)\n",
                c->peer_id, to_id, c_pub_ip, c_pub_port, t_pub_ip, t_pub_port);
        return;
    }

    if (strcmp(cmd, "REJECT") == 0) {
        char *to_id = strtok_r(NULL, " ", &saveptr);
        char *reason = strtok_r(NULL, " ", &saveptr);
        if (!to_id) return;
        peer_client_t *target = find_peer_by_id(to_id);
        if (target) {
            char fwd[160];
            snprintf(fwd, sizeof(fwd), "REJECTED %s %s\n",
                     c->peer_id, reason ? reason : "declined");
            send_line(target->tcp_fd, fwd);
        }
        return;
    }

    if (strcmp(cmd, "BYE") == 0) {
        char *to_id = strtok_r(NULL, " ", &saveptr);
        if (!to_id) return;
        peer_client_t *target = find_peer_by_id(to_id);
        if (target) {
            char fwd[128];
            snprintf(fwd, sizeof(fwd), "BYE %s\n", c->peer_id);
            send_line(target->tcp_fd, fwd);
        }
        return;
    }

    send_line(c->tcp_fd, "ERR unknown_command\n");
}

static void handle_udp_packet(int udp_fd) {
    uint8_t buf[256];
    struct sockaddr_in src;
    socklen_t srclen = sizeof(src);
    ssize_t n = recvfrom(udp_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
    if (n < 0) return;

    if (n == UDP_PUNCH_REG_SIZE && buf[0] == UDP_CTRL_VERSION && buf[1] == UDP_MSG_PUNCH_REG) {
        char peer_id[MAX_PEER_ID_LEN];
        memcpy(peer_id, buf + 2, MAX_PEER_ID_LEN);
        peer_id[MAX_PEER_ID_LEN - 1] = '\0';

        peer_client_t *c = find_peer_by_id(peer_id);
        if (!c) return;
        if (memcmp(buf + 34, c->punch_token, PUNCH_TOKEN_BYTES) != 0) {
            fprintf(stderr, "[server] Invalid UDP punch token for %s\n", peer_id);
            return;
        }

        int changed = (!c->has_pub_addr ||
                       c->pub_addr.sin_addr.s_addr != src.sin_addr.s_addr ||
                       c->pub_addr.sin_port != src.sin_port);
        c->pub_addr = src;
        c->has_pub_addr = 1;

        uint8_t ack[UDP_PUNCH_REG_ACK_SIZE];
        ack[0] = UDP_CTRL_VERSION;
        ack[1] = UDP_MSG_PUNCH_REG_ACK;
        memcpy(ack + 2, &src.sin_addr.s_addr, 4);
        memcpy(ack + 6, &src.sin_port, 2);
        sendto(udp_fd, ack, sizeof(ack), 0, (struct sockaddr *)&src, srclen);

        if (changed) {
            char ip_str[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &src.sin_addr, ip_str, sizeof(ip_str));
            uint16_t port = ntohs(src.sin_port);

            char msg[128];
            snprintf(msg, sizeof(msg), "PUB_ENDPOINT %s %u\n", ip_str, port);
            send_line(c->tcp_fd, msg);
            fprintf(stderr, "[server] UDP hole-punch registered %s -> %s:%u\n",
                    c->peer_id, ip_str, port);
        }
    }
}

static void daemonize_process(void) {
    pid_t pid = fork();
    if (pid < 0) exit(EXIT_FAILURE);
    if (pid > 0) exit(EXIT_SUCCESS);
    if (setsid() < 0) exit(EXIT_FAILURE);
    pid = fork();
    if (pid < 0) exit(EXIT_FAILURE);
    if (pid > 0) exit(EXIT_SUCCESS);
    umask(0);
    if (chdir("/") != 0) {}
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, STDIN_FILENO);
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        if (devnull > 2) close(devnull);
    }
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s [-u udp_port] [-s sig_port] [-d]\n", prog);
}

int main(int argc, char *argv[]) {
    uint16_t udp_port = DEFAULT_UDP_PORT;
    uint16_t sig_port = DEFAULT_SIG_PORT;
    int daemonize = 0;

    int opt;
    while ((opt = getopt(argc, argv, "u:s:dh")) != -1) {
        switch (opt) {
        case 'u': udp_port = (uint16_t)atoi(optarg); break;
        case 's': sig_port = (uint16_t)atoi(optarg); break;
        case 'd': daemonize = 1; break;
        case 'h': usage(argv[0]); return 0;
        default: usage(argv[0]); return 1;
        }
    }

    if (daemonize) {
        daemonize_process();
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    int tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (udp_fd < 0 || tcp_fd < 0) {
        perror("socket");
        return 1;
    }

    int yes = 1;
    setsockopt(udp_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(udp_port);
    if (bind(udp_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind udp");
        return 1;
    }

    addr.sin_port = htons(sig_port);
    if (bind(tcp_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind tcp");
        return 1;
    }

    if (listen(tcp_fd, 16) < 0) {
        perror("listen");
        return 1;
    }

    fcntl(udp_fd, F_SETFL, O_NONBLOCK);
    fcntl(tcp_fd, F_SETFL, O_NONBLOCK);

    fprintf(stderr, "[server] VoIP Signaling (TCP :%u) + UDP Hole-Punching (UDP :%u) ready\n",
            sig_port, udp_port);

    while (g_running) {
        struct pollfd pfds[2 + MAX_CLIENTS];
        int client_map[2 + MAX_CLIENTS];
        int nfds = 0;

        pfds[nfds].fd = udp_fd;
        pfds[nfds].events = POLLIN;
        client_map[nfds++] = -1;

        pfds[nfds].fd = tcp_fd;
        pfds[nfds].events = POLLIN;
        client_map[nfds++] = -2;

        for (int i = 0; i < MAX_CLIENTS; ++i) {
            if (g_clients[i].active) {
                pfds[nfds].fd = g_clients[i].tcp_fd;
                pfds[nfds].events = POLLIN;
                client_map[nfds++] = i;
            }
        }

        int pr = poll(pfds, (nfds_t)nfds, 500);
        if (pr < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        if (pr == 0) continue;

        if (pfds[0].revents & POLLIN) {
            handle_udp_packet(udp_fd);
        }

        if (pfds[1].revents & POLLIN) {
            struct sockaddr_in cli_addr;
            socklen_t cli_len = sizeof(cli_addr);
            int cfd = accept(tcp_fd, (struct sockaddr *)&cli_addr, &cli_len);
            if (cfd >= 0) {
                int slot = -1;
                for (int i = 0; i < MAX_CLIENTS; ++i) {
                    if (!g_clients[i].active) {
                        slot = i;
                        break;
                    }
                }
                if (slot < 0) {
                    send_line(cfd, "ERR server_full\n");
                    close(cfd);
                } else {
                    fcntl(cfd, F_SETFL, O_NONBLOCK);
                    memset(&g_clients[slot], 0, sizeof(g_clients[slot]));
                    g_clients[slot].active = 1;
                    g_clients[slot].tcp_fd = cfd;
                }
            }
        }

        for (int i = 2; i < nfds; ++i) {
            int idx = client_map[i];
            if (idx < 0 || !g_clients[idx].active) continue;
            if (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                remove_client(idx);
                continue;
            }
            if (pfds[i].revents & POLLIN) {
                peer_client_t *c = &g_clients[idx];
                ssize_t n = recv(c->tcp_fd, c->inbuf + c->inlen,
                                 sizeof(c->inbuf) - 1 - c->inlen, 0);
                if (n <= 0) {
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                        continue;
                    }
                    remove_client(idx);
                    continue;
                }
                c->inlen += (size_t)n;
                c->inbuf[c->inlen] = '\0';

                char *start = c->inbuf;
                char *nl;
                while ((nl = strchr(start, '\n')) != NULL) {
                    *nl = '\0';
                    handle_sig_line(c, start);
                    start = nl + 1;
                }
                size_t rem = strlen(start);
                if (rem > 0 && start != c->inbuf) {
                    memmove(c->inbuf, start, rem);
                }
                c->inlen = rem;
                c->inbuf[c->inlen] = '\0';
                if (c->inlen >= sizeof(c->inbuf) - 1) {
                    /* Line too long; reset */
                    c->inlen = 0;
                }
            }
        }
    }

    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (g_clients[i].active) close(g_clients[i].tcp_fd);
    }
    close(udp_fd);
    close(tcp_fd);
    return 0;
}

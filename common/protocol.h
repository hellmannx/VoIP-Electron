#ifndef VOIP_PROTOCOL_H
#define VOIP_PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

#define DEFAULT_UDP_PORT 10000
#define DEFAULT_SIG_PORT 10001

#define MAX_PEER_ID_LEN 32
#define MAX_SIG_LINE_LEN 1024
#define PUNCH_TOKEN_BYTES 16
#define PUNCH_TOKEN_HEX_LEN (PUNCH_TOKEN_BYTES * 2)
#define X25519_KEY_BYTES 32
#define X25519_HEX_LEN (X25519_KEY_BYTES * 2)

/*
 * UDP Packet Demultiplexing (RFC 7983 style):
 * RTP/SRTP packets always have version V=2 in the top two bits of byte 0
 * (0x80..0xBF). Hole-punching control packets start with 0x01.
 */
#define UDP_CTRL_VERSION 0x01

typedef enum {
    UDP_MSG_PUNCH_REG     = 1, /* Client -> Server: register NAT-mapped UDP socket */
    UDP_MSG_PUNCH_REG_ACK = 2, /* Server -> Client: report observed public IP:port */
    UDP_MSG_PEER_PING     = 3, /* Peer   -> Peer:   hole-punching / keepalive probe */
    UDP_MSG_PEER_PONG     = 4  /* Peer   -> Peer:   hole-punching / RTT reply */
} udp_ctrl_type_t;

/*
 * Wire formats (big-endian integers, packed byte arrays):
 *
 * UDP_MSG_PUNCH_REG (56 bytes):
 *   [0]      uint8_t  version (0x01)
 *   [1]      uint8_t  type    (UDP_MSG_PUNCH_REG)
 *   [2..33]  char     peer_id[32] (null-padded)
 *   [34..49] uint8_t  token[16]
 *   [50..53] uint32_t local_ip_be
 *   [54..55] uint16_t local_port_be
 *
 * UDP_MSG_PUNCH_REG_ACK (8 bytes):
 *   [0]      uint8_t  version (0x01)
 *   [1]      uint8_t  type    (UDP_MSG_PUNCH_REG_ACK)
 *   [2..5]   uint32_t observed_ip_be
 *   [6..7]   uint16_t observed_port_be
 *
 * UDP_MSG_PEER_PING / UDP_MSG_PEER_PONG (46 bytes):
 *   [0]      uint8_t  version (0x01)
 *   [1]      uint8_t  type    (3 or 4)
 *   [2..5]   uint32_t seq_be
 *   [6..37]  char     sender_id[32]
 *   [38..45] uint64_t timestamp_ms_be
 */
#define UDP_PUNCH_REG_SIZE     56
#define UDP_PUNCH_REG_ACK_SIZE 8
#define UDP_PEER_PING_SIZE     46

static inline int is_rtp_or_srtp_packet(const uint8_t *buf, size_t len) {
    if (len < 12) return 0;
    return ((buf[0] >> 6) & 0x03) == 2;
}

static inline int is_udp_ctrl_packet(const uint8_t *buf, size_t len) {
    if (len < 2) return 0;
    return buf[0] == UDP_CTRL_VERSION;
}

#endif /* VOIP_PROTOCOL_H */

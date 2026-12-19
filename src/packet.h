#ifndef PACKET_H
#define PACKET_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

typedef enum { OTHER, TCP, UDP, ICMP, ICMP6, PROTOCOLS } Protocol;
extern const char *const names[PROTOCOLS];

typedef struct {
    unsigned version;
    uint8_t src[16], dst[16];
    uint16_t ether_type, sport, dport;
    uint8_t next, type, code, flags;
    Protocol protocol;
    bool fragment, has_transport, short_capture;
} Packet;

/* A non-NULL message explains why decoding stopped. */
const char *decode(Packet *pkt, const uint8_t *data, size_t captured, size_t wire);

#endif

#include "packet.h"
#include "bytes.h"
#include <string.h>

const char *const names[PROTOCOLS] = {"OTHER", "TCP", "UDP", "ICMP", "ICMPv6"};

/* Available bytes and the enclosing protocol's declared extent are distinct. */
typedef struct {
    const uint8_t *p;
    size_t have, length;
} Span;

static void skip(Span *s, size_t n) {
    s->p += n;
    s->have -= n;
    s->length -= n;
}

static bool fits(Packet *pkt, Span s, size_t n) {
    if (n > s.length) return false;
    if (n <= s.have) return true;
    pkt->short_capture = true;
    return false;
}

static Protocol classify(const Packet *pkt) {
    switch (pkt->next) {
    case 6: return TCP;
    case 17: return UDP;
    case 1: return pkt->version == 4 ? ICMP : OTHER;
    case 58: return pkt->version == 6 ? ICMP6 : OTHER;
    default: return OTHER;
    }
}

static const char *transport(Packet *pkt, Span s) {
    const uint8_t *p = s.p;
    pkt->protocol = classify(pkt);
    if (pkt->fragment || pkt->protocol == OTHER) return NULL;

    if (pkt->protocol == TCP) {
        if (!fits(pkt, s, 20)) return "short TCP header";
        size_t n = (size_t)(p[12] >> 4) * 4;
        if (n < 20 || !fits(pkt, s, n)) return "invalid TCP data offset";
        pkt->flags = p[13];
    } else if (pkt->protocol == UDP) {
        if (!fits(pkt, s, 8)) return "short UDP header";
        uint16_t n = be16(p + 4);
        if (n < 8 || n > s.length) return "invalid UDP length";
    } else {
        if (!fits(pkt, s, 8)) return "short ICMP header";
        pkt->type = p[0];
        pkt->code = p[1];
        pkt->has_transport = true;
        return NULL;
    }
    pkt->sport = be16(p);
    pkt->dport = be16(p + 2);
    pkt->has_transport = true;
    return NULL;
}

static const char *ipv4(Packet *pkt, Span s) {
    if (!fits(pkt, s, 20)) return "short IPv4 header";
    const uint8_t *p = s.p;
    size_t hlen = (size_t)(p[0] & 15) * 4;
    size_t total = be16(p + 2);
    if ((p[0] >> 4) != 4 || hlen < 20) return "invalid IPv4 version or IHL";
    if (total < hlen || total > s.length) return "invalid IPv4 total length";
    pkt->version = 4;
    memcpy(pkt->src, p + 12, 4);
    memcpy(pkt->dst, p + 16, 4);
    pkt->next = p[9];
    pkt->fragment = (be16(p + 6) & 0x3fff) != 0;
    if (!fits(pkt, s, hlen)) return "short IPv4 options";
    s.length = total;
    skip(&s, hlen);
    return transport(pkt, s);
}

static bool extension(uint8_t next) {
    return next == 0 || next == 43 || next == 44 || next == 51 || next == 60;
}

static const char *ipv6(Packet *pkt, Span s) {
    if (!fits(pkt, s, 40)) return "short IPv6 header";
    const uint8_t *p = s.p;
    if ((p[0] >> 4) != 6) return "invalid IPv6 version";
    size_t total = 40u + be16(p + 4);
    if (total > s.length) return "invalid IPv6 payload length";
    pkt->version = 6;
    memcpy(pkt->src, p + 8, 16);
    memcpy(pkt->dst, p + 24, 16);
    pkt->next = p[6];
    s.length = total;
    skip(&s, 40);
    while (extension(pkt->next)) {
        if (!fits(pkt, s, 2)) return "short IPv6 extension";
        size_t n;
        if (pkt->next == 44) {
            n = 8;
            if (!fits(pkt, s, n)) return "short IPv6 fragment header";
            pkt->fragment = (be16(s.p + 2) & 0xfff9) != 0;
        } else if (pkt->next == 51) {
            n = (s.p[1] + 2u) * 4u;
            if (n < 12) return "invalid AH length";
        } else {
            n = (s.p[1] + 1u) * 8u;
        }
        if (!fits(pkt, s, n)) return "invalid IPv6 extension length";
        pkt->next = s.p[0];
        skip(&s, n);
        if (pkt->fragment) break;
    }
    return transport(pkt, s);
}

const char *decode(Packet *pkt, const uint8_t *data, size_t captured, size_t wire) {
    *pkt = (Packet){0};
    Span s = {data, captured, wire};
    if (!fits(pkt, s, 14)) return "short Ethernet header";
    pkt->ether_type = be16(data + 12);
    skip(&s, 14);
    while (pkt->ether_type == 0x8100 || pkt->ether_type == 0x88a8) {
        if (!fits(pkt, s, 4)) return "short VLAN header";
        pkt->ether_type = be16(s.p + 2);
        skip(&s, 4);
    }
    switch (pkt->ether_type) {
    case 0x0800: return ipv4(pkt, s);
    case 0x86dd: return ipv6(pkt, s);
    default: return NULL;
    }
}

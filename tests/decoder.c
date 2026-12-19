#include "packet.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void ipv4_tests(void) {
    uint8_t b[64] = {[12]=8, [14]=0x45, [17]=40, [23]=6,
                     [35]=80, [37]=53, [46]=0x50, [47]=0x12};
    Packet p;
    for (size_t n = 0; n < 54; ++n) {
        uint8_t *cut = malloc(n + 1);
        assert(cut);
        memcpy(cut + 1, b, n);
        assert(decode(&p, cut + 1, n, 54) && p.short_capture);
        free(cut);
    }
    assert(!decode(&p, b, 54, 54) && p.protocol == TCP && p.flags == 0x12);
    assert(p.sport == 80 && p.dport == 53);
    b[46] = 0x40;
    assert(decode(&p, b, 54, 54) && !p.short_capture);
    b[20] = 0x20;
    assert(!decode(&p, b, 54, 54) && p.fragment && !p.has_transport);
    b[20] = 0;
    b[14] = 0x44;
    assert(decode(&p, b, 54, 54));
    b[14] = 0x46;
    b[23] = 17;
    b[39] = 11;
    b[41] = 22;
    b[43] = 16;
    assert(!decode(&p, b, 46, 54) && p.sport == 11 && p.dport == 22);
    b[43] = 17;
    assert(decode(&p, b, 54, 54));
    b[17] = 12;
    assert(decode(&p, b, 54, 54));
    b[17] = 41;
    assert(decode(&p, b, 54, 54));
    b[13] = 6;
    assert(!decode(&p, b, 54, 54) && !p.version && p.protocol == OTHER);
}

static void ipv6_tests(void) {
    uint8_t b[80] = {[12]=0x86, [13]=0xdd, [14]=0x60, [19]=24,
                     [20]=0, [54]=60, [62]=58, [70]=128};
    Packet p;
    for (size_t n = 0; n < 78; ++n) {
        uint8_t *cut = malloc(n + 1);
        assert(cut);
        memcpy(cut + 1, b, n);
        assert(decode(&p, cut + 1, n, 78) && p.short_capture);
        free(cut);
    }
    assert(!decode(&p, b, 78, 78) && p.protocol == ICMP6 && p.type == 128);
    b[55] = 255;
    assert(decode(&p, b, 78, 78));
    b[55] = 0;
    b[20] = 44;
    b[57] = 8;
    b[54] = 6;
    assert(!decode(&p, b, 78, 78) && p.fragment && !p.has_transport);
    b[20] = 51;
    assert(decode(&p, b, 78, 78));
    b[55] = 2;
    b[54] = 58;
    assert(!decode(&p, b, 78, 78) && p.protocol == ICMP6);
    b[19] = 25;
    assert(decode(&p, b, 78, 78));
    b[19] = 0;
    b[20] = 59;
    assert(!decode(&p, b, 54, 54) && p.protocol == OTHER);
}

int main(void) {
    uint8_t qinq[50] = {[12]=0x88, [13]=0xa8, [16]=0x81, [20]=8,
                        [22]=0x45, [25]=28, [31]=1, [42]=8};
    Packet p;
    assert(!decode(&p, qinq, sizeof qinq, sizeof qinq));
    assert(p.protocol == ICMP && p.type == 8 && !p.code);
    assert(decode(&p, qinq, 19, 50) && p.short_capture);
    ipv4_tests();
    ipv6_tests();
    puts("PASS  decoder: IPv4, IPv6, VLAN, fragments and 132 capture boundaries");
}

#include "capture.h"
#include "packet.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

typedef struct {
    const char *path;
    unsigned ip_version, version;
    uint8_t ip[16];
    bool summary, by_protocol;
    Protocol protocol;
} Options;

typedef struct {
    uint64_t records, matched, bytes, malformed, truncated, incomplete;
    uint64_t v4, v6, fragments, counts[PROTOCOLS];
} Stats;

static void usage(FILE *f) {
    fputs("Usage: pcap-analyzer [--summary] [--ip ADDRESS] [--proto NAME] FILE\n"
          "  --ip       Match source or destination IPv4/IPv6 address\n"
          "  --proto    tcp, udp, icmp, icmpv6, ipv4, ipv6 or other\n"
          "  --summary  Skip packet lines, keep statistics and warnings\n"
          "  --help     Show this message\n", f);
}

static bool protocol_arg(Options *o, const char *value) {
    if (!strcasecmp(value, "ipv4")) o->version = 4;
    else if (!strcasecmp(value, "ipv6")) o->version = 6;
    else {
        for (int i = 0; i < PROTOCOLS; i++) {
            if (strcasecmp(value, names[i]) == 0) {
                o->by_protocol = true;
                o->protocol = (Protocol)i;
                return true;
            }
        }
        return false;
    }
    return true;
}

static bool arguments(Options *o, int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--summary")) o->summary = true;
        else if (!strcmp(a, "--proto")) {
            if (o->version || o->by_protocol || ++i == argc || !protocol_arg(o, argv[i]))
                return false;
        } else if (!strcmp(a, "--ip")) {
            if (o->ip_version || ++i == argc) return false;
            if (inet_pton(AF_INET, argv[i], o->ip) == 1) o->ip_version = 4;
            else if (inet_pton(AF_INET6, argv[i], o->ip) == 1) o->ip_version = 6;
            else return false;
        } else if (!strcmp(a, "--") && !o->path && i + 2 == argc) {
            o->path = argv[++i];
        } else if (*a == '-' || o->path) return false;
        else o->path = a;
    }
    return o->path != NULL;
}

static bool matches(const Options *o, const Packet *p) {
    if (o->version && o->version != p->version) return false;
    if (o->by_protocol && o->protocol != p->protocol) return false;
    if (!o->ip_version) return true;
    if (o->ip_version != p->version) return false;
    size_t len = p->version == 4 ? 4 : 16;
    return !memcmp(o->ip, p->src, len) || !memcmp(o->ip, p->dst, len);
}

static void endpoint(const uint8_t *ip, unsigned version, bool ports, uint16_t port) {
    char text[INET6_ADDRSTRLEN];
    const char *addr = inet_ntop(version == 4 ? AF_INET : AF_INET6, ip, text, sizeof text);
    if (!addr) addr = "?";
    if (!ports) printf("%s", addr);
    else if (version == 6) printf("[%s]:%u", addr, (unsigned)port);
    else printf("%s:%u", addr, (unsigned)port);
}

static void display(const Record *r, const Packet *p, uint64_t index, bool nano) {
    printf("#%" PRIu64 " %" PRIu32 ".%0*" PRIu32 "  ", index, r->seconds,
           nano ? 9 : 6, r->fraction);
    if (!p->version) printf("Ethernet type=0x%04x", (unsigned)p->ether_type);
    else {
        printf("IPv%u %-6s ", p->version, names[p->protocol]);
        bool ports = p->has_transport && (p->protocol == TCP || p->protocol == UDP);
        endpoint(p->src, p->version, ports, p->sport);
        printf(" -> ");
        endpoint(p->dst, p->version, ports, p->dport);
        if (p->fragment) printf(" fragment");
        else if (p->protocol == TCP) printf(" flags=0x%02x", (unsigned)p->flags);
        else if (p->protocol == ICMP || p->protocol == ICMP6)
            printf(" type=%u code=%u", (unsigned)p->type, (unsigned)p->code);
        if (p->protocol == OTHER) printf(" protocol=%u", (unsigned)p->next);
    }
    printf("  %" PRIu32 " B%s\n", r->captured, r->captured < r->original ? " [truncated]" : "");
}

static void report(const Stats *s) {
    printf("File: records=%" PRIu64 " truncated=%" PRIu64 " malformed=%" PRIu64
           " incomplete=%" PRIu64 "\n", s->records, s->truncated, s->malformed, s->incomplete);
    printf("Selected: packets=%" PRIu64 " bytes=%" PRIu64 " IPv4=%" PRIu64
           " IPv6=%" PRIu64 " fragments=%" PRIu64 "\n", s->matched, s->bytes,
           s->v4, s->v6, s->fragments);
    for (int i = 1; i < PROTOCOLS; i++) printf("%s=%" PRIu64 " ", names[i], s->counts[i]);
    printf("OTHER=%" PRIu64 "\n", s->counts[OTHER]);
}

static int analyze(Capture *c, const Options *o) {
    Stats stats = {0};
    Record r;
    int status;
    while ((status = capture_next(c, &r)) != 0) {
        if (status < 0) {
            fprintf(stderr, "offset %zu: %s\n", r.offset, r.error);
            stats.incomplete++;
            break;
        }
        stats.records++;
        Packet p = {0};
        const char *problem = r.error;
        if (!problem) {
            if (r.captured < r.original) stats.truncated++;
            problem = decode(&p, r.bytes, r.captured, r.original);
        }
        if (problem) {
            fprintf(stderr, "#%" PRIu64 " offset %zu: %s (%s)\n", stats.records,
                    r.offset, problem, p.short_capture ? "truncated" : "malformed");
            if (!p.short_capture) stats.malformed++;
            continue;
        }
        if (!matches(o, &p)) continue;
        stats.matched++;
        stats.bytes += r.captured;
        stats.v4 += p.version == 4;
        stats.v6 += p.version == 6;
        stats.fragments += p.fragment;
        stats.counts[p.protocol]++;
        if (!o->summary) display(&r, &p, stats.records, c->nano);
    }
    report(&stats);
    return stats.malformed || stats.incomplete ? 2 : 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        usage(stdout);
        return 0;
    }
    Options options = {0};
    if (!arguments(&options, argc, argv)) {
        usage(stderr);
        return 1;
    }
    Capture c;
    const char *error = capture_open(&c, options.path);
    if (error) {
        fprintf(stderr, "%s: %s\n", options.path, error);
        return 1;
    }
    int result = analyze(&c, &options);
    capture_close(&c);
    if (fflush(stdout) || ferror(stdout)) {
        fputs("cannot write output\n", stderr);
        return 1;
    }
    return result;
}

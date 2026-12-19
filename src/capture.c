#include "capture.h"
#include "bytes.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

enum { GLOBAL_SIZE = 24, RECORD_SIZE = 16 };

static uint16_t field16(const Capture *c, const uint8_t *p) {
    if (!c->little) return be16(p);
    return (uint16_t)((uint16_t)p[1] << 8 | p[0]);
}

static uint32_t field32(const Capture *c, const uint8_t *p) {
    return c->little ? (uint32_t)field16(c, p + 2) << 16 | field16(c, p) : be32(p);
}

static const char *header(Capture *c) {
    const uint8_t *p = c->data;
    switch (be32(p)) {
    case 0xa1b2c3d4: break;
    case 0xd4c3b2a1: c->little = true; break;
    case 0xa1b23c4d: c->nano = true; break;
    case 0x4d3cb2a1: c->little = c->nano = true; break;
    case 0x0a0d0d0a: return "PCAPNG is unsupported; export as classic PCAP";
    default: return "invalid PCAP magic";
    }
    if (field16(c, p + 4) != 2 || field16(c, p + 6) != 4)
        return "expected PCAP version 2.4";
    c->snaplen = field32(c, p + 16);
    if (!c->snaplen) return "zero snapshot length";
    if ((field32(c, p + 20) & 0xffffu) != 1)
        return "unsupported link type (expected Ethernet)";
    c->offset = GLOBAL_SIZE;
    return NULL;
}

const char *capture_open(Capture *c, const char *path) {
    *c = (Capture){0};
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return strerror(errno);
    struct stat st;
    const char *error = NULL;
    if (fstat(fd, &st) < 0) error = strerror(errno);
    else if (!S_ISREG(st.st_mode)) error = "expected a regular file";
    else if (st.st_size < GLOBAL_SIZE) error = "truncated PCAP header";
    else if ((uintmax_t)st.st_size > SIZE_MAX) error = "file too large to map";
    else {
        c->size = (size_t)st.st_size;
        void *base = mmap(NULL, c->size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (base == MAP_FAILED) error = strerror(errno);
        else {
            c->data = base;
            error = header(c);
            if (error) capture_close(c);
        }
    }
    close(fd);
    return error;
}

void capture_close(Capture *c) {
    munmap((void *)c->data, c->size);
    *c = (Capture){0};
}

int capture_next(Capture *c, Record *r) {
    size_t left = c->size - c->offset;
    if (!left) return 0;
    *r = (Record){.offset = c->offset};
    if (left < RECORD_SIZE) {
        r->error = "truncated record header";
        return -1;
    }
    const uint8_t *p = c->data + c->offset;
    r->seconds = field32(c, p);
    r->fraction = field32(c, p + 4);
    r->captured = field32(c, p + 8);
    r->original = field32(c, p + 12);
    if (r->captured > left - RECORD_SIZE) {
        r->error = "truncated record data";
        return -1;
    }
    r->bytes = p + RECORD_SIZE;
    c->offset += RECORD_SIZE;
    c->offset += r->captured;
    if (r->captured > r->original) r->error = "captured length exceeds original";
    else if (r->captured > c->snaplen) r->error = "captured length exceeds snaplen";
    else if (r->fraction >= (c->nano ? 1000000000u : 1000000u))
        r->error = "invalid timestamp fraction";
    return 1;
}

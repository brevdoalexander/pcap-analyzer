#ifndef CAPTURE_H
#define CAPTURE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *data;
    size_t size, offset;
    uint32_t snaplen;
    bool little, nano;
} Capture;

typedef struct {
    const uint8_t *bytes;
    uint32_t seconds, fraction, captured, original;
    size_t offset;
    const char *error;
} Record;

const char *capture_open(Capture *c, const char *path);
void capture_close(Capture *c);
/* 1: complete record (check error), 0: end, -1: incomplete record. */
int capture_next(Capture *c, Record *r);

#endif

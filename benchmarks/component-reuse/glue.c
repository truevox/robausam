/* Reviewed demonstration host; generated blocks export stable C ABI functions. */
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
extern int64_t floor_a(int64_t);
extern int64_t floor_b(int64_t);
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char *end = NULL;
    errno = 0;
    intmax_t x = strtoimax(argv[1], &end, 10);
    if (errno || end == argv[1] || *end || x < INT64_MIN || x > INT64_MAX) return 2;
    printf("%" PRId64 "\n", floor_b(floor_a((int64_t)x)));
    return 0;
}

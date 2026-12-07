#include "blake3.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
  for (int i = 1; i < argc; i++) {
    int fd = open(argv[i], O_RDONLY);
    if (fd == -1) {
      fprintf(stderr, "open failed: %s\n", strerror(errno));
      return 1;
    }
    struct stat statbuf;
    if (fstat(fd, &statbuf) == -1) {
      fprintf(stderr, "stat failed: %s\n", strerror(errno));
      return 1;
    }
    void *mapped = mmap(NULL, statbuf.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped == MAP_FAILED) {
      fprintf(stderr, "mmap failed: %s\n", strerror(errno));
      return 1;
    }

    blake3_hasher hasher;
    blake3_hasher_init(&hasher);

    blake3_hasher_update_tbb(&hasher, mapped, statbuf.st_size);

    if (munmap(mapped, statbuf.st_size) == -1) {
      fprintf(stderr, "munmap failed: %s\n", strerror(errno));
      return 1;
    }
    if (close(fd) == -1) {
      fprintf(stderr, "close failed: %s\n", strerror(errno));
      return 1;
    }

    uint8_t output[BLAKE3_OUT_LEN];
    blake3_hasher_finalize(&hasher, output, BLAKE3_OUT_LEN);

    for (size_t i = 0; i < BLAKE3_OUT_LEN; i++) {
      printf("%02x", output[i]);
    }
    printf("\n");
  }
}

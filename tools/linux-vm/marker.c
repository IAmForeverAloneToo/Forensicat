/* marker <pages> <report>: hold numbered pages in memory, and say where.
 *
 * Every word of every page is made from the page's number and a seed of this
 * run, so check_memory.py knows what has to be at an address. <report>.1 gets
 * each page's virtual address and its physical one, as the kernel gives it to
 * root in /proc/self/pagemap; SIGUSR1 has it written again, to <report>.2:
 * what is at the same place in both was there in between.
 *
 * Built with musl-gcc -static, so that it runs on every system in images.json.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE 4096
static uint64_t seed;
static unsigned char *at;
static long pages;
static volatile sig_atomic_t again;

static void on(int s) { again = s; }

static void report(const char *base, int n) {
    char name[4096], part[4104];
    snprintf(name, sizeof name, "%s.%d", base, n);
    snprintf(part, sizeof part, "%s.part", name);
    int map = open("/proc/self/pagemap", O_RDONLY);
    FILE *f = fopen(part, "w");
    if (map < 0 || !f) _exit(2);
    fprintf(f, "%d %llx\n", getpid(), (unsigned long long)seed);
    for (long i = 0; i < pages; i++) {
        uint64_t v = (uintptr_t)at + i * PAGE, e = 0;
        if (pread(map, &e, 8, v / PAGE * 8) != 8) _exit(3);
        uint64_t frame = e >> 63 ? e & ((1ull << 55) - 1) : 0;
        fprintf(f, "%llx %llx\n", (unsigned long long)v, (unsigned long long)frame * PAGE);
    }
    fclose(f);
    close(map);
    rename(part, name);
}

int main(int c, char **v) {
    if (c != 3) return 64;
    pages = atol(v[1]);
    int r = open("/dev/urandom", O_RDONLY);
    if (r < 0 || read(r, &seed, 8) != 8) return 1;
    at = mmap(0, pages * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (at == MAP_FAILED) return 1;
    uint64_t *w = (uint64_t *)at;
    for (uint64_t i = 0; i < (uint64_t)pages * PAGE / 8; i++) w[i] = (seed ^ i) * 0x9E3779B97F4A7C15ull;
    if (mlock(at, pages * PAGE)) return 1;
    signal(SIGUSR1, on);
    report(v[2], 1);
    for (;;) {
        pause();
        if (again) report(v[2], 2);
    }
}

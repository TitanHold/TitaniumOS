/* Standalone mutation driver when compiling fuzz targets without libFuzzer. */
#ifdef STANDALONE_FUZZ_DRIVER

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
__attribute__((weak)) int titaniumos_fuzz_self_test(void) {
    return 0;
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t next_u64(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t next_u32(void) {
    return (uint32_t)(next_u64() >> 32);
}

static void run_buffer(const uint8_t *buf, size_t len) {
    (void)LLVMFuzzerTestOneInput(buf, len);
}

struct corpus_entry {
    uint8_t *data;
    size_t size;
};

int main(int argc, char **argv) {
    if (titaniumos_fuzz_self_test() != 0) {
        fprintf(stderr, "FUZZ_SELF_TEST_FAIL\n");
        return 1;
    }

    size_t max_cap = 16;
    size_t corpus_count = 0;
    struct corpus_entry *corpus = calloc(max_cap, sizeof(*corpus));
    if (!corpus) return 1;

    for (int i = 1; i < argc; i++) {
        struct stat st;
        if (stat(argv[i], &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            DIR *d = opendir(argv[i]);
            if (!d) continue;
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (ent->d_name[0] == '.') continue;
                char path[4096];
                snprintf(path, sizeof(path), "%s/%s", argv[i], ent->d_name);
                if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
                FILE *f = fopen(path, "rb");
                if (!f) continue;
                size_t sz = (size_t)st.st_size;
                uint8_t *buf = malloc(sz ? sz : 1);
                if (buf && (sz == 0 || fread(buf, 1, sz, f) == sz)) {
                    run_buffer(buf, sz);
                    if (corpus_count == max_cap) {
                        max_cap *= 2;
                        struct corpus_entry *grown = realloc(corpus, max_cap * sizeof(*corpus));
                        if (!grown) {
                            free(buf);
                            fclose(f);
                            break;
                        }
                        corpus = grown;
                    }
                    corpus[corpus_count].data = buf;
                    corpus[corpus_count].size = sz;
                    corpus_count++;
                } else {
                    free(buf);
                }
                fclose(f);
            }
            closedir(d);
        } else if (S_ISREG(st.st_mode)) {
            FILE *f = fopen(argv[i], "rb");
            if (!f) continue;
            size_t sz = (size_t)st.st_size;
            uint8_t *buf = malloc(sz ? sz : 1);
            if (buf && (sz == 0 || fread(buf, 1, sz, f) == sz)) {
                run_buffer(buf, sz);
                if (corpus_count == max_cap) {
                    max_cap *= 2;
                    struct corpus_entry *grown = realloc(corpus, max_cap * sizeof(*corpus));
                    if (!grown) {
                        free(buf);
                        fclose(f);
                        continue;
                    }
                    corpus = grown;
                }
                corpus[corpus_count].data = buf;
                corpus[corpus_count].size = sz;
                corpus_count++;
            } else {
                free(buf);
            }
            fclose(f);
        }
    }

    size_t iters = 5000;
    const char *env_iters = getenv("FUZZ_ITERS");
    if (env_iters && *env_iters) {
        long parsed = strtol(env_iters, NULL, 10);
        if (parsed >= 0) iters = (size_t)parsed;
    }

    enum { MAX_SEED_BYTES = 32768 };
    uint8_t *work = malloc(MAX_SEED_BYTES + 1024);
    if (!work) {
        for (size_t i = 0; i < corpus_count; i++)
            free(corpus[i].data);
        free(corpus);
        return 1;
    }

    for (size_t it = 0; it < iters; it++) {
        size_t len = 0;
        if (corpus_count > 0 && (next_u32() % 4) != 0) {
            struct corpus_entry *base = &corpus[next_u32() % corpus_count];
            len = base->size > MAX_SEED_BYTES ? MAX_SEED_BYTES : base->size;
            if (len > 0) memcpy(work, base->data, len);
            uint32_t ops = 1 + (next_u32() % 6);
            for (uint32_t k = 0; k < ops; k++) {
                uint32_t kind = next_u32() % 4;
                if (kind == 0 && len > 0) {
                    work[next_u32() % len] ^= (uint8_t)(1U << (next_u32() % 8));
                } else if (kind == 1 && len > 0) {
                    work[next_u32() % len] = (uint8_t)next_u32();
                } else if (kind == 2 && len < MAX_SEED_BYTES) {
                    size_t pos = len ? (next_u32() % (len + 1)) : 0;
                    if (pos > len || pos >= MAX_SEED_BYTES) continue;
                    memmove(work + pos + 1, work + pos, len - pos);
                    work[pos] = (uint8_t)next_u32();
                    len++;
                } else if (kind == 3 && len > 1) {
                    len = 1 + (next_u32() % len);
                }
            }
        } else {
            len = next_u32() % 1024;
            for (size_t j = 0; j < len; j++)
                work[j] = (uint8_t)next_u32();
        }
        run_buffer(work, len);
    }

    free(work);
    for (size_t i = 0; i < corpus_count; i++)
        free(corpus[i].data);
    free(corpus);
    printf("FUZZ_OK target=%s corpus=%zu mutations=%zu\n", argv[0], corpus_count, iters);
    return 0;
}
#endif

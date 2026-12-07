/* Minimal fuzzing driver for gcc builds (no libFuzzer on the development
 * machine). Targets export LLVMFuzzerTestOneInput, so the same files also
 * build with clang -fsanitize=fuzzer.
 *
 *   ./fuzz_x                 random inputs (FUZZ_ITERS, FUZZ_SEED, FUZZ_MAXLEN)
 *   ./fuzz_x file...         replay saved inputs
 *
 * Inputs are random or mutated from earlier inputs. On abort (oracle, ASan
 * with abort_on_error=1, UBSan with halt_on_error) the current input is
 * written to crash-<target>-<n>.bin in the working directory. */
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
void fuzz_report(void);

static uint8_t cur[4096];
static size_t cur_len;
static const char *name = "target";

static void on_abort(int sig)
{
  char fn[128];
  snprintf(fn, sizeof(fn), "crash-%s-%d.bin", name, (int)getpid());
  int fd = open(fn, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) {
    ssize_t w = write(fd, cur, cur_len);
    (void)w;
    close(fd);
  }
  static const char msg[] = "input saved as crash-*.bin\n";
  ssize_t w = write(2, msg, sizeof(msg) - 1u);
  (void)w;
  signal(sig, SIG_DFL);
  raise(sig);
}

static uint64_t s;
static uint64_t rnd(void) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }

int main(int argc, char **argv)
{
  const char *b = strrchr(argv[0], '/');
  name = b ? b + 1 : argv[0];
  signal(SIGABRT, on_abort);
  signal(SIGSEGV, on_abort);
  if (argc > 1) {
    for (int i = 1; i < argc; i++) {
      FILE *fp = fopen(argv[i], "rb");
      if (!fp) { perror(argv[i]); return 2; }
      cur_len = fread(cur, 1, sizeof(cur), fp);
      fclose(fp);
      LLVMFuzzerTestOneInput(cur, cur_len);
    }
    fuzz_report();
    return 0;
  }
  unsigned long iters = getenv("FUZZ_ITERS") ? strtoul(getenv("FUZZ_ITERS"), NULL, 0) : 200000ul;
  size_t maxlen = getenv("FUZZ_MAXLEN") ? strtoul(getenv("FUZZ_MAXLEN"), NULL, 0) : 1024u;
  if (maxlen > sizeof(cur)) maxlen = sizeof(cur);
  s = getenv("FUZZ_SEED") ? strtoull(getenv("FUZZ_SEED"), NULL, 0) : 0x9E3779B97F4A7C15ull;
  if (s == 0) s = 1;
  static uint8_t prev[4096];
  size_t prev_len = 0;
  for (unsigned long it = 0; it < iters; it++) {
    if (prev_len && (rnd() & 1u)) {                     /* mutate the previous input */
      memcpy(cur, prev, prev_len);
      cur_len = prev_len;
      unsigned k = 1u + (unsigned)(rnd() % 8u);
      for (unsigned j = 0; j < k; j++) {
        switch (rnd() % 4u) {
          case 0: cur[rnd() % cur_len] = (uint8_t)rnd(); break;
          case 1: cur[rnd() % cur_len] ^= (uint8_t)(1u << (rnd() % 8u)); break;
          case 2: if (cur_len < maxlen) cur[cur_len++] = (uint8_t)rnd(); break;
          default: if (cur_len > 1u) cur_len--; break;
        }
      }
    } else {
      cur_len = 1u + (size_t)(rnd() % maxlen);
      for (size_t i = 0; i < cur_len; i++) cur[i] = (uint8_t)rnd();
    }
    LLVMFuzzerTestOneInput(cur, cur_len);
    memcpy(prev, cur, cur_len);
    prev_len = cur_len;
  }
  fprintf(stderr, "%s: %lu inputs, no crash\n", name, iters);
  fuzz_report();
  return 0;
}

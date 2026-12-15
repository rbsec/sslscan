/* Tests for workers.c: the order of the output, every way in which a child can fail, signals, and leaks. */
#include "../workers.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures = 0;
static FILE *report; /* STDOUT itself goes to a file in some tests. */

#define EXPECT(condition) do { \
    if (!(condition)) { \
      fprintf(report, "FAILED line %d: %s\n", __LINE__, #condition); \
      failures++; \
    } \
  } while (0)

static int open_files(void) {
  int n = 0;
  for (int fd = 0; fd < 1024; fd++)
    n += fcntl(fd, F_GETFD) != -1;
  return n;
}

static int no_children(void) {
  return waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD;
}

static void nap(int ms) {
  struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
  nanosleep(&t, NULL);
}

struct log {
  size_t next, ok, failed, without;
  int max_files;
  char problem[128];
  const char *mode;
  pid_t parent;
};

static int needed(void *context, size_t job) {
  struct log *log = context;
  return strcmp(log->mode, "many") != 0 || job % 10 != 3;
}

static int work(void *context, size_t job, FILE *xml, FILE *json) {
  struct log *log = context;

  if (strcmp(log->mode, "many") == 0) {
    if (job == 0)
      nap(1500); /* Holds back the output of the others. */
    if (job == 1 && open_files() > 16) /* Those of the other children must be closed here. */
      exit(1);
    printf("out %zu", job);
    fprintf(stderr, "err %zu", job);
    fprintf(xml, "xml %zu", job);
    for (int i = 0; i < 500; i++)
      fprintf(json, "json %zu\n", job);
    return job % 2 != 0;
  }
  if (strcmp(log->mode, "fail") == 0)
    switch (job) {
      case 0: printf("partial"); exit(0);
      case 1: exit(1);
      case 2: exit(-1);
      case 3: _exit(0);
      case 4: _exit(64 + 2 + 5);
      case 5: signal(SIGABRT, SIG_DFL); raise(SIGKILL); break;
      case 6: raise(SIGTERM); break;
      case 7: close(fileno(json)); fputs("x", json); break; /* The write fails. */
      default: printf("fine"); break;
    }
  if (strcmp(log->mode, "slow") == 0 && job == 0)
    nap(30000);
  if (strcmp(log->mode, "stop") == 0 && job >= 3) {
    if (job == 3) {
      nap(300);
      kill(log->parent, SIGTERM);
    }
    nap(60000);
  }
  return 0;
}

static void done(void *context, size_t job, const struct worker_result *result) {
  struct log *log = context;
  static const enum worker_stream streams[] = {WORKER_STDOUT, WORKER_STDERR, WORKER_XML};
  static const char *const names[] = {"out", "err", "xml"};
  int files = open_files();

  EXPECT(job >= log->next);
  if (strcmp(log->mode, "stop") != 0)
    EXPECT(job == log->next);
  log->next = job + 1;
  log->max_files = files > log->max_files ? files : log->max_files;
  if (result == NULL) {
    log->without++;
    return;
  }
  if (result->problem != NULL) {
    log->failed++;
    snprintf(log->problem, sizeof(log->problem), "%s", result->problem);
  } else
    log->ok++;
  if (strcmp(log->mode, "many") == 0 && result->problem == NULL) {
    char want[32];
    size_t len, want_len;
    for (int i = 0; i < 3; i++) {
      char *text = worker_text(result->output, streams[i], 1000, &len);
      snprintf(want, sizeof(want), "%s %zu", names[i], job);
      EXPECT(text != NULL && strcmp(text, want) == 0);
      free(text);
    }
    want_len = (size_t)snprintf(want, sizeof(want), "json %zu\n", job);
    char *json = worker_text(result->output, WORKER_JSON, 100000, &len);
    EXPECT(json != NULL && len == 500 * want_len && memcmp(json, want, want_len) == 0 && memcmp(json + len - want_len, want, want_len) == 0);
    free(json);
    EXPECT(worker_text(result->output, WORKER_JSON, 100, &len) == NULL);
    EXPECT(result->value == (int)(job % 2));
    EXPECT(result->started > 0);
  }
  if (strcmp(log->mode, "fail") == 0) {
    static const char *const problems[] = {"exited early", "exited early", "exited early", "early with code 0", "early with code 71", "killed by signal 9", "killed by signal 15", "could not be written", NULL};
    const char *want = job < 8 ? problems[job] : NULL;
    EXPECT((result->problem == NULL) == (want == NULL));
    if (want != NULL && result->problem != NULL && strstr(result->problem, want) == NULL) {
      fprintf(report, "FAILED: job %zu: %s\n", job, result->problem);
      failures++;
    }
    size_t len;
    char *text = worker_text(result->output, WORKER_STDOUT, 1000, &len);
    EXPECT(text != NULL && strcmp(text, job == 0 ? "partial" : job >= 8 ? "fine" : "") == 0);
    free(text);
  }
}

static struct log run(const char *mode, size_t count, int parallel, int *stopped, size_t *unfinished) {
  struct log log;
  memset(&log, 0, sizeof(log));
  log.mode = mode;
  log.parent = getpid();
  struct worker_jobs jobs = {count, parallel, &log, needed, work, done, strcmp(mode, "slow") == 0 ? 1 : 0};
  int before = open_files();
  *stopped = workers_run(&jobs, unfinished);
  EXPECT(open_files() == before);
  EXPECT(no_children());
  return log;
}

/* Must not run in a child, not even when it calls exit(). */
static pid_t main_process;
static void exit_handler(void) {
  if (getpid() != main_process)
    fprintf(report, "FAILED: the exit handler ran in a child\n");
}

static volatile sig_atomic_t own_signal = 0;
static void own_handler(int number) {
  own_signal = number;
}

int main(void) {
  int stopped;
  size_t unfinished;
  struct log log;

  report = fdopen(dup(STDOUT_FILENO), "w");
  setvbuf(report, NULL, _IONBF, 0);
  main_process = getpid();
  atexit(exit_handler);

  /* STDOUT and STDERR must differ, or they are kept together.  What is in the buffer must not be written twice. */
  char path[] = "/tmp/test_workers.XXXXXX";
  int saved = dup(STDOUT_FILENO), fd = mkstemp(path);
  unlink(path);
  dup2(fd, STDOUT_FILENO);
  printf("once");

  log = run("many", 1000, 32, &stopped, &unfinished);
  EXPECT(stopped == 0 && unfinished == 0);
  EXPECT(log.ok == 900 && log.without == 100 && log.failed == 0);
  EXPECT(log.max_files < 32 * 4 + 20);

  log = run("fail", 10, 4, &stopped, &unfinished);
  EXPECT(stopped == 0 && log.ok == 2 && log.failed == 8);

  /* A job that never ends doesn't hold up the others for ever. */
  log = run("slow", 3, 2, &stopped, &unfinished);
  EXPECT(stopped == 0 && log.ok == 2 && log.failed == 1 && strstr(log.problem, "took too long") != NULL);

  /* More workers than the open files allow: fewer run at once, and nothing is lost. */
  struct rlimit old, low;
  getrlimit(RLIMIT_NOFILE, &old);
  low = old;
  low.rlim_cur = 40;
  setrlimit(RLIMIT_NOFILE, &low);
  log = run("many", 100, 64, &stopped, &unfinished);
  EXPECT(stopped == 0 && log.ok == 90 && log.failed == 0);
  /* Not even one can be started: each job is reported. */
  low.rlim_cur = (rlim_t)open_files() + 2;
  setrlimit(RLIMIT_NOFILE, &low);
  log = run("fine", 2, 2, &stopped, &unfinished);
  EXPECT(stopped == 0 && log.ok == 0 && log.failed == 2);
  EXPECT(strstr(log.problem, "could not be started: Too many open files") != NULL);
  setrlimit(RLIMIT_NOFILE, &old);

  signal(SIGTERM, own_handler);
  time_t start = time(NULL);
  log = run("stop", 10, 4, &stopped, &unfinished);
  EXPECT(stopped == SIGTERM && own_signal == 0);
  EXPECT(log.ok == 3 && log.failed == 0 && unfinished == 7);
  EXPECT(time(NULL) - start < 10);
  raise(SIGTERM); /* The old handler is back, and the signal isn't blocked. */
  EXPECT(own_signal == SIGTERM);

  log = run("fine", 0, 4, &stopped, &unfinished);
  EXPECT(stopped == 0 && log.next == 0);

  fflush(stdout);
  EXPECT(lseek(fd, 0, SEEK_END) == 4);
  dup2(saved, STDOUT_FILENO);
  close(saved);
  close(fd);
  if (failures == 0)
    printf("test_workers: all tests passed\n");
  return failures != 0;
}

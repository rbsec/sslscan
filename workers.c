/* Runs jobs in child processes.  See workers.h. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* For memfd_create(). */
#endif
#include "workers.h"

#ifndef _WIN32

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/mman.h>
#endif

/* How a child ends: work() returned 0 or 1, its output could not be written, or something called exit().  No other code,
   not even 0, counts as success. */
#define EXIT_DONE 64 /* Plus the value. */
#define EXIT_WRITE (EXIT_DONE + WORKER_VALUE_MAX + 1)
#define EXIT_EARLY (EXIT_DONE + WORKER_VALUE_MAX + 2)

#define START_TRIES 10 /* When no child can be started, and none is running that could end and make room. */
#define START_PAUSE_MS 200

struct worker_output {
  int fd;
  off_t start[WORKER_STREAMS], length[WORKER_STREAMS];
};

enum job_state { JOB_WAITING, JOB_RUNNING, JOB_FINISHED };

struct job {
  enum job_state state;
  int ok, value;
  time_t started;
  char problem[96];
  struct worker_output output;
};

struct slot {
  volatile pid_t pid; /* 0 if it is free.  A signal handler reads it. */
  size_t job;
  int fd[WORKER_STREAMS]; /* -1 if there is none. */
};

struct pool {
  const struct worker_jobs *jobs;
  struct job *list;
  struct slot slots[WORKERS_MAX];
  int running;
  int together;      /* STDOUT and STDERR are the same file, so keep what goes there in order. */
  /* The output of finished jobs is kept in one file until it is their turn, so that one slow job at the start needs
     neither memory nor open files for the ones after it. */
  int spool;
  off_t spool_size;
  size_t spooled;    /* Jobs in it. */
  sigset_t old_mask, wait_mask;
};

/* For the signal handler. */
static struct pool *volatile active = NULL;
static volatile sig_atomic_t stop_signal = 0;

/* Stops at the first signal; the main loop does the work.  The second one doesn't wait for that, as the process may be
   blocked writing to a pipe that nobody reads. */
static void on_stop(int number) {
  int saved = errno;
  if (stop_signal != 0) {
    struct pool *pool = active;
    for (int i = 0; pool != NULL && i < WORKERS_MAX; i++)
      if (pool->slots[i].pid > 0)
        kill(pool->slots[i].pid, SIGKILL);
    signal(number, SIG_DFL);
    raise(number);
  }
  stop_signal = number;
  errno = saved;
}

/* SIGCHLD only has to end sigsuspend(). */
static void on_child(int number) {
  (void)number;
}

/* Opens a temporary file that has no name any more. */
static int temporary_file(void) {
  const char *dirs[] = {getenv("TMPDIR"), "/tmp", "/var/tmp"};
  int fd = -1, error = ENOENT;

  for (int i = 0; i < 3 && fd < 0; i++) {
    char path[1024];
    if (dirs[i] == NULL || dirs[i][0] == '\0' || (size_t)snprintf(path, sizeof(path), "%s/sslscan.XXXXXX", dirs[i]) >= sizeof(path))
      continue;
    if ((fd = mkstemp(path)) >= 0)
      unlink(path);
    else {
      error = errno;
      if (error == EMFILE || error == ENFILE)
        break;
    }
  }
#if defined(__linux__) && defined(MFD_CLOEXEC)
  /* A container may have no directory to write to. */
  if (fd < 0 && error != EMFILE && error != ENFILE)
    fd = memfd_create("sslscan", MFD_CLOEXEC);
#endif
  if (fd < 0)
    errno = error;
  else
    fcntl(fd, F_SETFD, FD_CLOEXEC);
  return fd;
}

static int write_all(int fd, const char *data, size_t len, off_t at) {
  while (len > 0) {
    ssize_t n = pwrite(fd, data, len, at);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return 0;
    data += n;
    len -= (size_t)n;
    at += n;
  }
  return 1;
}

static ssize_t read_some(int fd, char *data, size_t len, off_t at) {
  ssize_t n;
  do
    n = pread(fd, data, len, at);
  while (n < 0 && errno == EINTR);
  return n;
}

static void close_files(struct slot *slot) {
  for (int i = 0; i < WORKER_STREAMS; i++) {
    if (slot->fd[i] >= 0)
      close(slot->fd[i]);
    slot->fd[i] = -1;
  }
}

static void fail(struct job *job, const char *what, int error) {
  job->state = JOB_FINISHED;
  job->ok = 0;
  snprintf(job->problem, sizeof(job->problem), "%s%s%s", what, error ? ": " : "", error ? strerror(error) : "");
}

/* Moves the output of a child that ended to the spool. */
static void keep_output(struct pool *pool, struct slot *slot, struct job *job) {
  char buffer[65536];
  off_t end = pool->spool_size;

  for (int i = 0; i < WORKER_STREAMS; i++) {
    ssize_t n = 0;
    job->output.start[i] = end;
    for (off_t at = 0; slot->fd[i] >= 0 && (n = read_some(slot->fd[i], buffer, sizeof(buffer), at)) > 0; at += n) {
      if (!write_all(pool->spool, buffer, (size_t)n, end)) {
        n = -1;
        break;
      }
      end += n;
    }
    if (n < 0) {
      fail(job, "its output could not be stored", errno);
      end = job->output.start[i]; /* What was stored before this is still good. */
    }
    job->output.length[i] = end - job->output.start[i];
  }
  job->output.fd = pool->spool;
  pool->spool_size = end;
  pool->spooled++;
}

/* Notes how a child ended. */
static void finish(struct pool *pool, struct slot *slot, int lost, int status) {
  struct job *job = &pool->list[slot->job];

  job->state = JOB_FINISHED;
  if (lost)
    fail(job, "its process was lost", 0);
  else if (WIFSIGNALED(status)) {
    char what[64];
    if (WTERMSIG(status) == SIGALRM)
      snprintf(what, sizeof(what), "it took too long");
    else
      snprintf(what, sizeof(what), "its process was killed by signal %d", WTERMSIG(status));
    fail(job, what, 0);
  } else if (WEXITSTATUS(status) == EXIT_WRITE)
    fail(job, "its output could not be written to a temporary file", 0);
  else if (WEXITSTATUS(status) == EXIT_EARLY)
    fail(job, "its process exited early", 0);
  else if (WEXITSTATUS(status) < EXIT_DONE || WEXITSTATUS(status) > EXIT_DONE + WORKER_VALUE_MAX) {
    char what[64];
    snprintf(what, sizeof(what), "its process exited early with code %d", WEXITSTATUS(status));
    fail(job, what, 0);
  } else {
    job->ok = 1;
    job->value = WEXITSTATUS(status) - EXIT_DONE;
  }
  slot->pid = 0;
  pool->running--;
  keep_output(pool, slot, job);
  close_files(slot);
}

static void reap(struct pool *pool) {
  for (int i = 0; i < WORKERS_MAX; i++) {
    struct slot *slot = &pool->slots[i];
    int status = 0;
    pid_t pid;
    if (slot->pid == 0)
      continue;
    do
      pid = waitpid(slot->pid, &status, WNOHANG);
    while (pid < 0 && errno == EINTR);
    if (pid != 0)
      finish(pool, slot, pid < 0, status);
  }
}

static void kill_all(struct pool *pool) {
  for (int i = 0; i < WORKERS_MAX; i++)
    if (pool->slots[i].pid > 0)
      kill(pool->slots[i].pid, SIGKILL);
  for (int i = 0; i < WORKERS_MAX; i++) {
    struct slot *slot = &pool->slots[i];
    if (slot->pid == 0)
      continue;
    while (waitpid(slot->pid, NULL, 0) < 0 && errno == EINTR)
      ;
    slot->pid = 0;
    pool->running--;
    pool->list[slot->job].state = JOB_WAITING;
    close_files(slot);
  }
}

/* Runs first when something in a child calls exit().  Keeps what was written, and skips the exit handlers of the parent,
   which would write its files a second time. */
static void leave_early(void) {
  fflush(stdout);
  _exit(EXIT_EARLY);
}

/* The child process. */
static void run_child(struct pool *pool, struct slot *slot, size_t job) __attribute__((noreturn));
static void run_child(struct pool *pool, struct slot *slot, size_t job) {
  FILE *xml, *json;
  int value;

  /* The parent handles Ctrl-C and a closed terminal, which reach its children too, and kills them.  If they stopped by
     themselves, it could take that for a crash. */
  signal(SIGINT, SIG_IGN);
  signal(SIGHUP, SIG_IGN);
  signal(SIGTERM, SIG_DFL);
  signal(SIGCHLD, SIG_DFL);
  sigprocmask(SIG_SETMASK, &pool->old_mask, NULL);
  if (pool->jobs->limit > 0) {
    sigset_t alarm_only;
    sigemptyset(&alarm_only);
    sigaddset(&alarm_only, SIGALRM);
    signal(SIGALRM, SIG_DFL);
    sigprocmask(SIG_UNBLOCK, &alarm_only, NULL);
    alarm(pool->jobs->limit);
  }

  /* Leave room for the sockets of the scan. */
  close(pool->spool);
  for (int i = 0; i < WORKERS_MAX; i++)
    if (&pool->slots[i] != slot)
      close_files(&pool->slots[i]);

  if (dup2(slot->fd[WORKER_STDOUT], STDOUT_FILENO) < 0 || dup2(slot->fd[pool->together ? WORKER_STDOUT : WORKER_STDERR], STDERR_FILENO) < 0)
    _exit(EXIT_WRITE);
  xml = fdopen(slot->fd[WORKER_XML], "w");
  json = fdopen(slot->fd[WORKER_JSON], "w");
  if (xml == NULL || json == NULL || atexit(leave_early) != 0)
    _exit(EXIT_WRITE);

  value = pool->jobs->work(pool->jobs->context, job, xml, json);

  if (fflush(stdout) != 0 || ferror(stdout) || ferror(stderr) || fflush(xml) != 0 || ferror(xml) || fflush(json) != 0 || ferror(json))
    _exit(EXIT_WRITE);
  _exit(value >= 0 && value <= WORKER_VALUE_MAX ? EXIT_DONE + value : EXIT_EARLY); /* Without the exit handlers of the parent. */
}

/* Returns 0, with errno set, if the child can't be started now. */
static int start(struct pool *pool, size_t job) {
  struct slot *slot = pool->slots;
  pid_t pid;

  while (slot->pid != 0)
    slot++;
  for (int i = 0; i < WORKER_STREAMS; i++)
    if (!(i == WORKER_STDERR && pool->together) && (slot->fd[i] = temporary_file()) < 0) {
      int error = errno;
      close_files(slot);
      errno = error;
      return 0;
    }
  fflush(NULL); /* Or the child would have a copy of what is still in the buffers, and write it too. */
  pool->list[job].started = time(NULL);
  if ((pid = fork()) < 0) {
    int error = errno;
    close_files(slot);
    errno = error;
    return 0;
  }
  if (pid == 0)
    run_child(pool, slot, job);
  slot->job = job;
  slot->pid = pid;
  pool->list[job].state = JOB_RUNNING;
  pool->running++;
  return 1;
}

/* Calls done(), with signals allowed as it may take long. */
static void hand_over(struct pool *pool, size_t number, int needed) {
  struct job *job = &pool->list[number];
  struct worker_result result = {job->ok ? NULL : job->problem, job->value, job->started, &job->output};

  sigprocmask(SIG_SETMASK, &pool->wait_mask, NULL);
  pool->jobs->done(pool->jobs->context, number, needed ? &result : NULL);
  sigset_t ours;
  sigemptyset(&ours);
  sigaddset(&ours, SIGCHLD);
  sigaddset(&ours, SIGINT);
  sigaddset(&ours, SIGTERM);
  sigaddset(&ours, SIGHUP);
  sigprocmask(SIG_BLOCK, &ours, NULL);
  if (needed && job->output.fd >= 0 && --pool->spooled == 0 && ftruncate(pool->spool, 0) == 0)
    pool->spool_size = 0;
}

/* Runs the jobs until all are done, or a signal arrives.  Signals are blocked, except while it waits and in done(). */
static size_t run(struct pool *pool) {
  const struct worker_jobs *jobs = pool->jobs;
  size_t next = 0, upcoming = 0; /* To hand over, and to start. */
  int tries = 0;

  while (next < jobs->count && stop_signal == 0) {
    reap(pool);
    while (pool->running < jobs->parallel && upcoming < jobs->count) {
      if (!jobs->needed(jobs->context, upcoming)) {
        upcoming++;
        continue;
      }
      if (start(pool, upcoming)) {
        upcoming++;
        tries = 0;
        continue;
      }
      if (pool->running > 0) /* Try again when one has ended. */
        break;
      if (++tries >= START_TRIES) {
        fail(&pool->list[upcoming], "its process could not be started", errno);
        upcoming++;
        tries = 0;
        continue;
      }
      struct timespec pause = {0, START_PAUSE_MS * 1000000L};
      pselect(0, NULL, NULL, NULL, &pause, &pool->wait_mask);
      if (stop_signal != 0)
        return next;
    }
    int needed = jobs->needed(jobs->context, next);
    if (!needed || pool->list[next].state == JOB_FINISHED)
      hand_over(pool, next++, needed);
    else /* It is running. */
      sigsuspend(&pool->wait_mask); /* Returns at once if a child ended since reap(), as SIGCHLD was blocked until here. */
  }
  return next;
}

static int same_file(int a, int b) {
  struct stat x, y;
  return fstat(a, &x) == 0 && fstat(b, &y) == 0 && x.st_dev == y.st_dev && x.st_ino == y.st_ino;
}

int workers_run(const struct worker_jobs *jobs, size_t *unfinished) {
  static const int stops[] = {SIGINT, SIGTERM, SIGHUP};
  struct pool *pool = calloc(1, sizeof(*pool));
  struct sigaction action, old_child, old_stop[3];
  sigset_t ours;
  size_t next;
  int stopped;

  *unfinished = 0;
  if (pool != NULL)
    pool->list = calloc(jobs->count ? jobs->count : 1, sizeof(*pool->list));
  if (pool == NULL || pool->list == NULL) {
    fprintf(stderr, "ERROR: Out of memory.\n");
    abort();
  }
  pool->jobs = jobs;
  pool->together = same_file(STDOUT_FILENO, STDERR_FILENO);
  for (int i = 0; i < WORKERS_MAX; i++)
    for (int s = 0; s < WORKER_STREAMS; s++)
      pool->slots[i].fd[s] = -1;
  for (size_t i = 0; i < jobs->count; i++)
    pool->list[i].output.fd = -1;
  pool->spool = temporary_file(); /* If this fails, keep_output() reports it for each job. */

  sigemptyset(&ours);
  sigaddset(&ours, SIGCHLD);
  for (int i = 0; i < 3; i++)
    sigaddset(&ours, stops[i]);
  sigprocmask(SIG_BLOCK, &ours, &pool->old_mask);
  pool->wait_mask = pool->old_mask;
  sigdelset(&pool->wait_mask, SIGCHLD);

  stop_signal = 0;
  active = pool;
  memset(&action, 0, sizeof(action));
  action.sa_mask = ours;
  action.sa_flags = SA_RESTART; /* For output, which would be cut short. */
  action.sa_handler = on_child;
  sigaction(SIGCHLD, &action, &old_child);
  action.sa_handler = on_stop;
  for (int i = 0; i < 3; i++) {
    sigaction(stops[i], NULL, &old_stop[i]);
    if (old_stop[i].sa_handler != SIG_IGN) /* Such as under nohup. */
      sigaction(stops[i], &action, NULL);
  }

  next = run(pool);
  stopped = stop_signal;
  if (stopped) {
    reap(pool);
    kill_all(pool);
    for (; next < jobs->count; next++) {
      int needed = jobs->needed(jobs->context, next);
      if (needed && pool->list[next].state == JOB_FINISHED)
        hand_over(pool, next, needed);
      else
        *unfinished += (size_t)needed;
    }
  }

  active = NULL;
  for (int i = 0; i < 3; i++)
    sigaction(stops[i], &old_stop[i], NULL);
  sigaction(SIGCHLD, &old_child, NULL);
  sigprocmask(SIG_SETMASK, &pool->old_mask, NULL);
  if (pool->spool >= 0)
    close(pool->spool);
  free(pool->list);
  free(pool);
  return stopped;
}

int worker_copy(const struct worker_output *output, enum worker_stream stream, FILE *to) {
  char buffer[65536];
  off_t at = output->start[stream], left = output->length[stream];

  while (left > 0) {
    ssize_t n = read_some(output->fd, buffer, left < (off_t)sizeof(buffer) ? (size_t)left : sizeof(buffer), at);
    if (n <= 0) {
      fprintf(stderr, "ERROR: Could not read back the output of a process.\n");
      return 0;
    }
    fwrite(buffer, 1, (size_t)n, to);
    at += n;
    left -= n;
  }
  return 1;
}

char *worker_text(const struct worker_output *output, enum worker_stream stream, size_t max, size_t *len) {
  size_t size = (size_t)output->length[stream], have = 0;
  char *text;

  if (output->length[stream] < 0 || (unsigned long long)output->length[stream] > max || (text = malloc(size + 1)) == NULL)
    return NULL;
  while (have < size) {
    ssize_t n = read_some(output->fd, text + have, size - have, output->start[stream] + (off_t)have);
    if (n <= 0) {
      free(text);
      return NULL;
    }
    have += (size_t)n;
  }
  text[size] = '\0';
  *len = size;
  return text;
}

#endif

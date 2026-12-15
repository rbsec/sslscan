/*
 * Runs jobs in child processes, some at a time, and hands over what they wrote in the order of the jobs.
 *
 * The scanner keeps its state in globals and may call exit() anywhere, so each job has its own process.  Its STDOUT,
 * STDERR and two more files go to temporary files without a name.  Windows has no fork(), so there this isn't
 * available.
 */
#ifndef WORKERS_H
#define WORKERS_H

#include <stddef.h>
#include <stdio.h>
#include <time.h>

#define WORKERS_MAX 64

enum worker_stream { WORKER_STDOUT, WORKER_STDERR, WORKER_XML, WORKER_JSON, WORKER_STREAMS };

struct worker_output; /* What one job wrote. */

struct worker_result {
  const char *problem; /* NULL if the job finished.  Otherwise why it didn't: it exited, crashed or could not start. */
  int value;           /* What work() returned: 0 to WORKER_VALUE_MAX. */
  time_t started;
  struct worker_output *output;
};

#define WORKER_VALUE_MAX 3

struct worker_jobs {
  size_t count;
  int parallel; /* How many at a time, from 1 to WORKERS_MAX. */
  void *context;
  /* Whether this job needs a process.  If not, only done() is called for it, with a NULL result. */
  int (*needed)(void *context, size_t job);
  /* Called in the child process.  Only a return from it counts as success, not exit(). */
  int (*work)(void *context, size_t job, FILE *xml, FILE *json);
  /* Called in the parent, once for each job, in order. */
  void (*done)(void *context, size_t job, const struct worker_result *result);
  unsigned limit; /* Seconds that a job may take before it counts as failed, or 0: a server can answer forever. */
};

#ifndef _WIN32
/*
 * Returns 0 when done() has been called for every job.  If SIGINT, SIGTERM or SIGHUP arrives, kills the children,
 * calls done() for the jobs before that which did finish, and returns the number of the signal; *unfinished is then
 * how many other jobs there were.  A second signal ends the process at once.
 */
int workers_run(const struct worker_jobs *jobs, size_t *unfinished);

/* Copies what the job wrote to one of its streams.  Returns 0 if it can't all be read back. */
int worker_copy(const struct worker_output *output, enum worker_stream stream, FILE *to);
/* Returns it, to be freed by the caller, or NULL if it can't be read or is larger than 'max'. */
char *worker_text(const struct worker_output *output, enum worker_stream stream, size_t max, size_t *len);
#endif

#endif

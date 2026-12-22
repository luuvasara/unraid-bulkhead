/* bulkhead-oomd - early OOM killer for Unraid (part of the Bulkhead plugin, GPL-2.0).
 *
 * Polls /proc/meminfo. "Available" is MemAvailable plus the part of the ZFS ARC above its minimum (the ARC gives that
 * back under pressure, but the kernel does not count it in MemAvailable). When it stays below the threshold for
 * SUSTAIN seconds, the process with the highest /proc/<pid>/oom_score that is not protected is the victim:
 *   --mode observe   writes a snapshot and one line in kills.csv ("would-kill"), at most once per 60 s; kills nothing
 *   --mode enforce   the same ("kill"), then SIGKILL through a pidfd and process_mrelease, so the memory is free at
 *                    once. After pidfd_open the process is read again: its start time, program, cgroup and
 *                    protection must still be those of the victim chosen, else nothing is signalled (a pid that
 *                    ended after the scan and was given to another process is never hit)
 * The snapshot holds the memory counters, the victim and the 25 largest processes by RSS. Only the executable path
 * (argv[0]) of a process is recorded, never its arguments: those can carry file names.
 *
 * Why a static C program and not a shell or PHP loop: under memory pressure a script's own pages are evicted and every
 * fork can stall; this program locks its memory (mlockall), never forks, and reads /proc with plain read(2).
 *
 * /proc/<pid>/cmdline and smaps_rollup take the lock on the process's memory map. When a process is stuck in the kernel
 * holding that lock, such a read does not return (and only SIGKILL of the reader ends it). These two files are therefore
 * read by a reader thread with a time limit (--read-timeout-ms, 1000): after the limit the thread is left behind, the
 * read counts as "no answer", and that pid is not read again while its thread still waits. What then happens to an
 * identity that needs argv (ident_match):
 *   - the answer of the last read that did return is used, when it was for the same pid AND start time (a process that
 *     was the API stays protected, one that was not stays a candidate; a reused pid inherits nothing);
 *   - with no such answer the process is "unknown": it is not chosen, not counted into a worker pool, and is no pool
 *     master. Nothing is done with it in either direction; the kernel's own OOM killer still covers it.
 * So that the answer exists before a process gets stuck, every host process is asked once at start and then every
 * 30 s (warm). Identities of the program file alone, --protect names, cgroups and oom_score_adj need no command line
 * and work as always.
 * --proc-reader runs only that reader, for bulkheadd: lines "PID c" (cmdline) or "PID s" (smaps_rollup) on stdin,
 * the answer "OK <bytes>\n<data>", "TIMEOUT\n" or "ERR\n" on stdout.
 * Notifications and the flash copy are done later by bulkheadd, which reads kills.csv.
 *
 * Never chosen: pid 1, itself, kernel threads (PF_KTHREAD), oom_score_adj -1000, a comm in --protect (names the user
 * listed, matched anywhere), a cgroup under a --protect-cgroup prefix, a host process matching a --protect-ident, a host
 * process with an ancestor matching a --protect-tree identity (the mover and everything it starts), and any victim
 * smaller than --min-victim-mb.
 * An identity is exact: "EXE|N=ARG|..." = the executable path (readlink /proc/PID/exe) and argv[N] equal, never a
 * substring and never a name, because a program picks its own name and command line. "Host process" = real and
 * effective uid 0, the mount namespace of pid 1 (so the path is the host's file, not one inside a container) and the
 * root cgroup or a Bulkhead group (not /docker/..., not a login session). A container process named sshd, or one with
 * a mover path in its arguments, stays killable.
 * (when the largest candidate is that small, the memory is held elsewhere, ex. Shmem/tmpfs, and a kill frees nothing).
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef SYS_process_mrelease
#define SYS_process_mrelease 448
#endif
#define PF_KTHREAD 0x00200000UL
#define MAXPROT 64
#define TOPN 25
/* reads that may wait at the same time. Each is one parked thread with a stack of RD_STACK and about 9 KiB of buffer,
 * all of it locked in memory (mlockall): 64 of them hold under 5 MiB. When all are in use no command line can be read
 * at all, so the number is well above a pile-up of stuck processes that still leaves a server running */
#define MAXSTUCK 64
#define RD_STACK (64 * 1024)   /* the reader thread calls open/read/close only; the default (8 MiB with glibc) would be locked whole */
/* full waits (--read-timeout-ms) one pass over the processes may spend; after them a read gets PASS_SHORT_MS, which a
 * healthy read needs a fraction of. So a pass with 64 stuck processes costs 3 x 1 s + 61 x 20 ms, about 4 s, once:
 * a stuck pid is refused at once from then on */
#define PASS_WAITS 3
#define PASS_SHORT_MS 20
/* remembered answers (pid, start time, 2 bytes). Only host processes whose program file is one an argv identity names
 * (node, php, bash) are ever asked, a few dozen on a server; 512 leaves room and is 8 KiB */
#define MAXIDC 512
/* how long "unknown" (never read, no answer) keeps a process out of the kill decision: UNK_PASSES passes in a row that
 * got no answer AND UNK_GRACE_S seconds since the first of them. One pass can fall into a lock that a healthy process
 * holds for a moment (a large mmap or munmap: milliseconds, seldom a second); three passes spread over ten seconds
 * cannot, so a process still unread then is the stuck kind, which does not come back on its own. After that it is an
 * ordinary candidate (the answer is "no identity"): being unreadable buys ten seconds, not an exemption. */
#define UNK_PASSES 3
#define UNK_GRACE_S 10
#define RBUF 8192
#ifndef VERSION
#define VERSION "dev"
#endif

static long min_pct = 5;            /* percent of MemTotal */
static long min_mb = 1536;          /* MiB */
static long sustain_s = 10;         /* seconds below threshold before acting */
static long interval_ms = 500;      /* poll interval */
static long min_victim_mb = 256;    /* smaller victims are not killed */
static int enforce = 0;
static const char *state_dir = "/var/lib/unraid-bulkhead";
static const char *proc_root = "/proc";
static char *protect[MAXPROT];
static int nprotect = 0;
static char *protect_cg[MAXPROT];
struct ident { char exe[256]; int nargs; int argi[4]; char argv[4][256]; int ppid1; };
static struct ident idents[MAXPROT], tree_idents[MAXPROT], pool_idents[MAXPROT];
static int nidents = 0, ntree = 0, npool = 0;
static char init_mnt[64] = "";
static int nprotect_cg = 0;
static volatile sig_atomic_t stop_flag = 0;
static long page_kb = 4;
static long read_timeout_ms = 1000;   /* limit for a read of /proc/<pid>/cmdline or smaps_rollup */
static long read_timeouts = 0;
static int pass_timeouts = 0;   /* reads that did not return in this pass (scan, warm, or one request of the reader) */
static int ident_aged = 0;       /* in the last scan: never-read processes past the grace, treated as ordinary candidates */
static unsigned pass_no = 0;     /* counts scan and warm passes, so that one pass adds one to a process's count */
static long unk_grace_s = UNK_GRACE_S;
static int ident_cached = 0, ident_unknown = 0;   /* in the last scan: answers taken from memory, processes left alone */

static void on_term(int s) { (void)s; stop_flag = 1; }

static ssize_t slurp(const char *path, char *buf, size_t len) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  size_t got = 0;
  while (got < len - 1) {
    ssize_t n = read(fd, buf + got, len - 1 - got);
    if (n < 0) { if (errno == EINTR) continue; close(fd); return -1; }
    if (n == 0) break;
    got += (size_t)n;
  }
  close(fd);
  buf[got] = 0;
  return (ssize_t)got;
}

/* copy with truncation on purpose (snprintf "%s" warns about it) */
static void copy(char *out, size_t len, const char *src) {
  size_t n = strnlen(src, len - 1);
  memcpy(out, src, n);
  out[n] = 0;
}

static void pjoin(char *out, size_t len, const char *rel) { snprintf(out, len, "%s/%s", proc_root, rel); }

/* ---------- reads that can block: one reader thread, a time limit, threads that do not return are left behind ---------- */
struct reader {
  pthread_t th;
  pthread_mutex_t mu;
  pthread_cond_t cv;
  char path[512];
  char buf[RBUF];
  ssize_t n;
  int pid;
  int state;       /* 0 idle, 1 a read is wanted, 2 the read is done */
  int abandoned;   /* the caller stopped waiting; the thread ends when its read returns */
  int finished;
};
static struct reader *rd_cur = NULL;
static struct reader *rd_stuck[MAXSTUCK];
static int rd_nstuck = 0;

static void *reader_main(void *arg) {
  struct reader *r = arg;
  pthread_mutex_lock(&r->mu);
  for (;;) {
    while (r->state != 1) pthread_cond_wait(&r->cv, &r->mu);
    pthread_mutex_unlock(&r->mu);
    ssize_t n = slurp(r->path, r->buf, sizeof r->buf);
    pthread_mutex_lock(&r->mu);
    r->n = n;
    r->state = 2;
    if (r->abandoned) { r->finished = 1; pthread_mutex_unlock(&r->mu); return NULL; }
    pthread_cond_signal(&r->cv);
  }
}

static struct reader *reader_new(void) {
  struct reader *r = calloc(1, sizeof *r);
  if (!r) return NULL;
  pthread_condattr_t ca;
  pthread_condattr_init(&ca);
  pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
  pthread_mutex_init(&r->mu, NULL);
  pthread_cond_init(&r->cv, &ca);
  pthread_condattr_destroy(&ca);
  sigset_t all, old;   /* signals stay with the main thread */
  sigfillset(&all);
  pthread_sigmask(SIG_BLOCK, &all, &old);
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setstacksize(&at, RD_STACK);
  int e = pthread_create(&r->th, &at, reader_main, r);
  pthread_attr_destroy(&at);
  pthread_sigmask(SIG_SETMASK, &old, NULL);
  if (e != 0) { pthread_cond_destroy(&r->cv); pthread_mutex_destroy(&r->mu); free(r); return NULL; }
  return r;
}

/* /proc/<pid>/<what> into out. The bytes read (out is NUL-terminated), -1 when it cannot be read, -2 when the read did
 * not return within the limit, the pid's earlier read still waits, MAXSTUCK reads wait, or no reader thread could be
 * made. Never a direct read: a caller treats -2 as "unknown", not as "empty". */
static ssize_t timed_slurp(int pid, const char *what, char *out, size_t len) {
  static int warned = 0;
  out[0] = 0;
  for (int i = 0; i < rd_nstuck; ) {   /* threads whose read came back after all */
    struct reader *s = rd_stuck[i];
    pthread_mutex_lock(&s->mu);
    int fin = s->finished;
    pthread_mutex_unlock(&s->mu);
    if (!fin) { i++; continue; }
    pthread_join(s->th, NULL);
    pthread_cond_destroy(&s->cv);
    pthread_mutex_destroy(&s->mu);
    free(s);
    rd_stuck[i] = rd_stuck[--rd_nstuck];
  }
  for (int i = 0; i < rd_nstuck; i++)
    if (rd_stuck[i]->pid == pid) return -2;
  if (rd_nstuck >= MAXSTUCK) return -2;
  if (!rd_cur && !(rd_cur = reader_new())) {
    if (!warned) { syslog(LOG_ERR, "cannot start the reader thread: command lines are not read"); warned = 1; }
    return -2;
  }
  struct reader *r = rd_cur;
  struct timespec until;
  clock_gettime(CLOCK_MONOTONIC, &until);
  long lim_ms = pass_timeouts >= PASS_WAITS && read_timeout_ms > PASS_SHORT_MS ? PASS_SHORT_MS : read_timeout_ms;
  until.tv_sec += lim_ms / 1000;
  until.tv_nsec += (lim_ms % 1000) * 1000000L;
  if (until.tv_nsec >= 1000000000L) { until.tv_sec++; until.tv_nsec -= 1000000000L; }
  pthread_mutex_lock(&r->mu);
  snprintf(r->path, sizeof r->path, "%s/%d/%s", proc_root, pid, what);
  r->pid = pid;
  r->state = 1;
  pthread_cond_signal(&r->cv);
  int e = 0;
  while (r->state != 2 && e == 0) e = pthread_cond_timedwait(&r->cv, &r->mu, &until);
  if (r->state != 2) {
    r->abandoned = 1;
    rd_stuck[rd_nstuck++] = r;
    rd_cur = NULL;
    read_timeouts++;
    pass_timeouts++;
    pthread_mutex_unlock(&r->mu);
    syslog(LOG_WARNING, "pid %d: reading /proc/%d/%s did not return within %ld ms (its memory map is locked: a process stuck in the kernel); not read again while that read waits",
           pid, pid, what, lim_ms);
    return -2;
  }
  ssize_t n = r->n;
  if (n >= 0) {
    if ((size_t)n > len - 1) n = (ssize_t)(len - 1);
    memcpy(out, r->buf, (size_t)n);
    out[n] = 0;
  }
  r->state = 0;
  pthread_mutex_unlock(&r->mu);
  return n;
}

/* --proc-reader: the reader alone, for bulkheadd (see the head of this file). Ends when stdin closes. */
static int reader_loop(void) {
  static char line[64], buf[RBUF];
  while (fgets(line, sizeof line, stdin)) {
    char *e = NULL;
    long pid = strtol(line, &e, 10);
    if (e == line || pid < 1 || pid > 4194304 || e[0] != ' ' || (e[1] != 'c' && e[1] != 's') || e[2] != '\n') { fputs("ERR\n", stdout); fflush(stdout); continue; }
    pass_timeouts = 0;   /* the caller (bulkheadd) keeps its own count of waits per scan */
    ssize_t n = timed_slurp((int)pid, e[1] == 'c' ? "cmdline" : "smaps_rollup", buf, sizeof buf);
    if (n == -2) fputs("TIMEOUT\n", stdout);
    else if (n < 0) fputs("ERR\n", stdout);
    else { fprintf(stdout, "OK %zd\n", n); fwrite(buf, 1, (size_t)n, stdout); }
    if (fflush(stdout) != 0) return 1;
  }
  return 0;
}

struct mem { long total_kb, avail_kb, shmem_kb, swapfree_kb, cached_kb, arc_kb, arc_free_kb, eff_kb; };

static void read_arc(struct mem *m) {
  char path[512], buf[16384];
  pjoin(path, sizeof path, "spl/kstat/zfs/arcstats");
  m->arc_kb = m->arc_free_kb = 0;
  if (slurp(path, buf, sizeof buf) <= 0) return;
  long long size = -1, cmin = -1;
  for (char *l = buf; l && *l; ) {
    char *nl = strchr(l, '\n');
    if (nl) *nl = 0;
    char name[64];
    int type;
    long long v;
    if (sscanf(l, "%63s %d %lld", name, &type, &v) == 3) {
      if (strcmp(name, "size") == 0) size = v;
      else if (strcmp(name, "c_min") == 0) cmin = v;
    }
    l = nl ? nl + 1 : NULL;
  }
  if (size > 0) m->arc_kb = (long)(size / 1024);
  if (size > 0 && cmin >= 0 && size > cmin) m->arc_free_kb = (long)((size - cmin) / 1024);
}

static int read_mem(struct mem *m) {
  char path[512], buf[8192];
  pjoin(path, sizeof path, "meminfo");
  if (slurp(path, buf, sizeof buf) < 0) return -1;
  memset(m, 0, sizeof *m);
  int have_avail = 0;
  for (char *l = buf; l && *l; ) {
    char *nl = strchr(l, '\n');
    if (nl) *nl = 0;
    long v;
    if (sscanf(l, "MemTotal: %ld", &v) == 1) m->total_kb = v;
    else if (sscanf(l, "MemAvailable: %ld", &v) == 1) { m->avail_kb = v; have_avail = 1; }
    else if (sscanf(l, "Shmem: %ld", &v) == 1) m->shmem_kb = v;
    else if (sscanf(l, "SwapFree: %ld", &v) == 1) m->swapfree_kb = v;
    else if (sscanf(l, "Cached: %ld", &v) == 1) m->cached_kb = v;
    l = nl ? nl + 1 : NULL;
  }
  if (m->total_kb <= 0 || !have_avail) return -1;
  read_arc(m);
  m->eff_kb = m->avail_kb + m->arc_free_kb;
  return 0;
}

struct proc {
  int pid, ppid;
  unsigned long long start;   /* starttime, field 22 of /proc/<pid>/stat: with the pid, the identity of a process */
  int pool_n;            /* > 0: this entry stands for the workers of pool master pid (see scan) */
  long rss_kb;
  int oom_score, oom_adj;
  char comm[64];
  char exe[256];
  char exelink[256];   /* /proc/<pid>/exe of the victim: what still_victim compares (argv[0] is only for display) */
  char cgroup[256];
};

/* only what is safe in a CSV field or a log line: printable ASCII except , " and \ */
static void clean(char *s) {
  for (; *s; s++) {
    unsigned char c = (unsigned char)*s;
    if (c < 0x20 || c > 0x7e || c == ',' || c == '"' || c == '\\') *s = '_';
  }
}

static void read_exe(int pid, char *out, size_t len) {
  char buf[4096];
  ssize_t n = timed_slurp(pid, "cmdline", buf, sizeof buf);
  out[0] = 0;
  if (n <= 0) return;   /* also when the read did not return in time: the snapshot then shows "-" */
  copy(out, len, buf);   /* argv[0] ends at the first NUL: the arguments are never copied */
  clean(out);
}

/* Fill p from /proc/<pid>; return 0 if it is a user process we can read. */
static int read_proc(int pid, struct proc *p) {
  char path[512], rel[64], buf[4096];
  memset(p, 0, sizeof *p);
  p->pid = pid;
  snprintf(rel, sizeof rel, "%d/stat", pid);
  pjoin(path, sizeof path, rel);
  if (slurp(path, buf, sizeof buf) < 0) return -1;
  char *lp = strchr(buf, '('), *rp = strrchr(buf, ')');
  if (!lp || !rp || rp < lp) return -1;
  size_t cl = (size_t)(rp - lp - 1);
  if (cl >= sizeof p->comm) cl = sizeof p->comm - 1;
  memcpy(p->comm, lp + 1, cl);
  p->comm[cl] = 0;
  clean(p->comm);
  /* fields after ')': state(3) ppid(4) ... flags(9) ... starttime(22) ... rss(24) */
  if (rp[1] != ' ') return -1;
  char *f = rp + 2, *save = NULL;
  unsigned long flags = 0;
  long rss_pages = 0;
  int field = 3, got = 0;
  for (char *tok = strtok_r(f, " ", &save); tok; tok = strtok_r(NULL, " ", &save), field++) {
    if (field == 4) p->ppid = atoi(tok);
    if (field == 9) flags = strtoul(tok, NULL, 10);
    if (field == 22) p->start = strtoull(tok, NULL, 10);
    if (field == 24) { rss_pages = strtol(tok, NULL, 10); got = 1; break; }
  }
  if (!got || (flags & PF_KTHREAD)) return -1;
  p->rss_kb = rss_pages * page_kb;
  snprintf(rel, sizeof rel, "%d/oom_score", pid);
  pjoin(path, sizeof path, rel);
  if (slurp(path, buf, sizeof buf) <= 0) return -1;
  p->oom_score = atoi(buf);
  snprintf(rel, sizeof rel, "%d/oom_score_adj", pid);
  pjoin(path, sizeof path, rel);
  if (slurp(path, buf, sizeof buf) <= 0) return -1;
  p->oom_adj = atoi(buf);
  snprintf(rel, sizeof rel, "%d/cgroup", pid);
  pjoin(path, sizeof path, rel);
  if (slurp(path, buf, sizeof buf) > 0) {
    char *c = strstr(buf, "0::");
    if (c) {
      c += 3;
      char *e = strchr(c, '\n');
      if (e) *e = 0;
      copy(p->cgroup, sizeof p->cgroup, c);
      clean(p->cgroup);
    }
  }
  return 0;
}

/* a cgroup path is under a prefix when it equals it or continues with '/' */
static int under(const char *cg, const char *prefix) {
  size_t n = strlen(prefix);
  return n > 0 && strncmp(cg, prefix, n) == 0 && (cg[n] == 0 || cg[n] == '/');
}

static int is_protected(const struct proc *p) {
  if (p->pid == 1 || p->pid == getpid()) return 1;
  if (p->oom_adj == -1000) return 1;
  for (int i = 0; i < nprotect; i++)
    if (strcmp(p->comm, protect[i]) == 0) return 1;
  for (int i = 0; i < nprotect_cg; i++)
    if (under(p->cgroup, protect_cg[i])) return 1;
  return 0;
}

/* the parent pid from /proc/<pid>/stat, or 0 */
static int ppid_of(int pid) {
  char path[512], rel[64], buf[4096];
  snprintf(rel, sizeof rel, "%d/stat", pid);
  pjoin(path, sizeof path, rel);
  if (slurp(path, buf, sizeof buf) <= 0) return 0;
  char *rp = strrchr(buf, ')');
  if (!rp || rp[1] != ' ' || !rp[2] || rp[3] != ' ') return 0;
  return atoi(rp + 4);
}

/* readlink of /proc/<pid>/<what>, without a " (deleted)" suffix (a binary replaced by an update); "" when unreadable */
static void read_link(int pid, const char *what, char *out, size_t len) {
  char path[512], rel[64];
  snprintf(rel, sizeof rel, "%d/%s", pid, what);
  pjoin(path, sizeof path, rel);
  ssize_t n = readlink(path, out, len - 1);
  if (n < 0) n = 0;
  out[n] = 0;
  size_t l = (size_t)n, sl = strlen(" (deleted)");
  if (l > sl && strcmp(out + l - sl, " (deleted)") == 0) out[l - sl] = 0;
}

static void read_cgroup(int pid, char *out, size_t len) {
  char path[512], rel[64], buf[4096];
  out[0] = 0;
  snprintf(rel, sizeof rel, "%d/cgroup", pid);
  pjoin(path, sizeof path, rel);
  if (slurp(path, buf, sizeof buf) <= 0) return;
  char *c = strstr(buf, "0::");
  if (!c) return;
  c += 3;
  char *e = strchr(c, '\n');
  if (e) *e = 0;
  copy(out, len, c);
}

/* real and effective uid 0, pid 1's mount namespace, and the root cgroup or a Bulkhead group */
static int host_root(int pid, const char *cgroup) {
  if (!init_mnt[0]) return 0;
  if (!(strcmp(cgroup, "/") == 0 || strncmp(cgroup, "/bulkhead-", 10) == 0)) return 0;
  char path[512], rel[64], buf[4096], mnt[64];
  snprintf(rel, sizeof rel, "%d/status", pid);
  pjoin(path, sizeof path, rel);
  if (slurp(path, buf, sizeof buf) <= 0) return 0;
  char *u = strstr(buf, "\nUid:");
  long ruid = -1, euid = -1;
  if (!u || sscanf(u + 5, "%ld %ld", &ruid, &euid) != 2 || ruid != 0 || euid != 0) return 0;
  read_link(pid, "ns/mnt", mnt, sizeof mnt);
  return mnt[0] && strcmp(mnt, init_mnt) == 0;
}

/* starttime (field 22 of /proc/<pid>/stat), or 0: with the pid it names one process, a reused pid has a later one */
static unsigned long long start_of(int pid) {
  char path[512], rel[64], buf[4096];
  snprintf(rel, sizeof rel, "%d/stat", pid);
  pjoin(path, sizeof path, rel);
  if (slurp(path, buf, sizeof buf) <= 0) return 0;
  char *q = strrchr(buf, ')');
  if (!q) return 0;
  for (int f = 2; f < 22 && q; f++) q = strchr(q + 1, ' ');   /* q is at the space before field f+1 */
  return q ? strtoull(q + 1, NULL, 10) : 0;
}

/* the last answer of ident_match per process and identity set (0 --protect-ident, 1 --protect-tree, 2 --pool-ident) */
struct idc { int pid; unsigned long long start; unsigned char known, match; unsigned short unk; unsigned last_pass; time_t unk_since; };
static struct idc idc[MAXIDC];
static int nidc = 0;

static struct idc *idc_find(int pid, unsigned long long start) {
  if (start == 0) return NULL;
  for (int i = 0; i < nidc; i++)
    if (idc[i].pid == pid && idc[i].start == start) return &idc[i];
  return NULL;
}

static void idc_put(int pid, unsigned long long start, int set, int match) {
  if (start == 0) return;
  struct idc *c = idc_find(pid, start);
  if (!c) {
    for (int i = 0; i < nidc && !c; i++)
      if (idc[i].pid == pid) { c = &idc[i]; c->known = c->match = 0; c->unk = 0; }   /* the pid is another process now */
    if (!c) {
      if (nidc >= MAXIDC) return;   /* full: this process is not remembered, and is "unknown" if it stops answering */
      c = &idc[nidc++];
      c->known = c->match = 0;
      c->unk = 0;
    }
    c->pid = pid;
    c->start = start;
  }
  c->unk = 0;
  c->known |= (unsigned char)(1u << set);
  if (match) c->match |= (unsigned char)(1u << set); else c->match &= (unsigned char)~(1u << set);
}

static time_t mono_s(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec;
}

/* A read that got no answer for a process with no answer on record. 1: still inside the grace (the caller answers
 * "unknown"); 0: past it, or the table is full and the process cannot be followed (then there is no grace: an
 * exemption that nothing counts down would never end). */
static int unk_young(int pid, unsigned long long start) {
  if (start == 0) return 0;
  struct idc *c = idc_find(pid, start);
  if (!c) {
    for (int i = 0; i < nidc && !c; i++)
      if (idc[i].pid == pid) c = &idc[i];   /* the pid is another process now */
    if (!c) {
      if (nidc >= MAXIDC) return 0;
      c = &idc[nidc++];
    }
    c->pid = pid; c->start = start; c->known = c->match = 0; c->unk = 0;
  }
  if (c->unk == 0) { c->unk_since = mono_s(); c->last_pass = pass_no; c->unk = 1; }
  else if (c->last_pass != pass_no) { c->last_pass = pass_no; if (c->unk < 65535) c->unk++; }
  return !(c->unk >= UNK_PASSES && mono_s() - c->unk_since >= unk_grace_s);
}

/* forget processes that are gone (pid missing, or the pid has another start time) */
static void idc_sweep(void) {
  for (int i = 0; i < nidc; )
    if (start_of(idc[i].pid) != idc[i].start) idc[i] = idc[--nidc]; else i++;
}

/* 1: the executable and the listed argv entries are exactly those of one identity; 0: they are not; -1: unknown.
 * The command line is read only when an identity with this executable lists argv entries, and with a time limit
 * (timed_slurp). When that read does not return, the answer of the last read of the same process (pid and start time)
 * is given; without one the answer is -1, and the callers then do nothing with the process (head of this file). */
static int ident_match(int pid, const struct ident *ids, int n, int set) {
  if (n == 0) return 0;
  char exe[512], buf[4096];
  read_link(pid, "exe", exe, sizeof exe);
  if (!exe[0]) return 0;
  int need = 0, ppid = -1;
  for (int k = 0; k < n; k++) {
    if (strcmp(exe, ids[k].exe) != 0) continue;
    if (ids[k].ppid1) {   /* the daemon itself (php-fpm, nginx master), not its workers */
      if (ppid < 0) ppid = ppid_of(pid);
      if (ppid != 1) continue;
    }
    if (ids[k].nargs == 0) return 1;
    need = 1;
  }
  if (!need) return 0;
  unsigned long long st = start_of(pid);   /* before the read: an answer is never filed under a later process */
  ssize_t len = timed_slurp(pid, "cmdline", buf, sizeof buf);
  if (len == -2) {
    struct idc *c = idc_find(pid, st);
    if (c && (c->known >> set & 1)) { ident_cached++; return c->match >> set & 1; }
    if (!unk_young(pid, st)) { ident_aged++; return 0; }   /* past the grace: no identity, an ordinary candidate */
    ident_unknown++;
    return -1;
  }
  const char *argv[16];
  int argc = 0;
  for (ssize_t i = 0; len > 0 && i < len && argc < 16; ) {
    argv[argc++] = buf + i;
    i += (ssize_t)strlen(buf + i) + 1;
  }
  for (int k = 0; k < n; k++) {
    if (strcmp(exe, ids[k].exe) != 0 || ids[k].nargs == 0) continue;
    if (ids[k].ppid1 && ppid != 1) continue;
    int ok = 1;
    for (int a = 0; a < ids[k].nargs && ok; a++)
      ok = ids[k].argi[a] < argc && strcmp(argv[ids[k].argi[a]], ids[k].argv[a]) == 0;
    if (ok) { idc_put(pid, st, set, 1); return 1; }
  }
  idc_put(pid, st, set, 0);
  return 0;
}

/* 1: a host process that is a --protect-ident, or has an ancestor (64 levels at most) that is a host --protect-tree
 * identity: the mover runs bash, php and move/rsync children that carry no mark of their own. 2: that cannot be told
 * (the process, or an ancestor that may be the mover, does not answer and was never read): callers leave such a
 * process alone, it is neither a victim nor counted as protected. 0: neither. Checked only for a would-be victim: it
 * reads a few files per level. */
static int strict_protected(const struct proc *p) {
  if (!host_root(p->pid, p->cgroup)) return 0;
  int r = ident_match(p->pid, idents, nidents, 0), unknown = r < 0;
  if (r == 1) return 1;
  /* "unknown" is about the process itself only. An ancestor that does not answer and was never read gives its
     descendants nothing: they are judged by what can be read (a mover that was read before it stopped answering is
     on record and still covers its tree). */
  int pid = p->pid;
  for (int depth = 0; depth < 64 && pid > 1; depth++) {
    char cg[256];
    read_cgroup(pid, cg, sizeof cg);
    if (host_root(pid, cg)) {
      r = ident_match(pid, tree_idents, ntree, 1);
      if (r == 1) return 1;
      if (r < 0 && pid == p->pid) unknown = 1;
    }
    int pp = ppid_of(pid);
    if (pp == pid) break;
    pid = pp;
  }
  return unknown ? 2 : 0;
}

/* ask every host process once, so that an answer is on record before a process stops answering; forget the gone */
static void warm(void) {
  int c = ident_cached, u = ident_unknown, a = ident_aged;
  pass_timeouts = 0;
  pass_no++;
  idc_sweep();
  DIR *d = opendir(proc_root);
  if (d) {
    struct dirent *e;
    while ((e = readdir(d))) {
      if (!isdigit((unsigned char)e->d_name[0])) continue;
      int pid = atoi(e->d_name);
      char cg[256];
      read_cgroup(pid, cg, sizeof cg);
      if (!host_root(pid, cg)) continue;
      ident_match(pid, idents, nidents, 0);
      ident_match(pid, tree_idents, ntree, 1);
      ident_match(pid, pool_idents, npool, 2);
    }
    closedir(d);
  }
  ident_cached = c;   /* the two counters describe the last scan for a victim, not this pass */
  ident_unknown = u;
  ident_aged = a;
}

/* RSS of every protected process, for the no-victim note (at most once a minute, so the full check is affordable) */
static long protected_rss_kb(void) {
  DIR *d = opendir(proc_root);
  if (!d) return 0;
  struct dirent *e;
  long sum = 0;
  while ((e = readdir(d))) {
    if (!isdigit((unsigned char)e->d_name[0])) continue;
    struct proc p;
    if (read_proc(atoi(e->d_name), &p) < 0) continue;
    if (is_protected(&p) || strict_protected(&p) == 1) sum += p.rss_kb;
  }
  closedir(d);
  return sum;
}

/* Worker pools: the children of a pool master (a host --pool-ident, ex. the php-fpm or nginx master) running the
 * master's own program are judged as ONE candidate, because a pile-up of 50 php-fpm workers of 200 MiB each is one
 * cause, while each worker alone is under --min-victim-mb and smaller than any bystander. A pool counts only private
 * memory (RssAnon: workers share the opcode cache and libraries, which a kill does not free), so its score is
 * conservative next to a single process's oom_score. When a pool is chosen, all its workers are killed; the master,
 * which is protected, starts new ones on demand. */
#define MAXMASTERS 16
struct pool { int master; unsigned long long start; char exe[256]; char comm[64]; char cgroup[256]; int n; long anon_kb; };

static long rss_anon_kb(int pid) {
  char path[512], rel[64], buf[4096];
  snprintf(rel, sizeof rel, "%d/status", pid);
  pjoin(path, sizeof path, rel);
  if (slurp(path, buf, sizeof buf) <= 0) return 0;
  char *a = strstr(buf, "\nRssAnon:");
  return a ? atol(a + 9) : 0;
}

/* host processes started by init that match a --pool-ident */
static int find_masters(struct pool *pools) {
  int n = 0;
  if (npool == 0) return 0;
  DIR *d = opendir(proc_root);
  if (!d) return 0;
  struct dirent *e;
  while ((e = readdir(d)) && n < MAXMASTERS) {
    if (!isdigit((unsigned char)e->d_name[0])) continue;
    int pid = atoi(e->d_name);
    if (ppid_of(pid) != 1) continue;
    char cg[256];
    read_cgroup(pid, cg, sizeof cg);
    if (!host_root(pid, cg) || ident_match(pid, pool_idents, npool, 2) != 1) continue;   /* unknown is no pool master */
    memset(&pools[n], 0, sizeof pools[n]);
    struct proc mp;
    if (read_proc(pid, &mp) < 0 || mp.start == 0) continue;   /* the master's start time is taken when it qualifies */
    pools[n].master = pid;
    pools[n].start = mp.start;
    read_link(pid, "exe", pools[n].exe, sizeof pools[n].exe);
    copy(pools[n].cgroup, sizeof pools[n].cgroup, cg);
    clean(pools[n].cgroup);
    n++;
  }
  closedir(d);
  return n;
}

/* the pool whose worker this is: a host process whose parent is a master and whose program is the master's */
static struct pool *pool_of(const struct proc *p, struct pool *pools, int np) {
  for (int i = 0; i < np; i++) {
    if (p->ppid != pools[i].master) continue;
    char exe[512];
    read_link(p->pid, "exe", exe, sizeof exe);
    if (strcmp(exe, pools[i].exe) != 0 || !host_root(p->pid, p->cgroup)) return NULL;
    return &pools[i];
  }
  return NULL;
}

/* Scan all processes: the victim (highest oom_score, then RSS, not protected; or a worker pool, see above) and the
 * TOPN by RSS. */
static int release_waits(const struct proc *p);

static int scan(struct proc *victim, struct proc *top, int *ntop, long total_kb) {
  static struct pool pools[MAXMASTERS];
  ident_cached = ident_unknown = ident_aged = 0;
  pass_no++;
  pass_timeouts = 0;
  int np = find_masters(pools);
  DIR *d = opendir(proc_root);
  if (!d) return -1;
  struct dirent *e;
  int found = 0;
  *ntop = 0;
  while ((e = readdir(d))) {
    if (!isdigit((unsigned char)e->d_name[0])) continue;
    struct proc p;
    if (read_proc(atoi(e->d_name), &p) < 0) continue;
    int pos = *ntop;
    while (pos > 0 && top[pos - 1].rss_kb < p.rss_kb) pos--;
    if (pos < TOPN) {
      int last = *ntop < TOPN ? *ntop : TOPN - 1;
      memmove(&top[pos + 1], &top[pos], sizeof(struct proc) * (size_t)(last - pos));
      top[pos] = p;
      if (*ntop < TOPN) (*ntop)++;
    }
    if (p.rss_kb == 0 || is_protected(&p)) continue;
    if (release_waits(&p)) continue;   /* killed already, its memory still waits for the kernel: the next one is chosen */
    struct pool *pl = np ? pool_of(&p, pools, np) : NULL;
    if (pl) {
      if (strict_protected(&p)) continue;   /* a protect identity always wins over pool membership */
      if (!pl->n) copy(pl->comm, sizeof pl->comm, p.comm);
      pl->n++;
      pl->anon_kb += rss_anon_kb(p.pid);
      continue;   /* a worker is judged with its pool, never alone */
    }
    if (!found || p.oom_score > victim->oom_score || (p.oom_score == victim->oom_score && p.rss_kb > victim->rss_kb)) {
      if (strict_protected(&p)) continue;
      *victim = p;
      found = 1;
    }
  }
  closedir(d);
  if (found) { read_exe(victim->pid, victim->exe, sizeof victim->exe); read_link(victim->pid, "exe", victim->exelink, sizeof victim->exelink); }
  for (int i = 0; i < *ntop; i++) read_exe(top[i].pid, top[i].exe, sizeof top[i].exe);
  /* the largest pool wins when its private memory, put on the scale of /proc/PID/oom_score, is above the single
   * victim's: the kernel shows (1000 + per mille of memory + adj) * 2 / 3 (fs/proc/base.c proc_oom_score), so an idle
   * process reads 666; the workers' adj is 0 here (an adj -1000 worker is protected and never counted) */
  struct pool *best = NULL;
  for (int i = 0; i < np; i++)
    if (pools[i].n && (!best || pools[i].anon_kb > best->anon_kb)) best = &pools[i];
  if (best && total_kb > 0) {
    int score = (int)((1000 + best->anon_kb * 1000 / total_kb) * 2 / 3);
    if (!found || score > victim->oom_score) {
      memset(victim, 0, sizeof *victim);
      victim->start = best->start;   /* from find_masters: a master that ended and whose pid was reused since fails it */
      victim->pid = best->master;
      victim->pool_n = best->n;
      victim->rss_kb = best->anon_kb;
      victim->oom_score = score;
      snprintf(victim->comm, sizeof victim->comm, "%.40s workers x%d", best->comm, best->n);
      clean(victim->comm);
      copy(victim->exe, sizeof victim->exe, best->exe);
      copy(victim->exelink, sizeof victim->exelink, best->exe);
      clean(victim->exe);
      copy(victim->cgroup, sizeof victim->cgroup, best->cgroup);
      found = 1;
    }
  }
  return found ? 0 : 1;
}

static void stamp(char *out, size_t len, const char *fmt) {
  time_t t = time(NULL);
  struct tm tm;
  localtime_r(&t, &tm);
  strftime(out, len, fmt, &tm);
}

static const char *container_of(const char *cg, char *out, size_t len) {
  /* /docker/<64 hex id> -> the id; bulkheadd and the page turn it into a name */
  out[0] = 0;
  if (strncmp(cg, "/docker/", 8) == 0) {
    size_t n = 0;
    while (n < 64 && isxdigit((unsigned char)cg[8 + n])) n++;
    if (n == 64) snprintf(out, len, "%.64s", cg + 8);
  }
  return out;
}

/* Write the snapshot and append one line to kills.csv. */
static void snapshot(const char *action, const char *note, const struct mem *m, long thr_kb, long below_ms,
                     const struct proc *v, const struct proc *top, int ntop) {
  char ts[32], iso[40], ct[80], dir[512], snap[700], tmp[720];
  stamp(ts, sizeof ts, "%Y%m%d-%H%M%S");
  stamp(iso, sizeof iso, "%Y-%m-%dT%H:%M:%S%z");
  snprintf(dir, sizeof dir, "%s/kills", state_dir);
  if (mkdir(dir, 0755) != 0 && errno != EEXIST) syslog(LOG_ERR, "cannot create %s: %s", dir, strerror(errno));
  snprintf(snap, sizeof snap, "%s/%s-%s-%d.txt", dir, ts, action, v->pid);
  snprintf(tmp, sizeof tmp, "%s.tmp", snap);
  container_of(v->cgroup, ct, sizeof ct);
  FILE *f = fopen(tmp, "w");
  if (f) {
    fprintf(f, "action: %s\nnote: %s\ntime: %s\nbulkhead-oomd: %s\n", action, note, iso, VERSION);
    fprintf(f, "source: /proc/meminfo, /proc/spl/kstat/zfs/arcstats, /proc/<pid>/{stat,oom_score,oom_score_adj,cgroup}, argv[0] of /proc/<pid>/cmdline\n");
    fprintf(f, "MemTotal_kB: %ld\nMemAvailable_kB: %ld\nARC_kB: %ld\nARC_reclaimable_kB: %ld\navailable_kB: %ld\nthreshold_kB: %ld\n"
               "below_for_ms: %ld\nShmem_kB: %ld\nCached_kB: %ld\nSwapFree_kB: %ld\n",
            m->total_kb, m->avail_kb, m->arc_kb, m->arc_free_kb, m->eff_kb, thr_kb, below_ms, m->shmem_kb, m->cached_kb,
            m->swapfree_kb);
    fprintf(f, "victim_pid: %d\nvictim_comm: %s\nvictim_exe: %s\nvictim_rss_kB: %ld\nvictim_oom_score: %d\n"
               "victim_oom_score_adj: %d\nvictim_cgroup: %s\nvictim_container_id: %s\n",
            v->pid, v->comm, v->exe, v->rss_kb, v->oom_score, v->oom_adj, v->cgroup[0] ? v->cgroup : "/", ct);
    fprintf(f, "\n# top %d processes by RSS\n# pid rss_kB oom_score oom_score_adj comm cgroup exe\n", ntop);
    for (int i = 0; i < ntop; i++)
      fprintf(f, "%d %ld %d %d %s %s %s\n", top[i].pid, top[i].rss_kb, top[i].oom_score, top[i].oom_adj, top[i].comm,
              top[i].cgroup[0] ? top[i].cgroup : "/", top[i].exe[0] ? top[i].exe : "-");
    if (fclose(f) != 0 || rename(tmp, snap) != 0) { syslog(LOG_ERR, "cannot write %s", snap); unlink(tmp); snap[0] = 0; }
  } else {
    syslog(LOG_ERR, "cannot write %s: %s", tmp, strerror(errno));
    snap[0] = 0;
  }
  char csv[512];
  snprintf(csv, sizeof csv, "%s/kills.csv", state_dir);
  int newfile = access(csv, F_OK) != 0;
  f = fopen(csv, "a");
  if (f) {
    if (newfile) fprintf(f, "time,action,pid,comm,exe,rss_kB,oom_score,cgroup,container_id,available_kB,threshold_kB,MemAvailable_kB,Shmem_kB,snapshot,note\n");
    const char *base = strrchr(snap, '/');
    fprintf(f, "%s,%s,%d,%s,%s,%ld,%d,%s,%s,%ld,%ld,%ld,%ld,%s,%s\n", iso, action, v->pid, v->comm, v->exe, v->rss_kb,
            v->oom_score, v->cgroup[0] ? v->cgroup : "/", ct, m->eff_kb, thr_kb, m->avail_kb, m->shmem_kb,
            base ? base + 1 : "", note);
    if (fclose(f) != 0) syslog(LOG_ERR, "cannot write %s", csv);
  } else {
    syslog(LOG_ERR, "cannot write %s: %s", csv, strerror(errno));
  }
}

#ifdef OOMD_TEST
/* tests only (never in the shipped build): a command run between the scan and the kill, to change the process */
/* OOMD_TEST_SCANS=N with --once: N more passes of the main loop in the same process, OOMD_TEST_RESCAN run before each */
static int test_rescan(void) {
  static int left = -1;
  if (left < 0) { const char *n = getenv("OOMD_TEST_SCANS"); left = n ? atoi(n) : 0; }
  if (left <= 0) return 0;
  left--;
  const char *c = getenv("OOMD_TEST_RESCAN");
  if (c && *c && system(c) != 0) fprintf(stderr, "test hook failed\n");
  return 1;
}
static void test_grace(void) { const char *g = getenv("OOMD_TEST_GRACE_S"); if (g && *g) unk_grace_s = atol(g); }
static void test_between(void) { const char *c = getenv("OOMD_TEST_BETWEEN"); if (c && *c && system(c) != 0) fprintf(stderr, "test hook failed\n"); }
#else
static void test_grace(void) {}
static void test_between(void) {}
#endif

/* ---------- process_mrelease with a time limit ----------
 * process_mrelease takes the victim's memory map lock (for reading) like the reads above. When a task stuck in the
 * kernel holds that lock and another waits for it, the call does not return either, although the victim has its
 * SIGKILL. It is therefore made by a thread, and the killer waits for it no longer than --read-timeout-ms: after the
 * limit the thread is left behind (it closes the pidfd when the call returns) and the main loop goes on. The memory is
 * freed by the kernel when the process ends in any case; the call only makes that sooner.
 * A process whose release still waits has its SIGKILL and is shown by /proc with its memory until the lock is let go.
 * The scan leaves it out (release_waits): choosing it again would repeat the kill, and its line in kills.csv, every
 * pass while the processes that can be ended keep the memory. */
struct releaser {
  pthread_t th;
  pthread_mutex_t mu;
  pthread_cond_t cv;
  int pfd;
  int pid;                    /* the process of a release that still waits, with its start time (release_waits) */
  unsigned long long start;
  int state;       /* 0 idle, 1 a release is wanted, 2 the release is done */
  int abandoned;   /* the caller stopped waiting; the thread closes the pidfd and ends when the call returns */
  int finished;
};
static struct releaser *rl_cur = NULL;
static struct releaser *rl_stuck[MAXSTUCK];
static int rl_nstuck = 0;
static long release_timeouts = 0;

static void *releaser_main(void *arg) {
  struct releaser *r = arg;
  pthread_mutex_lock(&r->mu);
  for (;;) {
    while (r->state != 1) pthread_cond_wait(&r->cv, &r->mu);
    int pfd = r->pfd;
    pthread_mutex_unlock(&r->mu);
    for (int i = 0; i < 50; i++) {
      if (syscall(SYS_process_mrelease, pfd, 0) == 0) break;
      if (errno != EINVAL) break;   /* EINVAL until the task is actually exiting; ENOSYS on old kernels */
      usleep(10000);
    }
    pthread_mutex_lock(&r->mu);
    r->state = 2;
    if (r->abandoned) { close(pfd); r->finished = 1; pthread_mutex_unlock(&r->mu); return NULL; }
    pthread_cond_signal(&r->cv);
  }
}

static struct releaser *releaser_new(void) {
  struct releaser *r = calloc(1, sizeof *r);
  if (!r) return NULL;
  pthread_condattr_t ca;
  pthread_condattr_init(&ca);
  pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
  pthread_mutex_init(&r->mu, NULL);
  pthread_cond_init(&r->cv, &ca);
  pthread_condattr_destroy(&ca);
  sigset_t all, old;   /* signals stay with the main thread */
  sigfillset(&all);
  pthread_sigmask(SIG_BLOCK, &all, &old);
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setstacksize(&at, RD_STACK);
  int e = pthread_create(&r->th, &at, releaser_main, r);
  pthread_attr_destroy(&at);
  pthread_sigmask(SIG_SETMASK, &old, NULL);
  if (e != 0) { pthread_cond_destroy(&r->cv); pthread_mutex_destroy(&r->mu); free(r); return NULL; }
  return r;
}

/* process_mrelease on pfd (the victim has its SIGKILL). 0 = the call returned or was not made: the caller closes pfd.
 * 1 = it did not return within the limit: its thread keeps pfd and closes it. Not made when MAXSTUCK releases wait or
 * no thread could be made. */
static int timed_release(int pfd, const struct proc *v) {
  int pid = v->pid;
  static int warned = 0;
  for (int i = 0; i < rl_nstuck; ) {   /* threads whose call came back after all */
    struct releaser *s = rl_stuck[i];
    pthread_mutex_lock(&s->mu);
    int fin = s->finished;
    pthread_mutex_unlock(&s->mu);
    if (!fin) { i++; continue; }
    pthread_join(s->th, NULL);
    pthread_cond_destroy(&s->cv);
    pthread_mutex_destroy(&s->mu);
    free(s);
    rl_stuck[i] = rl_stuck[--rl_nstuck];
  }
  if (rl_nstuck >= MAXSTUCK) return 0;
  if (!rl_cur && !(rl_cur = releaser_new())) {
    if (!warned) { syslog(LOG_ERR, "cannot start the release thread: memory of a killed process is freed when it ends, not sooner"); warned = 1; }
    return 0;
  }
  struct releaser *r = rl_cur;
  struct timespec until;
  clock_gettime(CLOCK_MONOTONIC, &until);
  until.tv_sec += read_timeout_ms / 1000;
  until.tv_nsec += (read_timeout_ms % 1000) * 1000000L;
  if (until.tv_nsec >= 1000000000L) { until.tv_sec++; until.tv_nsec -= 1000000000L; }
  pthread_mutex_lock(&r->mu);
  r->pfd = pfd;
  r->state = 1;
  pthread_cond_signal(&r->cv);
  int e = 0;
  while (r->state != 2 && e == 0) e = pthread_cond_timedwait(&r->cv, &r->mu, &until);
  if (r->state != 2) {
    r->abandoned = 1;
    r->pid = v->pid;
    r->start = v->start;
    rl_stuck[rl_nstuck++] = r;
    rl_cur = NULL;
    release_timeouts++;
    pthread_mutex_unlock(&r->mu);
    syslog(LOG_WARNING, "pid %d: its memory was not released within %ld ms after the kill (its memory map is locked: a process stuck in the kernel); the kernel frees it when that ends",
           pid, read_timeout_ms);
    return 1;
  }
  r->state = 0;
  pthread_mutex_unlock(&r->mu);
  return 0;
}

/* 1 = p was killed and the release of its memory still waits (same pid and start time: a reused pid is not it) */
static int release_waits(const struct proc *p) {
  for (int i = 0; i < rl_nstuck; i++) {
    struct releaser *s = rl_stuck[i];
    if (s->pid != p->pid || s->start != p->start) continue;
    pthread_mutex_lock(&s->mu);
    int fin = s->finished;
    pthread_mutex_unlock(&s->mu);
    if (!fin) return 1;
  }
  return 0;
}

/* After pidfd_open: is the process behind pid still the victim the scan chose? The pidfd holds whatever process had
 * the pid when it was opened; if that process has the scan's start time, it is the same one (start times only grow,
 * so a later process with that pid cannot have it). Program, cgroup and protection are checked again too. */
static int still_victim(const struct proc *v) {
  struct proc now;
  char exe[256];
  if (read_proc(v->pid, &now) < 0 || v->start == 0 || now.start != v->start) return 0;
  if (strcmp(now.cgroup, v->cgroup) != 0) return 0;
  read_link(v->pid, "exe", exe, sizeof exe);   /* the program itself: argv[0] can stay the same across an exec */
  if (!v->exelink[0] || strcmp(exe, v->exelink) != 0) return 0;
  if (v->pool_n) return 1;   /* a pool master is protected itself; its workers are checked one by one */
  return !is_protected(&now) && !strict_protected(&now);
}

/* 0 = signal sent, -1 = gone or no pidfd, -2 = the pid is no longer the victim; the memory is reaped at once when the
 * kernel has process_mrelease */
static int do_kill(const struct proc *v) {
  test_between();
  int pfd = (int)syscall(SYS_pidfd_open, v->pid, 0);
  if (pfd < 0) return -1;   /* gone already, or no pidfd: never fall back to kill(pid), the number may be reused */
  if (!still_victim(v)) { close(pfd); return -2; }
  int r = (int)syscall(SYS_pidfd_send_signal, pfd, SIGKILL, NULL, 0);
  if (r == 0 && timed_release(pfd, v)) return r;   /* the release still waits: its thread closes the pidfd */
  close(pfd);
  return r;
}

/* Kill every worker of a pool (see scan): a child of the master running the master's program. The pidfd pins the
 * process; its parent and program are checked again after pidfd_open, so a pid reused in between is never signalled.
 * Returns the number of workers killed, -1 if none. */
static int do_kill_pool(const struct proc *v) {
  int master = v->pid;
  const char *exe = v->exe;
  test_between();
  int mfd = (int)syscall(SYS_pidfd_open, master, 0);   /* pins the master while its workers are found */
  if (mfd < 0) return -1;
  if (!still_victim(v)) { close(mfd); return -2; }
  DIR *d = opendir(proc_root);
  if (!d) { close(mfd); return -1; }
  struct dirent *e;
  int n = 0;
  while ((e = readdir(d))) {
    if (!isdigit((unsigned char)e->d_name[0])) continue;
    int pid = atoi(e->d_name);
    if (pid == master || ppid_of(pid) != master) continue;
    int pfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (pfd < 0) continue;
    char x[512];
    struct proc w;
    read_link(pid, "exe", x, sizeof x);
    /* the worker as it is now: still the master's child and program, on the host, and not protected since the scan */
    int ok = read_proc(pid, &w) == 0 && w.ppid == master && strcmp(x, exe) == 0 && host_root(pid, w.cgroup) &&
             !is_protected(&w) && !strict_protected(&w);
    /* the master's pidfd says when it ended: its pid may then be reused, and children of that one are not this pool */
    struct pollfd pm = { .fd = mfd, .events = POLLIN };
    if (poll(&pm, 1, 0) != 0) { close(pfd); break; }
    if (ok && syscall(SYS_pidfd_send_signal, pfd, SIGKILL, NULL, 0) == 0) n++;
    close(pfd);
  }
  closedir(d);
  close(mfd);
  return n ? n : -1;
}

static void write_status(const struct mem *m, long thr_kb, long below_ms, const char *last, long kills, long would) {
  char path[512], tmp[520], ts[40];
  snprintf(path, sizeof path, "%s/oomd.status", state_dir);
  snprintf(tmp, sizeof tmp, "%s.tmp", path);
  stamp(ts, sizeof ts, "%Y-%m-%dT%H:%M:%S%z");
  FILE *f = fopen(tmp, "w");
  if (!f) return;
  fprintf(f, "time=%s\nepoch=%ld\npid=%d\nversion=%s\nmode=%s\nMemTotal_kB=%ld\nMemAvailable_kB=%ld\nARC_kB=%ld\n"
             "ARC_reclaimable_kB=%ld\navailable_kB=%ld\nthreshold_kB=%ld\nmin_pct=%ld\nmin_mb=%ld\nsustain_s=%ld\n"
             "min_victim_mb=%ld\nbelow_ms=%ld\nkills=%ld\nwould_kills=%ld\nlast=%s\nproc_read_timeouts=%ld\nproc_reads_waiting=%d\n"
             "ident_cached=%d\nident_unknown=%d\nident_aged=%d\nident_remembered=%d\nrelease_timeouts=%ld\nreleases_waiting=%d\n",
          ts, (long)time(NULL), getpid(), VERSION, enforce ? "enforce" : "observe", m->total_kb, m->avail_kb, m->arc_kb,
          m->arc_free_kb, m->eff_kb, thr_kb, min_pct, min_mb, sustain_s, min_victim_mb, below_ms, kills, would, last,
          read_timeouts, rd_nstuck, ident_cached, ident_unknown, ident_aged, nidc, release_timeouts, rl_nstuck);
  if (fclose(f) != 0 || rename(tmp, path) != 0) unlink(tmp);
}

static void split_list(const char *arg, char **out, int *n) {
  char *s = strdup(arg), *save = NULL;
  if (!s) return;
  for (char *t = strtok_r(s, ",", &save); t && *n < MAXPROT; t = strtok_r(NULL, ",", &save))
    if (*t) out[(*n)++] = t;
}

/* blank an option value in our own /proc/self/cmdline once it is copied: the ident lists name daemons by full path,
   and Unraid's rc.samba and rc.sshd count any "pgrep -f /usr/sbin/smbd" match as that daemon running */
static void hide_arg(char *arg) { memset(arg, 0, strlen(arg)); }

/* "EXE|N=ARG|N=ARG;EXE;..." -> identities; a malformed entry sets *bad */
static void parse_idents(const char *arg, struct ident *out, int *n, int *bad) {
  char *s = strdup(arg), *save = NULL;
  if (!s) { *bad = 1; return; }
  for (char *t = strtok_r(s, ";", &save); t; t = strtok_r(NULL, ";", &save)) {
    if (!*t) continue;
    if (*n >= MAXPROT) { *bad = 1; break; }
    struct ident *id = &out[*n];
    memset(id, 0, sizeof *id);
    char *save2 = NULL, *f = strtok_r(t, "|", &save2);
    if (!f || f[0] != '/' || strlen(f) >= sizeof id->exe) { *bad = 1; continue; }
    copy(id->exe, sizeof id->exe, f);
    for (f = strtok_r(NULL, "|", &save2); f; f = strtok_r(NULL, "|", &save2)) {
      if (strcmp(f, "ppid=1") == 0) { id->ppid1 = 1; continue; }
      char *eq = strchr(f, '=');
      if (!eq || eq == f || id->nargs >= 4 || strlen(eq + 1) >= sizeof id->argv[0]) { *bad = 1; break; }
      *eq = 0;
      char *e = NULL;
      long i = strtol(f, &e, 10);
      if (*e || i < 0 || i > 15) { *bad = 1; break; }
      id->argi[id->nargs] = (int)i;
      copy(id->argv[id->nargs], sizeof id->argv[0], eq + 1);
      id->nargs++;
    }
    (*n)++;
  }
  free(s);
}

static long num(const char *s, int *bad) {
  char *e = NULL;
  errno = 0;
  long v = strtol(s, &e, 10);
  if (errno || !e || *e || e == s) *bad = 1;
  return v;
}

static void usage(void) {
  fprintf(stderr, "usage: bulkhead-oomd --mode observe|enforce [--min-pct N] [--min-mb N] [--sustain S] [--interval-ms N]\n"
                  "       [--min-victim-mb N] [--state-dir DIR] [--protect comm,...] [--protect-ident EXE|N=ARG|ppid=1;...] [--pool-ident EXE|ppid=1;...]\n"
                  "       [--protect-tree EXE|N=ARG;...] [--protect-cgroup /prefix,...] [--proc-root DIR] [--read-timeout-ms N] [--once]\n"
                  "       bulkhead-oomd --proc-reader [--proc-root DIR] [--read-timeout-ms N]\n");
}

int main(int argc, char **argv) {
  int once = 0, bad = 0, mode_set = 0, reader_mode = 0;
  static struct option opts[] = {
    {"min-pct", 1, 0, 'p'}, {"min-mb", 1, 0, 'm'}, {"sustain", 1, 0, 's'}, {"interval-ms", 1, 0, 'i'},
    {"mode", 1, 0, 'M'}, {"state-dir", 1, 0, 'd'}, {"protect", 1, 0, 'P'}, {"protect-ident", 1, 0, 'I'},
    {"protect-cgroup", 1, 0, 'C'}, {"protect-tree", 1, 0, 'T'}, {"pool-ident", 1, 0, 'L'}, {"min-victim-mb", 1, 0, 'v'}, {"proc-root", 1, 0, 'r'}, {"once", 0, 0, 'o'},
    {"read-timeout-ms", 1, 0, 't'}, {"proc-reader", 0, 0, 'R'}, {"version", 0, 0, 'V'}, {0, 0, 0, 0}};
  int c;
  while ((c = getopt_long(argc, argv, "", opts, NULL)) != -1) {
    switch (c) {
      case 'p': min_pct = num(optarg, &bad); break;
      case 'm': min_mb = num(optarg, &bad); break;
      case 's': sustain_s = num(optarg, &bad); break;
      case 'i': interval_ms = num(optarg, &bad); break;
      case 'v': min_victim_mb = num(optarg, &bad); break;
      case 'M':
        if (strcmp(optarg, "enforce") == 0) enforce = 1;
        else if (strcmp(optarg, "observe") == 0) enforce = 0;
        else bad = 1;
        mode_set = 1;
        break;
      case 'd': state_dir = optarg; break;
      case 'P': split_list(optarg, protect, &nprotect); hide_arg(optarg); break;
      case 'I': parse_idents(optarg, idents, &nidents, &bad); hide_arg(optarg); break;
      case 'C': split_list(optarg, protect_cg, &nprotect_cg); break;
      case 'T': parse_idents(optarg, tree_idents, &ntree, &bad); hide_arg(optarg); break;
      case 'L': parse_idents(optarg, pool_idents, &npool, &bad); hide_arg(optarg); break;
      case 'r': proc_root = optarg; break;
      case 'o': once = 1; break;
      case 't': read_timeout_ms = num(optarg, &bad); break;
      case 'R': reader_mode = 1; break;
      case 'V': printf("bulkhead-oomd %s\n", VERSION); return 0;
      default: usage(); return 2;
    }
  }
  if (reader_mode) {   /* reads only: no memory lock, no oom_score_adj, nothing signalled */
    if (bad || mode_set || optind != argc || read_timeout_ms < 50 || read_timeout_ms > 10000) { usage(); return 2; }
    signal(SIGPIPE, SIG_IGN);
    openlog("bulkhead-oomd", LOG_PID, LOG_DAEMON);
    return reader_loop();
  }
  if (bad || !mode_set || optind != argc || read_timeout_ms < 50 || read_timeout_ms > 10000 || min_pct < 1 || min_pct > 50 || min_mb < 64 || min_mb > 1048576 ||
      sustain_s < 0 || sustain_s > 600 || interval_ms < 100 || interval_ms > 10000 || min_victim_mb < 0 ||
      min_victim_mb > 1048576) {
    fprintf(stderr, "bulkhead-oomd: missing --mode or a value out of range\n");
    usage();
    return 2;
  }
  /* a test tree under --proc-root names pids that are not the ones it would signal: never kill from one */
#ifndef OOMD_TEST
  if (enforce && strcmp(proc_root, "/proc") != 0) {
    fprintf(stderr, "bulkhead-oomd: --proc-root is for tests and works in observe mode only\n");
    return 2;
  }
#endif
  long ps = sysconf(_SC_PAGESIZE);
  if (ps > 0) page_kb = ps / 1024;
  openlog("bulkhead-oomd", LOG_PID, LOG_DAEMON);
  read_link(1, "ns/mnt", init_mnt, sizeof init_mnt);
  if (!init_mnt[0] && (nidents || ntree))
    syslog(LOG_WARNING, "cannot read the mount namespace of pid 1: no process counts as a protected host process");
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_term;
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);
  if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0) syslog(LOG_WARNING, "mlockall failed: %s", strerror(errno));
  rd_cur = reader_new();   /* now, not at the first scan: that one runs when memory is short */
  if (enforce) rl_cur = releaser_new();   /* likewise: the first kill comes when memory is short */
  /* never pick ourselves; the kernel OOM killer should not either */
  int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
  if (fd >= 0) { if (write(fd, "-1000", 5) < 0) syslog(LOG_WARNING, "cannot set own oom_score_adj"); close(fd); }

  struct mem m;
  if (read_mem(&m) < 0) { syslog(LOG_ERR, "cannot read %s/meminfo", proc_root); fprintf(stderr, "cannot read meminfo\n"); return 1; }
  long thr_pct_kb = m.total_kb * min_pct / 100, thr_mb_kb = min_mb * 1024;
  /* both floors must be crossed: the smaller one is the threshold (as earlyoom does with -m and -M) */
  long thr_kb = thr_pct_kb < thr_mb_kb ? thr_pct_kb : thr_mb_kb;
  syslog(LOG_INFO, "started %s: threshold %ld MiB (smaller of %ld%% = %ld MiB and %ld MiB), sustain %lds, %s",
         VERSION, thr_kb / 1024, min_pct, thr_pct_kb / 1024, min_mb, sustain_s,
         enforce ? "ENFORCE (kills)" : "observe (logs what it would kill, kills nothing)");

  test_grace();
  long below_ms = 0, since_status = 1L << 30, since_note = 1L << 30, since_warm = 1L << 30, kills = 0, would = 0;
  char last[400] = "none";
  static struct proc top[TOPN + 1];
  while (!stop_flag) {
    if (read_mem(&m) < 0) { usleep((useconds_t)interval_ms * 1000); continue; }
    if (since_warm >= 30000) { warm(); since_warm = 0; }
    if (m.eff_kb < thr_kb) below_ms += interval_ms; else below_ms = 0;
    if (below_ms > 0 && below_ms >= sustain_s * 1000) {
      struct proc v;
      int ntop = 0;
      int r = scan(&v, top, &ntop, m.total_kb);
      int small = (r == 0 && v.rss_kb < min_victim_mb * 1024);
      if (r == 0 && !small && (enforce || since_note >= 60000)) {
        const char *action = enforce ? "kill" : "would-kill";
        char note[64] = "";
        snapshot(action, "", &m, thr_kb, below_ms, &v, top, ntop);
        if (enforce) {
          int kr = v.pool_n ? do_kill_pool(&v) : do_kill(&v);
          if (kr > 0) kr = 0;
          if (kr != 0) snprintf(note, sizeof note, kr == -2 ? " not-killed-pid-changed" : " kill-failed");
          syslog(LOG_WARNING, "available %ld MiB < %ld MiB for %lds: killed %s %d (%s, RSS %ld MiB, oom_score %d, cgroup %s)%s",
                 m.eff_kb / 1024, thr_kb / 1024, below_ms / 1000, v.pool_n ? "the workers of pid" : "pid", v.pid, v.comm,
                 v.rss_kb / 1024, v.oom_score, v.cgroup[0] ? v.cgroup : "/",
                 kr == 0 ? "" : kr == -2 ? " - NOT killed: the pid is no longer the process chosen (it ended and the number was reused, or it changed)"
                                         : " - kill FAILED (process gone or no pidfd)");
          kills++;
        } else {
          syslog(LOG_WARNING, "observe: available %ld MiB < %ld MiB for %lds: would kill %s %d (%s, RSS %ld MiB, oom_score %d, cgroup %s)",
                 m.eff_kb / 1024, thr_kb / 1024, below_ms / 1000, v.pool_n ? "the workers of pid" : "pid", v.pid, v.comm,
                 v.rss_kb / 1024, v.oom_score,
                 v.cgroup[0] ? v.cgroup : "/");
          would++;
          since_note = 0;
        }
        snprintf(last, sizeof last, "%s pid %d %s rss_kB %ld%s", action, v.pid, v.comm, v.rss_kb, note);
        if (enforce) {
          /* give the kernel time to free the memory before judging again */
          below_ms = 0;
          write_status(&m, thr_kb, below_ms, last, kills, would);
          since_status = 0;
          if (once) break;
          sleep(2);
          continue;
        }
      } else if ((r != 0 || small) && since_note >= 60000) {
        if (r == 0) {
          snapshot("no-victim", "largest-candidate-below-min-victim-mb", &m, thr_kb, below_ms, &v, top, ntop);
          syslog(LOG_ERR, "available %ld MiB below %ld MiB, but the largest candidate (pid %d %s, RSS %ld MiB) is under %ld MiB: "
                 "memory is held by protected processes (RSS %ld MiB) or elsewhere (Shmem %ld MiB); nothing killed", m.eff_kb / 1024,
                 thr_kb / 1024, v.pid, v.comm, v.rss_kb / 1024, min_victim_mb, protected_rss_kb() / 1024, m.shmem_kb / 1024);
        } else {
          syslog(LOG_ERR, "available %ld MiB below %ld MiB, but every process is protected (RSS %ld MiB); nothing killed",
                 m.eff_kb / 1024, thr_kb / 1024, protected_rss_kb() / 1024);
        }
        snprintf(last, sizeof last, "no-victim");
        since_note = 0;
      }
    }
    if (since_status >= 5000) { write_status(&m, thr_kb, below_ms, last, kills, would); since_status = 0; }
#ifdef OOMD_TEST
    if (once && test_rescan()) { since_note = since_warm = 1L << 30; continue; }
#endif
    if (once) break;
    usleep((useconds_t)interval_ms * 1000);
    since_status += interval_ms;
    if (since_warm < (1L << 30)) since_warm += interval_ms;
    if (since_note < (1L << 30)) since_note += interval_ms;
  }
  write_status(&m, thr_kb, below_ms, last, kills, would);
  syslog(LOG_INFO, "stopped");
  return 0;
}

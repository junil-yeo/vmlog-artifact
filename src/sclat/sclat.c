#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static double now_ns(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t);
  return (double)t.tv_sec*1e9 + (double)t.tv_nsec; }
/* serialised TSC read; the exec target uses the same sequence */
static inline unsigned long long tsc(void){ unsigned lo, hi;
  __asm__ volatile("lfence; rdtsc; lfence" : "=a"(lo), "=d"(hi));
  return ((unsigned long long)hi << 32) | lo; }

enum { RD, WR, UNLNK, CLOSEZ, OPN, SNDTO, CONN, SUID, KILLZ, PTRC, FORKW, EXECW };

int main(int argc, char **argv){
  if (argc < 2){ fprintf(stderr,"usage: %s <call> [iters] [max_ms]\n", argv[0]); return 1; }
  long   iters = argc>2 ? atol(argv[2]) : 1000000;
  double maxms = argc>3 ? atof(argv[3]) : 3000.0;
  const char *sc = argv[1];
  char buf[16] = {0};
  pid_t pid = getpid();
  uid_t uid = geteuid();

  int fdz = open("/dev/zero", O_RDONLY);
  int fdn = open("/dev/null", O_WRONLY);
  int udp = socket(AF_INET, SOCK_DGRAM, 0);
  /* sendto and connect aim at a socket this process listens on, so a datagram
     is delivered rather than answered with an ICMP error. */
  int rcv = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in dst; memset(&dst,0,sizeof dst);
  dst.sin_family = AF_INET; dst.sin_port = 0;
  dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t dl = sizeof dst;
  if (bind(rcv, (struct sockaddr*)&dst, sizeof dst) < 0 ||
      getsockname(rcv, (struct sockaddr*)&dst, &dl) < 0){ perror("udp"); return 3; }

  int op;
  if      (!strcmp(sc,"read"))    op=RD;
  else if (!strcmp(sc,"write"))   op=WR;
  else if (!strcmp(sc,"unlink"))  op=UNLNK;
  else if (!strcmp(sc,"close"))   op=CLOSEZ;
  else if (!strcmp(sc,"openat"))  op=OPN;
  else if (!strcmp(sc,"sendto"))  op=SNDTO;
  else if (!strcmp(sc,"connect")) op=CONN;
  else if (!strcmp(sc,"setuid"))  op=SUID;
  else if (!strcmp(sc,"kill"))    op=KILLZ;
  else if (!strcmp(sc,"ptrace"))  op=PTRC;
  else if (!strcmp(sc,"fork"))    op=FORKW;
  else if (!strcmp(sc,"execve"))  op=EXECW;
  else { fprintf(stderr,"unknown call %s\n", sc); return 2; }

  /* execve's gate: the child stamps the TSC into a shared page right before
     execve, and the exec target (sclat_exectgt, no libc) stamps it again at its
     first instruction and answers on fd 9.  The window is execve alone: kernel
     entry to the first user instruction of the new image, nothing else.  Both
     stamps are taken on the same vCPU (run.sh pins sclat), and the TSC is
     converted with a rate calibrated against CLOCK_MONOTONIC before the loop.
     argv and envp are fixed (argv {"x"}, empty envp) so the record size does
     not depend on the caller's environment. */
  int pfd[2] = {-1,-1};
  volatile unsigned long long *shm = 0;
  double tsc_per_ns = 0;
  if (op == EXECW){
    if (pipe(pfd) < 0){ perror("pipe"); return 3; }
    if (syscall(SYS_dup2, pfd[1], 9) < 0){ perror("dup2"); return 3; }
    shm = mmap(0, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    if (shm == MAP_FAILED){ perror("mmap"); return 3; }
    if (access("/tmp/sclat_exectgt", X_OK) != 0){
      fprintf(stderr,"sclat_exectgt missing\n"); return 4; }
    double n0 = now_ns(); unsigned long long c0 = tsc();
    while (now_ns() - n0 < 200e6) ;
    tsc_per_ns = (double)(tsc() - c0) / (now_ns() - n0);
  }

  /* ptrace reads from a child that is traced and stopped. */
  pid_t tracee = -1;
  static volatile long peek_word = 42;
  if (op == PTRC){
    tracee = fork();
    if (tracee == 0){ ptrace(PTRACE_TRACEME, 0, 0, 0); raise(SIGSTOP); _exit(0); }
    int st; if (tracee < 0 || waitpid(tracee, &st, 0) != tracee || !WIFSTOPPED(st)){
      fprintf(stderr,"tracee setup failed\n"); return 3; }
  }

  double acc = 0.0, t0 = now_ns(), a;
  long r, failed = 0;
  long i, done = 0;
  for (i=0; i<iters; i++){
    switch(op){
      case RD:     a=now_ns(); syscall(SYS_read,  fdz, buf, (size_t)1);  acc+=now_ns()-a; break;
      case WR:     a=now_ns(); syscall(SYS_write, fdn, buf, (size_t)1);  acc+=now_ns()-a; break;
      case UNLNK: { long f = syscall(SYS_openat, AT_FDCWD, "/tmp/sclat_ul", O_WRONLY|O_CREAT|O_TRUNC, 0600);
                   if (f >= 0) syscall(SYS_close, f);
                   a=now_ns(); r=syscall(SYS_unlink, "/tmp/sclat_ul");     acc+=now_ns()-a; failed += (r != 0); } break;
      case CLOSEZ: { long f = syscall(SYS_openat, AT_FDCWD, "/dev/null", O_WRONLY);
                   a=now_ns(); r=syscall(SYS_close, f);                  acc+=now_ns()-a; failed += (r != 0); } break;
      case PTRC: { long word;
                   a=now_ns(); r=syscall(SYS_ptrace, PTRACE_PEEKDATA, tracee, &peek_word, &word); acc+=now_ns()-a;
                   failed += (r != 0 || word != 42); } break;
      case OPN: {  a=now_ns();
                   long f=syscall(SYS_openat, AT_FDCWD, "/tmp/sclat_target", O_RDONLY);
                   acc+=now_ns()-a;
                   if (f>=0) syscall(SYS_close, f); } break;
      case SNDTO:  a=now_ns(); r=syscall(SYS_sendto, udp, buf, (size_t)1, 0, &dst, (socklen_t)sizeof dst); acc+=now_ns()-a;
                   failed += (r != 1);
                   syscall(SYS_recvfrom, rcv, buf, sizeof buf, MSG_DONTWAIT, 0, 0); break;
      case CONN:   a=now_ns(); syscall(SYS_connect, udp, &dst, (socklen_t)sizeof dst); acc+=now_ns()-a; break;
      case SUID:   a=now_ns(); syscall(SYS_setuid, uid); acc+=now_ns()-a; break;
      case KILLZ:  a=now_ns(); syscall(SYS_kill, pid, SIGWINCH); acc+=now_ns()-a; break;
      case FORKW: { long c; int st;
                    a=now_ns(); c=syscall(SYS_fork);
                    if (c == 0) syscall(SYS_exit_group, 0);
                    acc+=now_ns()-a;
                    if (c > 0) syscall(SYS_wait4, c, &st, 0, 0); else return 5; } break;
      case EXECW: { long c; int st; unsigned long long t1 = 0;
                    c = syscall(SYS_fork);
                    if (c == 0) {
                      static char *const av[] = { (char*)"x", (char*)0 };
                      static char *const ev[] = { (char*)0 };
                      *shm = tsc();               /* stamp, then straight into execve */
                      syscall(SYS_execve, "/tmp/sclat_exectgt", av, ev);
                      syscall(SYS_exit_group, 127);
                    } else if (c > 0) {
                      if (read(pfd[0], &t1, sizeof t1) == (ssize_t)sizeof t1)
                        acc += (double)(t1 - *shm) / tsc_per_ns;
                      else { fprintf(stderr,"execve gate lost a sample\n"); return 6; }
                      syscall(SYS_wait4, c, &st, 0, 0);
                    } else return 5; } break;
    }
    done = i + 1;
    if ((i & 0x3f) == 0 && (now_ns()-t0) > maxms*1e6) break;
  }
  if (tracee > 0){ kill(tracee, SIGKILL); waitpid(tracee, 0, 0); }
  if (failed){ fprintf(stderr,"%s failed %ld of %ld times\n", sc, failed, done); return 7; }
  if (done < 1) done = 1;
  printf("%.4f %ld\n", acc/1e3/(double)done, done);   /* us_per_call  count */
  return 0;
}

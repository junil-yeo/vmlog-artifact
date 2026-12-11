/*
 * workload_generator — per-vCPU syscall-load generator for VMLog threshold
 * tuning. One worker per busy vCPU, each pinned to its vCPU, hammering a
 * deliberately-failing syscall until the deadline.
 *
 * WHAT FILLS THE RING IS SLOTS, NOT CALLS.  close(-1) carries no argument, so
 * its record is the 1-slot minimum and calls/s == slots/s.  That made the
 * fastest syscall the WEAKEST load, which is why a close(-1) generator
 * under-states the pressure a real workload puts on the pipeline: it reaches
 * about 422k slots/s per vCPU on four vCPUs, where PostMark needs upwards of
 * 792k.  Tuning against it yields a poll interval the workload then overruns.
 *
 * -p LEN switches to unlink() on a non-existent path of LEN bytes.  It always
 * fails ENOENT -- no filesystem side effect -- but VMLog copies the path at
 * syscall entry, so the record costs ceil(LEN/34) body windows on top of the
 * header.  Measured slots/call: p=32 -> 2.6, p=64 -> 7.1, p=254 -> 10.6,
 * p=1024 -> 39.5, p=4096 -> 147.
 *
 * It is not a wash.  The per-record fixed cost (syscall entry, crossing,
 * header) is paid once however many slots follow, so adding payload is nearly
 * free until payload dominates.  Slots/s therefore RISES as the path grows --
 * 874k (p=32) -> 1.59M (p=254) -> 2.09M (p=4096) per the same measurements --
 * and then stops: p=8192 and p=65000 both sit at 2.13M because from there the
 * call rate falls exactly as fast as slots/call rises.  That plateau is the
 * structural ceiling on how hard any caller can push this pipeline, which is
 * what makes it usable as a worst case rather than merely a big number.
 *
 * -c N runs only N vCPUs.  Fewer busy vCPUs is HARDER, not easier: the ingress
 * ring is per-vCPU, so pressure is per-ring, and on an SMT host a vCPU whose
 * sibling is idle gets a full core.  Measured close(-1) per vCPU: 422k at c=4,
 * 648k at c=2, 754k at c=1 -- 1.79x, which is exactly the SMT sibling ratio.
 * The copy thread drains ALL rings every poll (vmlog_flusher.c copy_thread_fn),
 * so idle rings cost it nothing and give the busy ones no relief.
 *
 * ONE fixed, self-tuning behavior — no modes, no flags but duration:
 *   - guest SCHED_FIFO prio 50 (guest-internal; cannot outrank the host
 *     flusher's copy/writer on host CPU).
 *   - SELF-PACED to 2 points under the live guest RT bandwidth cap, read from
 *     /proc/sys/kernel/sched_rt_{runtime,period}_us (fallback 950000/1000000).
 *     Each 2ms quantum is split work+sleep with a per-worker phase stagger, so
 *     cumulative RT runtime never reaches the budget and the kernel's periodic
 *     ~50ms RT throttle NEVER fires. That single synchronized cliff becomes many
 *     even micro-gaps: measured ~17% MORE throughput than an unpaced blast (which
 *     trips the 95% throttle) AND far steadier thresholds. Staying 2 pts under
 *     the cap also keeps guest kernel threads alive (100% FIFO on every vCPU can
 *     hang the guest).
 *
 * Usage: workload_generator [-t SEC] [-c NBUSY] [-p PATHLEN]
 *   -t SEC      run duration in seconds (default 1)
 *   -c NBUSY    busy vCPUs (default: all online)
 *   -p PATHLEN  unlink() a non-existent path of PATHLEN bytes instead of
 *               close(-1); 0 (default) keeps the 1-slot close.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#define FIFO_PRIO   50               /* guest SCHED_FIFO priority (fixed) */
#define RT_MARGIN   0.02             /* self-pace this far under the RT cap */
#define QUANTUM_US  2000             /* pacing control window (2ms → 500 gaps/s) */
/* PATH_MAX is 4096; beyond it unlink fails ENAMETOOLONG before the kernel
 * resolves anything, but VMLog has already copied the string at syscall entry,
 * so the record still grows.  The buffer allows probing that region. */
static char WG_PATH[70000];
static int  WG_PLEN = 0;
struct ctx { int cpu; int nworkers;
             uint64_t deadline_ns; uint64_t quantum_ns; uint64_t work_ns;
             unsigned long long n; long s; pthread_barrier_t *b; };
static uint64_t ns(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000000000ULL+t.tv_nsec;}
static void sleep_ns(uint64_t g){struct timespec ts={(time_t)(g/1000000000ULL),(long)(g%1000000000ULL)};clock_nanosleep(CLOCK_MONOTONIC,0,&ts,NULL);}
static long read_long_file(const char *path,long dflt){
    FILE *f=fopen(path,"r"); long v;
    if(!f) return dflt;
    if(fscanf(f,"%ld",&v)!=1){ v=dflt; }
    fclose(f);
    return v;
}
static void *run(void *a){
    struct ctx *c=a; cpu_set_t s; CPU_ZERO(&s); CPU_SET(c->cpu,&s);
    pthread_setaffinity_np(pthread_self(),sizeof(s),&s);
    { struct sched_param sp; memset(&sp,0,sizeof(sp)); sp.sched_priority=FIFO_PRIO;
      if(pthread_setschedparam(pthread_self(),SCHED_FIFO,&sp)!=0)
          fprintf(stderr,"warn: cpu%d SCHED_FIFO(%d) failed (need root/CAP_SYS_NICE); SCHED_OTHER\n",c->cpu,FIFO_PRIO); }
    pthread_barrier_wait(c->b);
    /* stagger each worker's pacing phase so the micro-gaps don't align across vCPUs */
    uint64_t phase=(uint64_t)c->cpu * c->quantum_ns / (uint64_t)c->nworkers;
    if(phase) sleep_ns(phase);
    uint64_t now=ns(), work_end=now+c->work_ns, quantum_end=now+c->quantum_ns;
    for(;;){
        now=ns();
        if(now>=c->deadline_ns) break;
        if(now>=work_end){
            if(quantum_end>now) sleep_ns(quantum_end-now);  /* idle slice of the quantum */
            now=ns(); work_end=now+c->work_ns; quantum_end=now+c->quantum_ns;
            continue;
        }
        if(WG_PLEN) c->s^=syscall(__NR_unlink,WG_PATH);
        else        c->s^=syscall(__NR_close,-1);
        c->n++;
    }
    return NULL;
}
int main(int argc,char **argv){
    int sec=1,ncpu=(int)sysconf(_SC_NPROCESSORS_ONLN),online=ncpu;
    for(int i=1;i<argc;i++){
        if(i+1<argc&&!strcmp(argv[i],"-t")) sec=atoi(argv[++i]);
        else if(i+1<argc&&!strcmp(argv[i],"-c")) ncpu=atoi(argv[++i]);
        else if(i+1<argc&&!strcmp(argv[i],"-p")) WG_PLEN=atoi(argv[++i]);
    }
    if(ncpu<1) ncpu=1;
    if(online>0&&ncpu>online) ncpu=online;
    if(WG_PLEN>0){
        if(WG_PLEN>(int)sizeof(WG_PATH)-1) WG_PLEN=(int)sizeof(WG_PATH)-1;
        /* components <=250 bytes so every prefix is a legal name; the leading
         * /nx/ cannot exist, so every call fails ENOENT and touches nothing. */
        int i=0; WG_PATH[i++]='/'; WG_PATH[i++]='n'; WG_PATH[i++]='x'; WG_PATH[i++]='/';
        while(i<WG_PLEN-1) WG_PATH[i++] = ((i%250)==0) ? '/' : 'a';
        WG_PATH[WG_PLEN-1]='z'; WG_PATH[WG_PLEN]='\0';
    }
    /* Follow the live RT bandwidth cap; fall back to the kernel default. Pace to
     * RT_MARGIN under it so the kernel throttle never fires. */
    long rt_period=read_long_file("/proc/sys/kernel/sched_rt_period_us",1000000);
    long rt_runtime=read_long_file("/proc/sys/kernel/sched_rt_runtime_us",950000);
    double cap=(rt_runtime>0&&rt_period>0)?(double)rt_runtime/(double)rt_period:0.95;
    double target=cap-RT_MARGIN;
    if(target>0.95) target=0.95;   /* never >95% (100% FIFO on all vCPUs can hang) */
    if(target<0.05) target=0.05;
    uint64_t quantum_ns=(uint64_t)QUANTUM_US*1000ULL;
    uint64_t work_ns=(uint64_t)((double)quantum_ns*target);
    fprintf(stderr,"workload_generator: mode=%s pathlen=%d busy=%d/%d duration=%ds "
                   "SCHED_FIFO(%d) rt=%ld/%ld cap=%.1f%% self_pace=%.1f%% quantum=%dus\n",
            WG_PLEN?"unlink":"close", WG_PLEN, ncpu, online, sec,
            FIFO_PRIO, rt_runtime, rt_period, cap*100.0, target*100.0, QUANTUM_US);
    uint64_t deadline=ns()+(uint64_t)sec*1000000000ULL;
    pthread_t *th=calloc(ncpu,sizeof(*th)); struct ctx *cx=calloc(ncpu,sizeof(*cx));
    pthread_barrier_t b; pthread_barrier_init(&b,NULL,(unsigned)ncpu+1);
    for(int i=0;i<ncpu;i++){cx[i].cpu=i;cx[i].nworkers=ncpu;
        cx[i].deadline_ns=deadline;cx[i].quantum_ns=quantum_ns;cx[i].work_ns=work_ns;cx[i].b=&b;
        pthread_create(&th[i],NULL,run,&cx[i]);}
    /* Capture t0 BEFORE releasing the workers: with SCHED_FIFO workers pinned to
     * every vCPU, main (SCHED_OTHER) is starved right after the barrier, so a t0
     * taken after it would land near t1 and blow up the rate. Workers stop at the
     * shared absolute deadline regardless, so elapsed from here is well-defined. */
    uint64_t t0=ns();
    pthread_barrier_wait(&b);
    for(int i=0;i<ncpu;i++) pthread_join(th[i],NULL);
    uint64_t t1=ns(); unsigned long long tot=0;
    for(int i=0;i<ncpu;i++) tot+=cx[i].n;
    double e=(double)(t1-t0)/1e9;
    if(e < (double)sec) e=(double)sec;   /* robust floor: requested duration */
    printf("total_syscalls         : %llu\nrate_syscalls_per_sec  : %.2f\n",tot,e>0?tot/e:0);
    return 0;
}

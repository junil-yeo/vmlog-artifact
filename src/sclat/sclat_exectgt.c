/* sclat's execve target.  No libc: the first instruction stamps the TSC (the
   same lfence;rdtsc;lfence sequence sclat uses before execve), then write(9,
   &stamp, 8) and exit_group(0) by raw syscalls.  Nothing runs between the end
   of execve and the stamp, and nothing after it is inside the window.
   Build: gcc -O2 -static -nostdlib -fno-stack-protector -fno-pie -no-pie */
void _start(void){
  unsigned lo, hi;
  __asm__ volatile("lfence; rdtsc; lfence" : "=a"(lo), "=d"(hi));
  unsigned long long t = ((unsigned long long)hi << 32) | lo;
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(1L), "D"(9L), "S"(&t), "d"(8L) : "rcx", "r11", "memory");
  __asm__ volatile("syscall" : : "a"(231L), "D"(0L) : "rcx", "r11", "memory");
  for (;;) ;
}

# Guest side

`src/host/load-guest.sh` copies these scripts into the guest's `~/vmlog`, next
to the modules from `prebuilt/guest/`. Run them in the guest, as root except
`run-sclat.sh`. One recorder is armed at a time.

| Script | |
|---|---|
| `load-vmlog.sh [--keep-module]` | Arms VMLog: 99 hooks (86 system calls, 13 kernel functions), the recorder on execute-only memory, the hook sites write-protected. It then unloads `vmlog.ko`, as VMLog is meant to run: the recorder keeps recording from its own copy. `--keep-module` leaves the module loaded. |
| `load-vmloge.sh` | Arms VMLog-E: loads `vmlog_e.ko` and starts the eBPF loader in the background (`/tmp/vmlog_e_loader.log`). |
| `load-vmexit.sh` | Arms VMExit, the performance-comparison dummy: VMLog with VMFUNC replaced by a VM exit (`src/README.md`). |
| `unload.sh` | Disarms whichever is armed. VMLog-E: stops the loader and unloads its module. VMExit: unloads its module. VMLog: loads and unloads `clean_vmlog.ko`, which finds the recorder through ftrace and takes it down, since unloading `vmlog.ko` does not. It ends by checking that no hook is left. |
| `run-sclat.sh [rep N]` | Times `read`, `write`, `close`, `unlink`, `openat`, `sendto`, `connect`, `setuid`, `ptrace`, `kill`, `fork` and `execve`, each in a loop of up to a million calls capped at three seconds, on vCPU 1, N passes (default 1). Prints microseconds per call and saves the table in `~/sclat-results/`. It measures whatever is running and arms nothing itself. |
| `common.sh` | Shared by the others: tells what is armed. VMLog without its module does not show in `lsmod`, but its hooks show in ftrace's `enabled_functions`. |

## Comparing with sclat

`run-sclat.sh` leaves the order to you. For example, a baseline and the three
recorders, three passes each:

```bash
cd ~/vmlog
./run-sclat.sh rep 3                                       # nothing armed
sudo ./load-vmlog.sh  && ./run-sclat.sh rep 3 && sudo ./unload.sh
sudo ./load-vmloge.sh && ./run-sclat.sh rep 3 && sudo ./unload.sh
sudo ./load-vmexit.sh && ./run-sclat.sh rep 3 && sudo ./unload.sh
```

A recorder's cost for a call is its time per call minus the baseline's.
VMLog and VMLog-E records go to the host through the flusher
(`/var/tmp/vmlog/` on the host). VMExit's are discarded by the
host.

// snap: run an embedded checker under ptrace, stop it at its ELF entry point
// (i.e. after ld.so has finished processing its relocation table), hash the
// given memory ranges, then let it run on to get its normal exit status.
//
//   usage: snap <bin> <argv0> <entry_hex> <addr_hex:len_hex> ...
//   stdin : one argv[1] per line, as 16 hex chars (8 bytes)
//   stdout: one line per input: "<status> <fnv1a64 of the ranges>"
//           status = exit code, 1000+sig if killed, 2000+x if the entry
//           point was never reached.
//
// ASLR is disabled in the child so that the snapshot only depends on argv.
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/personality.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAXR 16

int main(int argc, char **argv) {
    if (argc < 5 || argc - 4 > MAXR) {
        fprintf(stderr, "usage: %s bin argv0 entry addr:len...\n", argv[0]);
        return 2;
    }
    const char *bin = argv[1], *argv0 = argv[2];
    unsigned long entry = strtoul(argv[3], 0, 16);
    int nreg = argc - 4;
    unsigned long ra[MAXR], rl[MAXR], maxlen = 0;
    for (int i = 0; i < nreg; i++) {
        char *c = strchr(argv[4 + i], ':');
        if (!c) return 2;
        ra[i] = strtoul(argv[4 + i], 0, 16);
        rl[i] = strtoul(c + 1, 0, 16);
        if (rl[i] > maxlen) maxlen = rl[i];
    }
    unsigned char *buf = malloc(maxlen);
    char line[256];
    char *envp[] = {NULL};

    while (fgets(line, sizeof line, stdin)) {
        char arg[9] = {0};
        for (int i = 0; i < 8; i++) {
            unsigned v;
            if (sscanf(line + 2 * i, "%2x", &v) != 1) return 2;
            arg[i] = (char)v;
        }
        pid_t p = fork();
        if (p == 0) {
            personality(ADDR_NO_RANDOMIZE);
            ptrace(PTRACE_TRACEME, 0, 0, 0);
            char *av[] = {(char *)argv0, arg, NULL};
            execve(bin, av, envp);
            _exit(127);
        }
        int st;
        waitpid(p, &st, 0);  // SIGTRAP after execve
        long orig = ptrace(PTRACE_PEEKTEXT, p, entry, 0);
        ptrace(PTRACE_POKETEXT, p, entry, (orig & ~0xffL) | 0xcc);
        ptrace(PTRACE_CONT, p, 0, 0);
        waitpid(p, &st, 0);
        int reached = WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP;

        uint64_t h = 0xcbf29ce484222325ULL;
        if (reached) {
            for (int i = 0; i < nreg; i++) {
                memset(buf, 0, rl[i]);
                struct iovec l = {buf, rl[i]}, r = {(void *)ra[i], rl[i]};
                process_vm_readv(p, &l, 1, &r, 1, 0);
                for (unsigned long k = 0; k < rl[i]; k++)
                    h = (h ^ buf[k]) * 0x100000001b3ULL;
            }
            struct user_regs_struct regs;
            ptrace(PTRACE_GETREGS, p, 0, &regs);
            regs.rip = entry;
            ptrace(PTRACE_SETREGS, p, 0, &regs);
            ptrace(PTRACE_POKETEXT, p, entry, orig);
            ptrace(PTRACE_CONT, p, 0, 0);
            waitpid(p, &st, 0);
        }
        int code = WIFEXITED(st)     ? WEXITSTATUS(st)
                   : WIFSIGNALED(st) ? 1000 + WTERMSIG(st)
                                     : -1;
        if (!reached) {
            kill(p, SIGKILL);
            waitpid(p, &st, 0);
            code += 2000;
        }
        printf("%d %016llx\n", code, (unsigned long long)h);
        fflush(stdout);
    }
    return 0;
}

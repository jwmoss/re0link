/* ttd.c — tiny static telnetd for Reolink E1 Pro (ARM, -nostdlib).
 * Listens on 0.0.0.0:23, forks per connection, dup2's the socket onto
 * 0/1/2 and execs /bin/sh. No TELNET option negotiation: most clients
 * work; use raw mode if needed.
 */
#define AF_INET     2
#define SOCK_STREAM 1
#define SOL_SOCKET  1
#define SO_REUSEADDR 2

struct sockaddr_in { unsigned short family; unsigned short port; unsigned addr; unsigned char zero[8]; };

static long sys1(long n, long a);
static long sys3(long n, long a, long b, long c);

static long syscall6(long n, long a, long b, long c, long d, long e, long f)
{
    register long r0 __asm__("r0") = a;
    register long r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d;
    register long r4 __asm__("r4") = e;
    register long r5 __asm__("r5") = f;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc 0"
                     : "+r"(r0)
                     : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7)
                     : "memory");
    return r0;
}

#define SYS_SOCKET    281
#define SYS_BIND      282
#define SYS_LISTEN    284
#define SYS_ACCEPT    285
#define SYS_SETSOCKOPT 294
#define SYS_DUP2      63
#define SYS_CLOSE     6
#define SYS_EXIT       1
#define SYS_WAIT4    114
#define SYS_EXECVE    11
#define SYS_FORK       2
#define SYS_SIGNAL     48   /* sigaction arm */

static const char sh[] = "/bin/sh";

void _start(void)
{
    int fd, cfd, one = 1, status;
    struct sockaddr_in sa, ca;
    unsigned cl = 16;

    /* SIGCHLD -> auto-reap (handler 1 = SIG_IGN reaps on Linux) */
    /* no sigaction: children reaped via wait4 WNOHANG */

    fd = (int)syscall6(SYS_SOCKET, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
    if (fd < 0) syscall6(SYS_EXIT, 1, 0, 0, 0, 0, 0);
    syscall6(SYS_SETSOCKOPT, fd, SOL_SOCKET, SO_REUSEADDR, (long)&one, 4, 0);

    sa.family = AF_INET;
    sa.port   = 0x1700;      /* htons(23) */
    sa.addr   = 0;            /* INADDR_ANY */
    if (syscall6(SYS_BIND, fd, (long)&sa, 16, 0, 0, 0) < 0)
        syscall6(SYS_EXIT, 1, 0, 0, 0, 0, 0);
    syscall6(SYS_LISTEN, fd, 5, 0, 0, 0, 0);

    for (;;) {
        cfd = (int)syscall6(SYS_ACCEPT, fd, (long)&ca, (long)&cl, 0, 0, 0);
        if (cfd < 0) continue;
        long pid = syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0);
        if (pid == 0) {
            syscall6(SYS_DUP2, cfd, 0, 0, 0, 0, 0);
            syscall6(SYS_DUP2, cfd, 1, 0, 0, 0, 0);
            syscall6(SYS_DUP2, cfd, 2, 0, 0, 0, 0);
            if (cfd > 2) syscall6(SYS_CLOSE, cfd, 0, 0, 0, 0, 0);
            syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            /* execve("/bin/sh", ["/bin/sh", "-sh", NULL], NULL) */
            {
                static char *argv[3];
                static char *envp[1];
                argv[0] = (char *)sh;
                argv[1] = 0;
                envp[0] = 0;
                syscall6(SYS_EXECVE, (long)sh, (long)argv, (long)envp, 0, 0, 0);
            }
            syscall6(SYS_EXIT, 1, 0, 0, 0, 0, 0);
        }
        if (pid > 0) syscall6(SYS_WAIT4, -1, (long)&status, 1 /*WNOHANG*/, 0, 0, 0);
        syscall6(SYS_CLOSE, cfd, 0, 0, 0, 0, 0);
    }
}

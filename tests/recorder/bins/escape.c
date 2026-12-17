/* escape: library code leaving to program code in ways other than returning to
 * its caller. Each mode prints the addresses the test checks, then does it.
 *   ret      memcpy overwrites its own return address (like FSB on printf's)
 *   qsort    libc calls a program comparator (callback)
 *   atexit   exit() calls a program handler
 *   longjmp  longjmp back into main
 *   signal   raise() delivers a signal to a program handler, inside libc
 *   mprotect mprotect "returns" into shellcode it just made executable
 *   rawfork  syscall(SYS_fork): fork without the fork() wrapper
 *   maps     reads /proc/self/maps (code can see the recorder's permissions)
 *   seccomp  installs a seccomp filter, then keeps calling libc
 *   mprotect_text  the program makes its own code page RWX, then runs it
 */
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

void win(void) { write(1, "WIN\n", 4); _exit(7); }
void *winptr = (void *)win;

/* memcpy(&<its own return slot>, &winptr, sizeof(void*)) */
void smash_ret(void);
void jmp_mprotect(void *page, void *sc);
#ifdef __x86_64__
__asm__(".text\n.intel_syntax noprefix\n"
        ".globl smash_ret\nsmash_ret:\n"
        "  lea rdi, [rsp-8]\n  lea rsi, [rip+winptr]\n  mov edx, 8\n"
        "  call memcpy\n  ud2\n"
        ".globl jmp_mprotect\njmp_mprotect:\n"   /* rdi=page rsi=sc */
        "  push rsi\n  mov esi, 4096\n  mov edx, 5\n  jmp mprotect\n"
        ".att_syntax\n");
static const unsigned char SC[] = {0xb8, 0x3c, 0, 0, 0, 0xbf, 0x2a, 0, 0, 0, 0x0f, 0x05};
#else
__asm__(".text\n.intel_syntax noprefix\n"
        ".globl smash_ret\nsmash_ret:\n"
        "  push 4\n  push offset winptr\n  lea eax, [esp-8]\n  push eax\n"
        "  call memcpy\n  ud2\n"
        ".globl jmp_mprotect\njmp_mprotect:\n"   /* [esp+4]=page [esp+8]=sc */
        "  mov eax, [esp+4]\n  mov ecx, [esp+8]\n  add esp, 4\n"   /* drop our return */
        "  push 5\n  push 4096\n  push eax\n  push ecx\n  jmp mprotect\n"
        ".att_syntax\n");
static const unsigned char SC[] = {0xb8, 1, 0, 0, 0, 0xbb, 0x2a, 0, 0, 0, 0xcd, 0x80};
#endif

int calls;
int cmp(const void *a, const void *b) { calls++; return *(const int *)a - *(const int *)b; }
void handler(void) { write(1, "HANDLER\n", 8); }
jmp_buf jb;
void jumper(int v) { longjmp(jb, v); }
void on_sig(int s) { write(1, "SIG\n", 4); }

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    const char *m = argc > 1 ? argv[1] : "";
    printf("win=%p cmp=%p handler=%p on_sig=%p\n", win, cmp, handler, on_sig);
    if (!strcmp(m, "ret")) {
        smash_ret();
    } else if (!strcmp(m, "qsort")) {
        int a[] = {5, 3, 9, 1, 7};
        qsort(a, 5, sizeof(int), cmp);
        printf("sorted %d %d %d %d %d calls=%d\n", a[0], a[1], a[2], a[3], a[4], calls);
    } else if (!strcmp(m, "atexit")) {
        atexit(handler);
        exit(0);
    } else if (!strcmp(m, "longjmp")) {
        int v = setjmp(jb);
        printf("setjmp=%d\n", v);
        if (v == 0) jumper(5);
        return v;
    } else if (!strcmp(m, "signal")) {
        signal(SIGUSR1, on_sig);
        raise(SIGUSR1);
        puts("after");
    } else if (!strcmp(m, "mprotect")) {
        unsigned char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        memcpy(p, SC, sizeof SC);
        printf("sc=%p\n", p);
        jmp_mprotect(p, p);
    } else if (!strcmp(m, "rawfork")) {
        long p = syscall(SYS_fork);
        if (p == 0) { write(1, "child\n", 6); _exit(3); }
        int st; waitpid(p, &st, 0);
        printf("parent: child exit %d\n", WEXITSTATUS(st));
    } else if (!strcmp(m, "maps")) {
        FILE *f = fopen("/proc/self/maps", "r");
        char line[512];
        while (fgets(line, sizeof line, f))
            if (strstr(line, "r-xp") && strstr(line, argv[0] + (strrchr(argv[0], '/') ? strrchr(argv[0], '/') - argv[0] + 1 : 0)))
                printf("text %s", line);
        fclose(f);
    } else if (!strcmp(m, "mprotect_text")) {
        /* make the program's own code writable+executable from inside libc,
           then patch win's first byte and run it */
        unsigned long pg = (unsigned long)win & ~0xfffUL;
        int r = mprotect((void *)pg, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC);
        printf("mprotect=%d\n", r);
        win();
    } else if (!strcmp(m, "seccomp")) {
        struct sock_filter f[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
        struct sock_fprog prog = {1, f};
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
        int a[] = {2, 1};
        qsort(a, 2, sizeof(int), cmp);
        printf("after seccomp %d %d\n", a[0], a[1]);
    }
    return 0;
}

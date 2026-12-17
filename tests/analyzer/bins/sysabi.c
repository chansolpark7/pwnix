/* recorder: a 32-bit syscall (int 0x80) made by a 64-bit process, and fd table changes made
   through libc (dup / dup2 / close run inside library code) */
#include <unistd.h>
static const char msg[] = "hi\n";
int main(void) {
#ifdef __x86_64__
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(4), "b"(1), "c"(msg), "d"(3) : "memory");
#else
    write(1, msg, 3);
#endif
    int fd = dup(1);
    dup2(fd, 5);
    close(5);
    close(fd);
    return 0;
}

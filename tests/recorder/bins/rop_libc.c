/* ret2libc / ROP through libc gadgets: leaks puts, then a big overflow.
 * Prints the distance from buf to the saved return address (vuln is a plain
 * frame; i386 main realigns its stack, so the overflow is not in main). */
#include <stdio.h>
#include <unistd.h>
__attribute__((noinline)) void vuln(void) {
    char buf[32];
    char *fp = __builtin_frame_address(0);
    printf("puts=%p ret_off=%d\n", (void *)puts, (int)(fp - buf) + (int)sizeof(void *));
    read(0, buf, 512);
}
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    vuln();
    return 0;
}

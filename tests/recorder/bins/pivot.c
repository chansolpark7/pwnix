/* midterm pattern: overwrite ONLY the saved frame pointer, then two
 * `leave; ret` sequences move the stack pointer into our buffer. */
#include <stdio.h>
#include <unistd.h>
void win(void) { write(1, "WIN\n", 4); _exit(0); }
__attribute__((noinline)) void vuln(void) {
    char buf[64];
    char *fp = __builtin_frame_address(0);         /* where the saved ebp/rbp lives */
    int n = (int)(fp - buf);
    printf("buf=%p len=%d\n", (void *)buf, n);
    read(0, buf, n + sizeof(void *));               /* reaches saved ebp/rbp, not ret */
}
/* a plain `leave; ret` frame between main and vuln (i386 main realigns the stack) */
__attribute__((noinline)) void outer(void) { volatile char pad[16]; pad[0] = 0; vuln(); }   /* locals -> `leave` */
int main(void) { setvbuf(stdout, 0, _IONBF, 0); outer(); return 0; }

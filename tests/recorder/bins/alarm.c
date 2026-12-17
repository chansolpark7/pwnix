/* alarm(1) then a long user-code loop: recording (~3k insn/s) is slower than 1s */
#include <stdio.h>
#include <unistd.h>
int main(void) {
    volatile unsigned long acc = 0;
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(1);
    for (int i = 0; i < 3000; i++) acc += i * 7;
    printf("done %lu\n", acc);
    return 0;
}

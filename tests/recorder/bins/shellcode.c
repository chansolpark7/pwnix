/* executable stack: jumps to bytes we send */
#include <stdio.h>
#include <unistd.h>
int main(void) {
    char code[256];
    setvbuf(stdout, 0, _IONBF, 0);
    puts("send code");
    read(0, code, sizeof code);
    ((void (*)(void))code)();
    return 0;
}

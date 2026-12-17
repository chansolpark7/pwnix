/* prints where the kernel put argv/env strings: compared between a plain run
 * and a recorded run to prove the launch layout is identical */
#include <stdio.h>
#include <string.h>
extern char **environ;
int main(int argc, char **argv) {
    printf("argc=%d", argc);
    for (int i = 0; i < argc; i++) printf(" a%d=%p:%zu", i, (void *)argv[i], strlen(argv[i]));
    printf(" env0=%p sp~%p\n", environ[0] ? (void *)environ[0] : 0, (void *)&argc);
    return 0;
}

/* format string: printf(user) with a %n target in .bss */
#include <stdio.h>
int target = 0;
int main(void) {
    char buf[128];
    setvbuf(stdout, 0, _IONBF, 0);
    printf("target=%p\n", (void *)&target);
    fgets(buf, sizeof buf, stdin);
    printf(buf);
    printf("\ntarget=%d\n", target);
    return 0;
}

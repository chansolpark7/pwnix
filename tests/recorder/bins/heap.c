/* malloc/free sequence with a use-after-free write */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    char *a = malloc(0x28), *b = malloc(0x28);
    free(a); free(b);
    read(0, b, 8);                 /* UAF: overwrite tcache next of b */
    char *c = malloc(0x28), *d = malloc(0x28);
    printf("a=%p b=%p c=%p d=%p\n", a, b, c, d);
    return 0;
}

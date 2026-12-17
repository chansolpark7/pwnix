/* chunks in every kind of bin: tcache, fastbin (tcache full), unsorted, small (after a sort) */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(void) {
    void *t[9], *big, *guard, *big2, *g2;
    setvbuf(stdout, 0, _IONBF, 0);
    for (int k = 0; k < 9; k++) t[k] = malloc(0x18);
    big = malloc(0x500); guard = malloc(0x18);
    big2 = malloc(0x200); g2 = malloc(0x18);
    for (int k = 0; k < 9; k++) free(t[k]);        /* 7 -> tcache, 2 -> fastbin */
    free(big);                                      /* -> unsorted */
    write(1, "A\n", 2);                             /* marker: unsorted state */
    void *x = malloc(0x600);                        /* sorts big into a large bin */
    for (int k = 0; k < 7; k++) t[k] = malloc(0x208);
    for (int k = 0; k < 7; k++) free(t[k]);         /* fill tcache for 0x210 */
    free(big2);                                     /* -> unsorted */
    void *y = malloc(0x700);                        /* sorts big2 into a small bin */
    write(1, "B\n", 2);
    printf("%p %p %p %p\n", guard, g2, x, y);
    return 0;
}

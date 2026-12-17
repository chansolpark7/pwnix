/* value flow: stdin bytes -> read buffer -> strcpy copy -> register -> global; and a computed value */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
long g;
long g2;
__attribute__((noinline)) long compute(long x) { return x * 3 + 1; }
int main(void) {
    char in[32] = {0};
    char copy[32];
    long v;
    setvbuf(stdout, 0, _IONBF, 0);
    read(0, in, 16);
    strcpy(copy, in);
    long *p = (long *)(copy + 8);
    v = *p;
    g = v;
    g2 = compute(v);
    printf("%lx %lx\n", g, g2);
    return 0;
}

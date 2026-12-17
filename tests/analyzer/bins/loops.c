/* source-line picking: a loop whose body is on its own lines, a function called twice, a loop
   written on one line (one long run of that line) */
#include <stdio.h>
__attribute__((noinline)) int sq(int x) {
    int r = x * x;
    return r;
}
int main(void) {
    int acc = 0;
    for (int k = 0; k < 4; k++) {
        acc += k;
    }
    acc += sq(3);
    acc += sq(5);
    for (int j = 0; j < 3000; j++) acc ^= j;
    printf("%d\n", acc);
    return 0;
}

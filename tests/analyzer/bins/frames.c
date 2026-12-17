/* stack frames with locals and a canary; a loop for speed checks */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
struct pair { long a; int b; char name[12]; };
/* debug-info types: bit-fields, an anonymous union, a typedef'd struct, an enum */
enum mode { M_OFF, M_ON = 3 };
typedef struct { short lo; short hi; } span_t;
struct rec { unsigned char tag : 3, live : 1; signed char delta : 4;
             union { int i; char c[4]; }; span_t spans[2]; enum mode mode; struct pair *self; };
struct rec g_rec = { 5, 1, -3, { 0x41424344 }, { { 1, 2 }, { 3, -4 } }, M_ON, 0 };
__attribute__((noinline)) int leaf(int k) { volatile int x = k * 2; return x + 1; }
__attribute__((noinline)) int mid(const char *s) {
    char buf[40];
    struct pair p;
    p.a = 0x1122334455667788; p.b = 7;
    strcpy(p.name, "pairname");
    strncpy(buf, s, sizeof buf - 1);
    buf[sizeof buf - 1] = 0;
    return leaf((int)strlen(buf)) + p.b;
}
int main(int argc, char **argv) {
    char line[64] = {0};
    long acc = 0;
    setvbuf(stdout, 0, _IONBF, 0);
    if (fgets(line, sizeof line, stdin) == NULL) return 1;
    int loops = argc > 1 ? 20000 : 10;
    for (int k = 0; k < loops; k++) acc += k ^ (acc >> 3);
    printf("%d %ld\n", mid(line), acc);
    return 0;
}

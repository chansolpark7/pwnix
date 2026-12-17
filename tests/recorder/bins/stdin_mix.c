/* scanf leaves '\n' in the stdin buffer; the following fgets consumes it */
#include <stdio.h>
int main(void) {
    int n = 0; char name[32] = {0};
    setvbuf(stdout, 0, _IONBF, 0);
    printf("number? "); scanf("%d", &n);
    printf("name? "); fgets(name, sizeof name, stdin);
    printf("n=%d name=[%s]\n", n, name);
    return 0;
}

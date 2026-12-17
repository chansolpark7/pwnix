/* fork: the child is not traced, the parent is */
#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    pid_t p = fork();
    if (p == 0) { puts("child"); _exit(3); }
    int st; waitpid(p, &st, 0);
    printf("parent: child exit %d\n", WEXITSTATUS(st));
    return 0;
}

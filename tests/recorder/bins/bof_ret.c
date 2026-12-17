/* stack overflow over the saved return address: gets() into a small buffer */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
void win(void) { write(1, "WIN\n", 4); _exit(0); }
void vuln(void) { char buf[24]; gets(buf); printf("got %s\n", buf); }
int main(void) { setvbuf(stdout, 0, _IONBF, 0); vuln(); puts("normal return"); return 0; }

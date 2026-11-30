#include <stdlib.h>
#include <stdio.h>
void f(void) {
    char *buf = malloc(16);
    free(buf);
    printf("%s\n", buf);
}
int main(void) { f(); return 0; }
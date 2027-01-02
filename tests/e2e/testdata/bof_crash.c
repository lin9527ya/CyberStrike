/* Deliberate null-write COFF fixture for in-process VEH crash containment tests. */
long long go(void *args, int len) {
    (void)args;
    volatile int *p = 0;
    *p = 1;
    return (long long)len;
}

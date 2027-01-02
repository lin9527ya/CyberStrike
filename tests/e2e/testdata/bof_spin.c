/* Long-running pure-code COFF fixture used to exercise async BOF stop/timeout paths. */
long long go(void *args, int len) {
    (void)args;
    for (;;) {
        __asm__ __volatile__("pause");
    }
    return (long long)len + 99;
}

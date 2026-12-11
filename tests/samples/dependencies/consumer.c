#if defined(_WIN32)
__declspec(dllimport)
#endif
int studio_increment(int value);

#if defined(_WIN32)
__declspec(dllimport) int studio_ordinal(int value);
#endif

int studio_entry(void) {
#if defined(_WIN32)
    return studio_increment(41) + studio_ordinal(18);
#else
    return studio_increment(41);
#endif
}

#include <string.h>
/* Userspace shim. */
static inline void memzero_explicit(void *p, size_t len) { memset(p, 0, len); }

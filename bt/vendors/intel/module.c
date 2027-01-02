#include <mach/kmod.h>
extern kmod_start_func_t _start;
extern kmod_stop_func_t _stop;

// WhateverBTIntel combines an IOKit firmware loader and a Lilu plugin for Tahoe system patches.
// Lilu registers first; each component manages its own lifetime.
extern kern_return_t WhateverBTPatcher_kern_start(kmod_info_t *, void *);
extern kern_return_t WhateverBTPatcher_kern_stop(kmod_info_t *, void *);
kmod_start_func_t *_realmain = WhateverBTPatcher_kern_start;
kmod_stop_func_t *_antimain = WhateverBTPatcher_kern_stop;
int _kext_apple_cc = __APPLE_CC__;
KMOD_EXPLICIT_DECL(org.whateverbt.intel, "1.0.0", _start, _stop)

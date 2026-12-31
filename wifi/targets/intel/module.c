// Use system-required numeric module fields. Identify test builds by input hash and Mach-O UUID.
#include <mach/kmod.h>
extern kmod_start_func_t _start;
extern kmod_stop_func_t _stop;
kmod_start_func_t *_realmain = 0;
kmod_stop_func_t *_antimain = 0;
int _kext_apple_cc = __APPLE_CC__;
KMOD_EXPLICIT_DECL(org.whateverair.intel, "1.0.0", _start, _stop)

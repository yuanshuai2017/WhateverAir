// Lilu and Darwin entry point for the Intel BE200 WhateverBT patcher.
// Host-testable headers and bridge.hpp handle page-scoped matching, APFS clean-page preservation,
// revalidation restore/reapply, and conflict detection.
#define LILU_CUSTOM_IOKIT_INIT

#include <Headers/kern_api.hpp>
#include <Headers/kern_util.hpp>
#include <Headers/plugin_start.hpp>

#include "bridge.hpp"

class EXPORT WhateverBTPatcher : public IOService {
    OSDeclareDefaultStructors(WhateverBTPatcher)
public:
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    bool serializeProperties(OSSerialize *s) const override;
};

#define super IOService
OSDefineMetaClassAndStructors(WhateverBTPatcher, IOService)

bool ADDPR(startSuccess) = false;
uint32_t ADDPR(debugPrintDelay) = 0;
bool ADDPR(debugEnabled) = false;

namespace {

bt::patch::Bridge gBridge{};
mach_vm_address_t gOldCsValidatePage = 0;

void onCsValidatePage(vnode_t vp, memory_object_t pager, memory_object_offset_t pageOffset,
                      const void *data, int *validatedP, int *taintedP, int *nxP) {
    auto orig = FunctionCast(onCsValidatePage, gOldCsValidatePage);
    gBridge.handleValidatePage(orig, vp, pager, pageOffset, data, validatedP, taintedP, nxP);
}

void onPatcherLoad(void *, KernelPatcher &patcher) {
    KernelPatcher::RouteRequest req("_cs_validate_page", onCsValidatePage, gOldCsValidatePage);
    gBridge.setCsRouted(gBridge.routeSafe(patcher, KernelPatcher::KernelID, req));
}

void startPatcher() {
    if (!gBridge.init()) {
        ADDPR(startSuccess) = false;
        IOLog("WhateverBTIntel: patcher init failed\n");
        return;
    }
    lilu.onPatcherLoadForce(onPatcherLoad, nullptr);
#ifdef WBT_DEBUG
    IOLog("WhateverBTIntel: patcher armed\n");
#endif
}

const char *kDisableArgs[] = {"-wbtoff"};

}  // namespace

PluginConfiguration ADDPR(config){
    xStringify(PRODUCT_NAME),
    parseModuleVersion(xStringify(MODULE_VERSION)),
    LiluAPI::AllowNormal | LiluAPI::AllowInstallerRecovery | LiluAPI::AllowSafeMode,
    kDisableArgs,
    arrsize(kDisableArgs),
    nullptr, 0,
    nullptr, 0,
    KernelVersion::Tahoe,
    KernelVersion::Tahoe,
    startPatcher
};

IOService *WhateverBTPatcher::probe(IOService *provider, SInt32 *score) {
    auto *service = super::probe(provider, score);
    return ADDPR(startSuccess) ? service : nullptr;
}

bool WhateverBTPatcher::start(IOService *provider) {
    if (!super::start(provider)) return false;
    return ADDPR(startSuccess);
}

void WhateverBTPatcher::stop(IOService *provider) {
    super::stop(provider);
}

bool WhateverBTPatcher::serializeProperties(OSSerialize *s) const {
    OSDictionary *dict = dictionaryWithProperties();
    if (!dict) return super::serializeProperties(s);
    const auto snap = gBridge.snapshot();
    auto setBool = [&](const char *k, bool v) {
        dict->setObject(k, v ? kOSBooleanTrue : kOSBooleanFalse);
    };
    auto setU32 = [&](const char *k, uint32_t v) {
        if (auto *num = OSNumber::withNumber(v, 32)) {
            dict->setObject(k, num);
            num->release();
        }
    };
    setBool("PatchEnabled", snap.enabled);
    setBool("CsRouted", snap.csRouted);
    setU32("RouteConflicts", snap.routeConflicts);
    setU32("PatchExpectedMask", snap.expectedMask);
    setU32("PatchAppliedMask", snap.appliedMask);
    setU32("PatchedPages", snap.patchedPages);
    setU32("PageRevalidations", snap.pageRevalidations);
    setU32("PageOverflows", snap.pageOverflows);
    const bool ok = dict->serialize(s);
    dict->release();
    return ok;
}

extern "C" kern_return_t ADDPR(kern_start)(kmod_info_t *, void *) {
    auto error = lilu.requestAccess();
    if (error == LiluAPI::Error::NoError) {
        error = lilu.shouldLoad(ADDPR(config).product, ADDPR(config).version, ADDPR(config).runmode,
                                ADDPR(config).disableArg, ADDPR(config).disableArgNum,
                                ADDPR(config).debugArg, ADDPR(config).debugArgNum,
                                ADDPR(config).betaArg, ADDPR(config).betaArgNum,
                                ADDPR(config).minKernel, ADDPR(config).maxKernel,
                                ADDPR(debugEnabled));
        if (error == LiluAPI::Error::NoError) {
            ADDPR(startSuccess) = true;
            ADDPR(config).pluginStart();
        }
        lilu.releaseAccess();
    }
    return KERN_SUCCESS;
}

extern "C" kern_return_t ADDPR(kern_stop)(kmod_info_t *, void *) {
    if (ADDPR(startSuccess)) return KERN_FAILURE;
    gBridge.release();
    return KERN_SUCCESS;
}

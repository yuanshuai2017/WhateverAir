#pragma once
#include <IOKit/IOLib.h>
#include <mach/vm_param.h>
#include <sys/vnode.h>
#include <string.h>

#include "be200_tahoe.hpp"
#include "bt/common/patch/page_store.hpp"

// Host-testable kernel adapter for Intel BE200 Tahoe userspace binary patching.
namespace bt::patch {

struct StatusSnapshot {
    bool enabled{};
    bool csRouted{};
    uint32_t routeConflicts{};
    uint32_t expectedMask{};
    uint32_t appliedMask{};
    uint32_t patchedPages{};
    uint32_t pageRevalidations{};
    uint32_t pageOverflows{};
};

inline Binary classifyPath(const char *path) {
    if (!path || strncmp(path, "/usr/sbin/", 10) != 0) return Binary::None;
    const char *base = path + 10;
    if (strcmp(base, "BlueTool") == 0) return Binary::BlueTool;
    if (strcmp(base, "bluetoothd") == 0) return Binary::Bluetoothd;
    return Binary::None;
}

inline bool safePrologue(const uint8_t *code) {
    // Skip entries already redirected by another patcher (e.g. BlueToolFixup) with an E9 jump.
    return code != nullptr && code[0] != 0xe9u;
}

struct Bridge {
    IOLock *csLock{};
    IOLock *stateLock{};

    bool enabled{};
    bool csRouted{};
    uint32_t routeConflicts{};

    PageStore<16, PAGE_SIZE> pages{};

    template<class Patcher, class Request>
    bool routeSafe(Patcher &patcher, size_t index, Request &request) {
        const mach_vm_address_t addr = patcher.solveSymbol(index, request.symbol);
        if (!addr) {
            IOLog("WhateverBTIntel: failed to resolve %s err=%d\n",
                  request.symbol, static_cast<int>(patcher.getError()));
            patcher.clearError();
            return false;
        }
        if (!safePrologue(reinterpret_cast<const uint8_t *>(addr))) {
            if (stateLock) {
                IOLockLock(stateLock);
                ++routeConflicts;
                IOLockUnlock(stateLock);
            } else {
                ++routeConflicts;
            }
            IOLog("WhateverBTIntel: conflict on %s (E9 jump), skipping route\n", request.symbol);
            return false;
        }
        if (!patcher.routeMultipleLong(index, &request, 1, 0, 0) ||
            patcher.getError() != Patcher::Error::NoError) {
            IOLog("WhateverBTIntel: failed to route %s err=%d\n",
                  request.symbol, static_cast<int>(patcher.getError()));
            patcher.clearError();
            return false;
        }
        return true;
    }

    bool init() {
        pages.reset();
        csRouted = false;
        routeConflicts = 0;
        if (!csLock) csLock = IOLockAlloc();
        if (!stateLock) stateLock = IOLockAlloc();
        enabled = (csLock != nullptr && stateLock != nullptr);
        if (!enabled) release();
        return enabled;
    }

    void release() {
        enabled = false;
        if (csLock) {
            IOLockFree(csLock);
            csLock = nullptr;
        }
        if (stateLock) {
            IOLockFree(stateLock);
            stateLock = nullptr;
        }
    }

    void setCsRouted(bool v) {
        if (stateLock) {
            IOLockLock(stateLock);
            csRouted = v;
            IOLockUnlock(stateLock);
        } else {
            csRouted = v;
        }
    }

    template<class OrigFn>
    void handleValidatePage(OrigFn origValidate,
                            vnode_t vp, memory_object_t pager,
                            memory_object_offset_t pageOffset, const void *data,
                            int *validatedP, int *taintedP, int *nxP) {
        Binary target = Binary::None;
        if (vp && data) {
            // Match only "/usr/sbin/BlueTool" and "/usr/sbin/bluetoothd". Skip longer paths on ENOSPC
            // to avoid allocating a 1024-byte PATH_MAX buffer on the 16 KB kernel stack.
            char path[128];
            int pathLen = static_cast<int>(sizeof(path));
            if (vn_getpath(vp, path, &pathLen) == 0)
                target = classifyPath(path);
        }
        if (target == Binary::None || !csLock) {
            origValidate(vp, pager, pageOffset, data, validatedP, taintedP, nxP);
            return;
        }

        auto *page = static_cast<uint8_t *>(const_cast<void *>(data));
        const typename PageStore<16, PAGE_SIZE>::Key key{
            reinterpret_cast<uintptr_t>(vp),
            static_cast<uint32_t>(vnode_vid(vp)),
            static_cast<uint64_t>(pageOffset)
        };

        IOLockLock(csLock);
        auto *existing = pages.beforeValidate(key, page);
        origValidate(vp, pager, pageOffset, data, validatedP, taintedP, nxP);
        const bool valid = validatedP && *validatedP && !(taintedP && *taintedP);
        const uint32_t newlyHit = pages.afterValidate(
            key, existing, page, valid,
            be200::kTahoeRules, be200::kTahoeRuleCount, target);
        IOLockUnlock(csLock);

#ifdef WBT_DEBUG
        if (newlyHit != 0)
            IOLog("WhateverBTIntel: patched target=%u mask=0x%x\n", unsigned(target), newlyHit);
#else
        (void)newlyHit;
#endif
    }

    StatusSnapshot snapshot() {
        StatusSnapshot s{};
        s.enabled = enabled;
        s.expectedMask = expectedMask(be200::kTahoeRules, be200::kTahoeRuleCount);
        if (csLock) {
            IOLockLock(csLock);
            const auto ps = pages.stats();
            s.appliedMask = ps.appliedMask;
            s.patchedPages = ps.patchedPages;
            s.pageRevalidations = ps.revalidations;
            s.pageOverflows = ps.overflows;
            IOLockUnlock(csLock);
        }
        if (stateLock) {
            IOLockLock(stateLock);
            s.csRouted = csRouted;
            s.routeConflicts = routeConflicts;
            IOLockUnlock(stateLock);
        }
        return s;
    }
};

}  // namespace bt::patch

// Run bt/vendors/intel/patch/bridge.hpp against a minimal mock SDK to verify locking,
// read-only clean pages, revalidation, 0xE9 route conflicts, and resource cleanup.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/mman.h>

using mach_vm_address_t = uintptr_t;
using memory_object_t = void *;
using memory_object_offset_t = uint64_t;
#ifndef PAGE_SIZE
#define PAGE_SIZE 4096
#endif

struct IOLock {
    bool held{};
    bool alive{true};
};
static int gLiveLocks = 0;
static IOLock *IOLockAlloc() { ++gLiveLocks; return new IOLock{}; }
static void IOLockLock(IOLock *l) { assert(l && l->alive && !l->held); l->held = true; }
static void IOLockUnlock(IOLock *l) { assert(l && l->alive && l->held); l->held = false; }
static void IOLockFree(IOLock *l) { assert(l && l->alive && !l->held); l->alive = false; delete l; --gLiveLocks; }
#define IOLog(...) ((void)0)

struct FakeVnode {
    std::string path;
    uint32_t vid{1};
};
using vnode_t = FakeVnode *;
static int vn_getpath(vnode_t vp, char *buf, int *len) {
    if (!vp || vp->path.size() + 1 > static_cast<size_t>(*len)) return -1;
    memcpy(buf, vp->path.c_str(), vp->path.size() + 1);
    *len = static_cast<int>(vp->path.size() + 1);
    return 0;
}
static uint32_t vnode_vid(vnode_t vp) { return vp->vid; }

#include "bt/vendors/intel/patch/bridge.hpp"

struct FakePatcher {
    enum class Error { NoError = 0, Failed = 1 };
    struct Request { const char *symbol; };
    Error err{Error::NoError};
    mach_vm_address_t addr{};
    bool failRoute{};
    unsigned routedCount{};
    unsigned clearedCount{};

    mach_vm_address_t solveSymbol(size_t, const char *) {
        if (!addr) err = Error::Failed;
        return addr;
    }
    bool routeMultipleLong(size_t, Request *, size_t, mach_vm_address_t, size_t) {
        if (failRoute) { err = Error::Failed; return false; }
        ++routedCount;
        return true;
    }
    Error getError() const { return err; }
    void clearError() { err = Error::NoError; ++clearedCount; }
};

int main() {
    bt::patch::Bridge bridge;
    assert(bridge.init());
    assert(gLiveLocks == 2);
    assert(bridge.snapshot().enabled && !bridge.snapshot().csRouted);
    assert(bridge.snapshot().expectedMask == 0xfffu);

    // 1. Detect 0xE9 jump conflicts (e.g. BlueToolFixup loaded alongside) and handle routing errors.
    {
        FakePatcher fp;
        FakePatcher::Request req{"_cs_validate_page"};
        uint8_t e9Code[8] = {0xe9, 0x11, 0x22, 0x33, 0x44};
        fp.addr = reinterpret_cast<mach_vm_address_t>(e9Code);
        assert(!bridge.routeSafe(fp, 0, req));
        assert(bridge.snapshot().routeConflicts == 1 && fp.routedCount == 0);

        fp.addr = 0;
        assert(!bridge.routeSafe(fp, 0, req));
        assert(fp.clearedCount == 1);

        uint8_t okCode[8] = {0x55, 0x48, 0x89, 0xe5};
        fp.addr = reinterpret_cast<mach_vm_address_t>(okCode);
        fp.failRoute = true;
        assert(!bridge.routeSafe(fp, 0, req));
        assert(fp.clearedCount == 2);

        fp.failRoute = false;
        assert(bridge.routeSafe(fp, 0, req));
        assert(fp.routedCount == 1);
        bridge.setCsRouted(true);
        assert(bridge.snapshot().csRouted);
    }

    // 2. handleValidatePage skips locking on unrelated paths, leaves clean APFS pages read-only,
    //    applies matching Intel BT rules, and restores/reapplies on revalidation.
    {
        void *mem = mmap(nullptr, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        assert(mem != MAP_FAILED);
        auto *page = static_cast<uint8_t *>(mem);
        memset(page, 0x90, PAGE_SIZE);
        assert(mprotect(page, PAGE_SIZE, PROT_READ) == 0);

        FakeVnode other{"/usr/sbin/syslogd", 1};
        int val = 0, taint = 0, nx = 0;
        bool origCalled = false;
        bridge.handleValidatePage([&](vnode_t, memory_object_t, memory_object_offset_t,
                                      const void *, int *v, int *, int *) {
            assert(!bridge.csLock->held);
            origCalled = true;
            *v = 1;
        }, &other, nullptr, 0, page, &val, &taint, &nx);
        assert(origCalled && val == 1);

        // Long path (>128 bytes) gracefully skips via ENOSPC without stack overflow or locking.
        FakeVnode longPath{std::string("/usr/sbin/") + std::string(200, 'a'), 1};
        origCalled = false;
        bridge.handleValidatePage([&](vnode_t, memory_object_t, memory_object_offset_t,
                                      const void *, int *v, int *, int *) {
            assert(!bridge.csLock->held);
            origCalled = true;
            *v = 1;
        }, &longPath, nullptr, 0, page, &val, &taint, &nx);
        assert(origCalled);

        // Clean bluetoothd page remains untouched (PROT_READ catches any stray write).
        FakeVnode btd{"/usr/sbin/bluetoothd", 7};
        bridge.handleValidatePage([&](vnode_t, memory_object_t, memory_object_offset_t,
                                      const void *, int *v, int *, int *) {
            assert(bridge.csLock->held);
            *v = 1;
        }, &btd, nullptr, 0, page, &val, &taint, &nx);
        assert(!bridge.csLock->held && bridge.snapshot().patchedPages == 0);

        // Matching bluetoothd page is patched on valid signature and restored before revalidation.
        assert(mprotect(page, PAGE_SIZE, PROT_READ | PROT_WRITE) == 0);
        const auto &rule = bt::patch::be200::kTahoeRules[1];
        memcpy(page + 0x100, rule.find, rule.length);
        uint8_t origCopy[PAGE_SIZE];
        memcpy(origCopy, page, PAGE_SIZE);
        bridge.handleValidatePage([&](vnode_t, memory_object_t, memory_object_offset_t,
                                      const void *d, int *v, int *t, int *) {
            assert(bridge.csLock->held);
            assert(memcmp(d, origCopy, PAGE_SIZE) == 0);
            *v = 1; *t = 0;
        }, &btd, nullptr, 4096, page, &val, &taint, &nx);
        assert(!bridge.csLock->held);
        assert(page[0x100 + 14] == 0xeb);
        assert(bridge.snapshot().appliedMask == (1u << rule.bit));
        assert(bridge.snapshot().patchedPages == 1);

        // Revalidation sees original bytes and reapplies patch.
        bridge.handleValidatePage([&](vnode_t, memory_object_t, memory_object_offset_t,
                                      const void *d, int *v, int *t, int *) {
            assert(bridge.csLock->held);
            assert(memcmp(d, origCopy, PAGE_SIZE) == 0);
            *v = 1; *t = 0;
        }, &btd, nullptr, 4096, page, &val, &taint, &nx);
        assert(page[0x100 + 14] == 0xeb && bridge.snapshot().pageRevalidations == 1);

        // Matching BlueTool page applies rule 0.
        FakeVnode btTool{"/usr/sbin/BlueTool", 3};
        const auto &btRule = bt::patch::be200::kTahoeRules[0];
        memset(page, 0x00, PAGE_SIZE);
        memcpy(page + 0x258, btRule.find, btRule.length);
        bridge.handleValidatePage([&](vnode_t, memory_object_t, memory_object_offset_t,
                                      const void *, int *v, int *t, int *) {
            assert(bridge.csLock->held);
            *v = 1; *t = 0;
        }, &btTool, nullptr, 52 * 4096, page, &val, &taint, &nx);
        assert(memcmp(page + 0x258, "/System/Library/CoreServices/boot.efi", 37) == 0);
        assert(bridge.snapshot().appliedMask == ((1u << rule.bit) | (1u << btRule.bit)));
        assert(bridge.snapshot().patchedPages == 2);

        munmap(mem, PAGE_SIZE);
    }

    bridge.release();
    assert(gLiveLocks == 0 && !bridge.snapshot().enabled);
    puts("Intel BT patcher bridge passed conflict, lock isolation, read-only page, revalidation, and cleanup checks");
    return 0;
}

// Independent simulated Intel BE200 PCIe card validating Context Info v2 boot, CSR ordering,
// DMA integrity, Alive decoding, failure modes, and leak-free teardown.
#include "vendors/intel/bz/boot.hpp"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

using namespace wa::intel::bz;

namespace {

class SimDma final : public DmaAllocator {
    struct Slot {
        uint8_t *buf;
        uint64_t io;
        uint32_t size;
        bool live;
    };
    std::vector<Slot> slots;
    uint64_t nextIo = 0x20000000ULL;

public:
    unsigned failAfter = 0; // 0 = never fail
    unsigned allocCount = 0;

    ~SimDma() {
        for (auto &s : slots) ::free(s.buf);
    }

    DmaBlock allocate(uint32_t bytes, uint32_t align) override {
        ++allocCount;
        if (failAfter && allocCount >= failAfter) return {};
        if (!bytes) return {};
        const uint32_t a = align < 4096 ? 4096 : align;
        const uint64_t io = (nextIo + a - 1) & ~uint64_t(a - 1);
        auto *buf = static_cast<uint8_t *>(calloc(1, bytes));
        assert(buf != nullptr);
        nextIo = io + bytes + 4096;
        slots.push_back({buf, io, bytes, true});
        return {buf, io, bytes};
    }

    void free(DmaBlock &block) override {
        if (!block) return;
        for (auto &s : slots) {
            if (s.io == block.io && s.buf == block.cpu) {
                assert(s.live && "double free");
                s.live = false;
                block = {};
                return;
            }
        }
        assert(false && "free of unknown block");
    }

    unsigned liveCount() const {
        unsigned n = 0;
        for (const auto &s : slots) if (s.live) ++n;
        return n;
    }

    const uint8_t *lookup(uint64_t io, uint32_t minSize) const {
        for (const auto &s : slots) {
            if (s.live && s.io == io && s.size >= minSize) return s.buf;
        }
        return nullptr;
    }
};

class SimBe200Pci final : public wa::Pci {
    uint32_t regs[0x1000]{};
    bool isOpen = false;
    bool isMapped = false;
    uint16_t cmdReg = 0;

public:
    uint32_t devId = pci_id::be200Combined;
    uint32_t hwRevVal = (uint32_t(csr::macTypeGl) << 4) | 0x2u; // GL C0
    uint32_t hwRfIdVal = (uint32_t(csr::rfTypeFm) << 12) | 0x2u; // FM C0
    bool hwRfKill = false;
    bool denyOwnership = false;
    bool denyActivate = false;
    bool swResetSeen = false;
    bool preKickSwResetSeen = false;
    bool busMasterDisableReqSeen = false;
    bool busMasterDisableBeforeSwReset = false;
    bool kickSeen = false;
    bool scratchBeforeRomStart = false;
    bool romStartSeen = false;
    bool osAliveSeen = false;
    bool apmBitsSeen = false;
    bool uregChickWrittenBeforeKick = false;
    uint32_t lastPrphWaddr = 0;
    uint32_t lastUregChick = 0;
    uint32_t intMaskAtKick = 0;
    uint32_t msixHwMaskAtKick = 0;
    uint32_t msixFhMaskAtKick = 0;
    bool msixAutomaskClearedBeforeKick = false;
    bool msixAutomaskCleared = false;

    SimBe200Pci() {
        regs[csr::hwRev / 4] = hwRevVal;
        regs[csr::hwRfId / 4] = hwRfIdVal;
        regs[csr::gpCntrl / 4] = csr::gpHwRfKillSw; // RF enabled
        regs[csr::intCoalescing / 4] = 0xaabbcc00u; // upper 24 bits must be preserved
        // Permanent MAC 02:be:20:00:11:22 in OTP CSR 0x30/0x34 (big-endian per Linux iwl_flip_hw_address).
        regs[csr::macAddr0Otp / 4] = 0x02be2000u;
        regs[csr::macAddr1Otp / 4] = 0x00001122u;
    }

    void useStrapMacOnly() {
        regs[csr::macAddr0Otp / 4] = 0;
        regs[csr::macAddr1Otp / 4] = 0;
        // Strap MAC 02:be:20:00:33:44 lives in 0x38/0x3c (overlaps CSR_GIO_REG!).
        regs[csr::macAddr0Strap / 4] = 0x02be2000u;
        regs[csr::macAddr1Strap / 4] = 0x00003344u;
    }

    void setMacCsrs(uint32_t otp0, uint32_t otp1, uint32_t strap0, uint32_t strap1) {
        regs[csr::macAddr0Otp / 4] = otp0;
        regs[csr::macAddr1Otp / 4] = otp1;
        regs[csr::macAddr0Strap / 4] = strap0;
        regs[csr::macAddr1Strap / 4] = strap1;
    }

    void syncConfig() {
        regs[csr::hwRev / 4] = hwRevVal;
        regs[csr::hwRfId / 4] = hwRfIdVal;
        if (hwRfKill) regs[csr::gpCntrl / 4] &= ~csr::gpHwRfKillSw;
        else regs[csr::gpCntrl / 4] |= csr::gpHwRfKillSw;
    }

    bool open() override {
        if (isOpen) return false;
        isOpen = true;
        return true;
    }
    bool close() override {
        if (!isOpen) return false;
        isOpen = false;
        return true;
    }
    uint32_t identity() override { return devId; }
    bool active() override { return true; }
    bool powered() override { return true; }
    uint16_t command() override { return cmdReg; }
    void memory(bool enabled) override {
        if (enabled) cmdReg |= 2;
        else cmdReg &= ~uint16_t(2);
    }
    uint64_t mapBar0() override {
        if (!isOpen || isMapped) return 0;
        isMapped = true;
        return 0x4000;
    }
    void unmap() override { isMapped = false; }
    void sleepMs(unsigned) override {}
    int messageInterrupt() override { return 0; }
    bool checkDma32() override { return true; }

    bool read32(uint32_t offset, uint32_t &value) override {
        if (!isMapped || (offset & 3) || offset >= sizeof(regs)) return false;
        value = regs[offset / 4];
        return true;
    }

    bool write32(uint32_t offset, uint32_t value) override {
        if (!isMapped || (offset & 3) || offset >= sizeof(regs)) return false;
        if (offset == csr::hwIfConfig) {
            if (denyOwnership) value &= ~csr::pciOwnSet;
            if (value & csr::autoFuncBootEna) {
                // Hardware only accepts kick after ctxtInfoAddr, imlDataAddr, and imlSizeAddr are programmed.
                const uint64_t ci = uint64_t(regs[csr::ctxtInfoAddr / 4]) |
                                    (uint64_t(regs[(csr::ctxtInfoAddr + 4) / 4]) << 32);
                const uint64_t iml = uint64_t(regs[csr::imlDataAddr / 4]) |
                                     (uint64_t(regs[(csr::imlDataAddr + 4) / 4]) << 32);
                const uint32_t imlSz = regs[csr::imlSizeAddr / 4];
                assert(ci != 0 && iml != 0 && imlSz != 0);
                preKickSwResetSeen = swResetSeen;
                uregChickWrittenBeforeKick = (lastUregChick != 0);
                intMaskAtKick = regs[csr::intMask / 4];
                msixHwMaskAtKick = regs[csr::msixHwIntMaskAd / 4];
                msixFhMaskAtKick = regs[csr::msixFhIntMaskAd / 4];
                msixAutomaskClearedBeforeKick = msixAutomaskCleared;
                kickSeen = true;
            }
        } else if (offset == csr::msixBase + 0x810u) {
            if (value != 0) msixAutomaskCleared = true;
        } else if (offset == csr::mboxSet) {
            if (value & csr::mboxOsAlive) osAliveSeen = true;
        } else if (offset == csr::hbusTargPrphWaddr) {
            lastPrphWaddr = value;
        } else if (offset == csr::hbusTargPrphWdat) {
            const uint32_t chickAddr =
                ((csr::uregChick + csr::umacPrphOffset) & csr::prphMaskBz) | csr::prphAccessSizeDword;
            if (lastPrphWaddr == chickAddr) lastUregChick = value;
        } else if (offset == csr::gpCntrl) {
            if (value & csr::gpBusMasterDisableReq) {
                busMasterDisableReqSeen = true;
                value |= csr::gpBusMasterDisableStatus;
            }
            if (value & csr::gpSwReset) {
                swResetSeen = true;
                if (busMasterDisableReqSeen) busMasterDisableBeforeSwReset = true;
                value &= ~(csr::gpSwReset | csr::gpMacStatus | csr::gpBzMacAccessReq | csr::gpMacInit | csr::gpRomStart |
                           csr::gpBusMasterDisableReq | csr::gpBusMasterDisableStatus);
            } else {
                if ((value & csr::gpRomStart) != 0) {
                    assert(kickSeen && "gpRomStart must be asserted after autoFuncBootEna");
                    scratchBeforeRomStart = (regs[csr::funcScratch / 4] == csr::funcScratchInit);
                    romStartSeen = true;
                }
                if (!denyActivate &&
                    (value & (csr::gpBzMacAccessReq | csr::gpMacInit)) ==
                        (csr::gpBzMacAccessReq | csr::gpMacInit)) {
                    value |= csr::gpMacStatus;
                }
            }
            if (hwRfKill) value &= ~csr::gpHwRfKillSw;
            else value |= csr::gpHwRfKillSw;
        }
        regs[offset / 4] = value;
        if ((regs[csr::gioChickenBits / 4] & csr::gioL1aNoL0sRx) &&
            (regs[csr::dbgHpetMem / 4] == csr::dbgHpetMemVal) &&
            (regs[csr::hwIfConfig / 4] & csr::hapWake) &&
            (regs[csr::gioReg / 4] & csr::gioL0sDisabled)) {
            apmBitsSeen = true;
        }
        return true;
    }

    uint32_t reg(uint32_t offset) const { return regs[offset / 4]; }
    uint64_t reg64(uint32_t offset) const {
        return uint64_t(regs[offset / 4]) | (uint64_t(regs[(offset + 4) / 4]) << 32);
    }
    bool closedAndUnmapped() const { return !isOpen && !isMapped; }
};

struct SampleImages {
    uint8_t iml[128]{};
    uint8_t lmac0[64]{};
    uint8_t lmac1[96]{};
    uint8_t umac0[80]{};
    uint8_t paging0[128]{};
    FirmwareChunk lmac[2]{};
    FirmwareChunk umac[1]{};
    FirmwareChunk paging[1]{};
    BootImages imgs{};
    RingAddrs rings{};

    SampleImages() {
        memset(iml, 0xa1, sizeof(iml));
        memset(lmac0, 0xb2, sizeof(lmac0));
        memset(lmac1, 0xb3, sizeof(lmac1));
        memset(umac0, 0xc4, sizeof(umac0));
        memset(paging0, 0xd5, sizeof(paging0));
        lmac[0] = {0x00200000, lmac0, sizeof(lmac0)};
        lmac[1] = {0x00900000, lmac1, sizeof(lmac1)};
        umac[0] = {0x00c00000, umac0, sizeof(umac0)};
        paging[0] = {0x01000000, paging0, sizeof(paging0)};
        imgs = {iml, sizeof(iml), lmac, 2, umac, 1, paging, 1};
        rings = {0x30000000ULL, 128, 0x30010000ULL, 0x30020000ULL, 0x30030000ULL, 512};
    }
};

void testHappyBootAndAlive() {
    SimBe200Pci pci;
    SimDma dma;
    SampleImages sample;
    Boot boot(pci, dma);

    assert(boot.start(sample.imgs, sample.rings, false) == BootStatus::Ok);
    assert(pci.osAliveSeen);
    assert(pci.preKickSwResetSeen);
    assert(pci.apmBitsSeen);
    assert(pci.kickSeen);
    assert(pci.scratchBeforeRomStart);
    assert(pci.romStartSeen);
    assert(pci.uregChickWrittenBeforeKick && pci.lastUregChick == csr::uregChickMsiEnable);
    assert(pci.intMaskAtKick == csr::intFwLoadMask);
    assert(pci.reg(csr::intCoalescing) == 0xaabbcc40u);
    assert((pci.reg(csr::macShadowRegCtrl) & csr::macShadowRegEnable) == csr::macShadowRegEnable);
    assert(pci.reg(csr::funcScratch) == csr::funcScratchInit);
    assert((pci.reg(csr::gpCntrl) & csr::gpRomStart) != 0);
    assert(boot.info().kicked);
    assert(!boot.info().alive);
    assert(boot.info().macValid);
    const uint8_t expectedMac[6] = {0x02, 0xbe, 0x20, 0x00, 0x11, 0x22};
    assert(memcmp(boot.info().macAddress, expectedMac, 6) == 0);

    // Independently inspect DMA structures purely via the physical addresses written to CSRs.
    const uint64_t ciIo = pci.reg64(csr::ctxtInfoAddr);
    const uint64_t imlIo = pci.reg64(csr::imlDataAddr);
    const uint32_t imlSz = pci.reg(csr::imlSizeAddr);
    assert(imlSz == sizeof(sample.iml));
    const auto *imlMem = dma.lookup(imlIo, imlSz);
    assert(imlMem && memcmp(imlMem, sample.iml, imlSz) == 0);

    const auto *ciMem = dma.lookup(ciIo, sizeof(ContextInfoV2));
    assert(ciMem != nullptr);
    ContextInfoV2 ci{};
    memcpy(&ci, ciMem, sizeof(ci));
    assert(ci.prphScratchSize == 1660);
    assert(ci.mtrBaseAddr == sample.rings.cmdQueueDma);
    assert(ci.mcrBaseAddr == sample.rings.usedRbdDma);
    assert(ci.crHeadIdxArrBaseAddr == sample.rings.rbStatusDma);
    assert(ci.mtrSize == encodeTfdCbSize(128) && ci.mtrSize == 4);
    assert(ci.mcrSize == encodeRxCbSize(512) && ci.mcrSize == 9);
    assert(ci.trTailIdxArrBaseAddr == ci.prphInfoBaseAddr + 2048);
    assert(ci.crTailIdxArrBaseAddr == ci.prphInfoBaseAddr + 3072);

    const auto *scratchMem = dma.lookup(ci.prphScratchBaseAddr, sizeof(PrphScratch));
    assert(scratchMem != nullptr);
    PrphScratch scratch{};
    memcpy(&scratch, scratchMem, sizeof(scratch));
    assert(scratch.ctrlCfg.version.macId == uint16_t(pci.hwRevVal));
    assert(scratch.ctrlCfg.version.sizeDws == sizeof(PrphScratch) / 4);
    assert((scratch.ctrlCfg.control.controlFlags &
            (scratch_flags::rbSize4k | scratch_flags::mtrMode | scratch_flags::mtrFormat256b)) ==
           (scratch_flags::rbSize4k | scratch_flags::mtrMode | scratch_flags::mtrFormat256b));
    assert(scratch.ctrlCfg.rbdCfg.freeRbdAddr == sample.rings.freeRbdDma);

    // Verify UMAC comes first, then LMAC, then Paging in dram.common.
    const auto *u0 = dma.lookup(scratch.dram.common.umacImg[0], sizeof(sample.umac0));
    const auto *l0 = dma.lookup(scratch.dram.common.lmacImg[0], sizeof(sample.lmac0));
    const auto *l1 = dma.lookup(scratch.dram.common.lmacImg[1], sizeof(sample.lmac1));
    const auto *p0 = dma.lookup(scratch.dram.common.virtualImg[0], sizeof(sample.paging0));
    assert(u0 && memcmp(u0, sample.umac0, sizeof(sample.umac0)) == 0);
    assert(l0 && memcmp(l0, sample.lmac0, sizeof(sample.lmac0)) == 0);
    assert(l1 && memcmp(l1, sample.lmac1, sizeof(sample.lmac1)) == 0);
    assert(p0 && memcmp(p0, sample.paging0, sizeof(sample.paging0)) == 0);
    assert(scratch.dram.common.umacImg[1] == 0);
    assert(scratch.dram.common.lmacImg[2] == 0);

    // Deliver Alive V8 notification (status=0xCAFE, sku=0x51120).
    AliveNtfV8 ntf{};
    ntf.v6.status = aliveStatusOk;
    ntf.v6.lmacData[0].ucodeMajor = 110;
    ntf.v6.lmacData[0].ucodeMinor = 42;
    ntf.v6.umacData.umacMajor = 110;
    ntf.v6.umacData.umacMinor = 99;
    ntf.v6.skuId[0] = 0x00051120u;
    ntf.platformId = 0x1122334455667788ULL;

    assert(boot.completeAlive(reinterpret_cast<const uint8_t *>(&ntf), sizeof(ntf)) == BootStatus::Ok);
    assert(boot.info().alive);
    assert(boot.info().aliveInfo.ok);
    assert(boot.info().aliveInfo.lmacMajor == 110);
    assert(boot.info().aliveInfo.skuId[0] == 0x00051120u);
    assert(boot.info().aliveInfo.hasPlatformId && boot.info().aliveInfo.platformId == 0x1122334455667788ULL);

    // After Alive, transient IML/UMAC/LMAC DMA blocks must be freed, while persistent
    // ContextInfoV2, PrphScratch, PrphInfo, AND paging blocks stay alive for firmware execution.
    assert(dma.liveCount() == 4);
    assert(boot.prphScratchDma() == ci.prphScratchBaseAddr);

    // Full teardown must disable bus master DMA before BZ SW reset, free all DMA, unmap BAR0, and close PCI.
    assert(boot.stop());
    assert(pci.swResetSeen);
    assert(pci.busMasterDisableBeforeSwReset);
    assert(dma.liveCount() == 0);
    assert(pci.closedAndUnmapped());

    // Verify BZ MSI-X HW interrupt mask (BIT(5) SW_ERR_BZ, BIT(8) PERIODIC, BIT(26) SCD; NOT BIT(25)).
    assert(csr::msixHwInitMask == 0x6c0001efu);

    // Verify MSI-X boot mode and strap MAC read BEFORE CSR_GIO_REG (0x03c) is mutated!
    {
        SimBe200Pci pciMsix;
        SimDma dmaMsix;
        pciMsix.useStrapMacOnly();
        Boot bootMsix(pciMsix, dmaMsix);
        assert(bootMsix.start(sample.imgs, sample.rings, true) == BootStatus::Ok);
        assert(pciMsix.uregChickWrittenBeforeKick && pciMsix.lastUregChick == csr::uregChickMsixEnable);
        assert(pciMsix.msixAutomaskClearedBeforeKick &&
               "MSI-X boot must clear CSR_MSIX_AUTOMASK_ST_AD before kick");
        assert(pciMsix.msixHwMaskAtKick == ~csr::msixHwAliveBit);
        assert(pciMsix.msixFhMaskAtKick == ~csr::msixFhInitMask);
        assert(pciMsix.reg(csr::msixRxIvarAdReg) == 0x80u);
        assert(pciMsix.reg(csr::msixIvarAdReg) == csr::msixNonAutoClearWord);
        assert(pciMsix.reg(csr::msixIvarAdReg + 44u) == csr::msixNonAutoClearWord);
        assert(bootMsix.info().macValid);
        const uint8_t strapMac[6] = {0x02, 0xbe, 0x20, 0x00, 0x33, 0x44};
        assert(memcmp(bootMsix.info().macAddress, strapMac, 6) == 0);
        assert(bootMsix.stop() && dmaMsix.liveCount() == 0);
    }

    // Verify Linux iwl_flip_hw_address big-endian unpacking when MAC byte 3 is odd (e.g. 84:14:4d:01:22:33)
    // and ensure stale CSR_GIO_REG (0x3c = 0x2) with strap0 = 0 is never mistaken for a valid STRAP MAC.
    {
        SimBe200Pci pciOdd;
        SimDma dmaOdd;
        pciOdd.setMacCsrs(0x84144d01u, 0x00002233u, 0x00000000u, csr::gioL0sDisabled);
        Boot bootOdd(pciOdd, dmaOdd);
        assert(bootOdd.start(sample.imgs, sample.rings, false) == BootStatus::Ok);
        assert(bootOdd.info().macValid);
        const uint8_t oddMac[6] = {0x84, 0x14, 0x4d, 0x01, 0x22, 0x33};
        assert(memcmp(bootOdd.info().macAddress, oddMac, 6) == 0);
        assert(bootOdd.stop() && dmaOdd.liveCount() == 0);
    }
}

void testFailureModesAndNoLeaks() {
    SampleImages sample;

    // 1. Wrong PCI ID.
    {
        SimBe200Pci pci;
        SimDma dma;
        pci.devId = 0x27258086u; // AX210, not BE200
        Boot boot(pci, dma);
        assert(boot.start(sample.imgs, sample.rings) == BootStatus::WrongDevice);
        assert(dma.liveCount() == 0 && pci.closedAndUnmapped());
    }

    // 2. Ownership denied.
    {
        SimBe200Pci pci;
        SimDma dma;
        pci.denyOwnership = true;
        Boot boot(pci, dma);
        assert(boot.start(sample.imgs, sample.rings) == BootStatus::OwnershipTimeout);
        assert(dma.liveCount() == 0 && pci.closedAndUnmapped());
    }

    // 3. Wrong RF ID.
    {
        SimBe200Pci pci;
        SimDma dma;
        pci.hwRfIdVal = 0x0010d000u; // GF instead of FM
        pci.syncConfig();
        Boot boot(pci, dma);
        assert(boot.start(sample.imgs, sample.rings) == BootStatus::WrongHardwareId);
        assert(dma.liveCount() == 0 && pci.closedAndUnmapped());
    }

    // 4. Hardware RF-kill active.
    {
        SimBe200Pci pci;
        SimDma dma;
        pci.hwRfKill = true;
        pci.syncConfig();
        Boot boot(pci, dma);
        assert(boot.start(sample.imgs, sample.rings) == BootStatus::RfKill);
        assert(dma.liveCount() == 0 && pci.closedAndUnmapped());
    }

    // 5. BZ NIC activation timeout.
    {
        SimBe200Pci pci;
        SimDma dma;
        pci.denyActivate = true;
        Boot boot(pci, dma);
        assert(boot.start(sample.imgs, sample.rings) == BootStatus::ActivateTimeout);
        assert(dma.liveCount() == 0 && pci.closedAndUnmapped());
    }

    // 6. Partial DMA allocation failure must free every previously allocated block.
    {
        SimBe200Pci pci;
        SimDma dma;
        dma.failAfter = 5;
        Boot boot(pci, dma);
        assert(boot.start(sample.imgs, sample.rings) == BootStatus::DmaAllocFailed);
        assert(dma.liveCount() == 0 && pci.closedAndUnmapped());
    }

    // 7. Alive 0xDEAD must be rejected cleanly.
    {
        SimBe200Pci pci;
        SimDma dma;
        Boot boot(pci, dma);
        assert(boot.start(sample.imgs, sample.rings) == BootStatus::Ok);
        AliveNtfV6 dead{};
        dead.status = aliveStatusErr;
        assert(boot.completeAlive(reinterpret_cast<const uint8_t *>(&dead), sizeof(dead)) ==
               BootStatus::AliveFailed);
        assert(!boot.info().alive);
        assert(boot.stop());
        assert(dma.liveCount() == 0 && pci.closedAndUnmapped());
    }
}

} // namespace

int main() {
    testHappyBootAndAlive();
    testFailureModesAndNoLeaks();
    printf("BE200 PCIe Context Info v2 boot & Alive simulation passed\n");
    return 0;
}

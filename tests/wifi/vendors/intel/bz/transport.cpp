// Independent simulated BE200 hardware validating full Boot -> RX Alive -> PNVM load/doorbell ->
// PNVM complete notification -> Gen3 TFH HCMD TX -> BZ 4-byte MQ RX response -> leak-free teardown.
#include "vendors/intel/bz/transport.hpp"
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
    uint64_t nextIo = 0x40000000ULL;

public:
    ~SimDma() {
        for (auto &s : slots) ::free(s.buf);
    }

    DmaBlock allocate(uint32_t bytes, uint32_t align) override {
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
        assert(false && "unknown block");
    }

    unsigned liveCount() const {
        unsigned n = 0;
        for (const auto &s : slots) if (s.live) ++n;
        return n;
    }

    uint8_t *lookupMut(uint64_t io, uint32_t minSize) {
        for (auto &s : slots) {
            if (s.live && io >= s.io && io - s.io <= s.size && minSize <= s.size - (io - s.io)) {
                return s.buf + (io - s.io);
            }
        }
        return nullptr;
    }
};

class SimBe200TransportPci final : public wa::Pci {
    uint32_t regs[0x1000]{};
    bool isOpen = false;
    bool isMapped = false;
    uint16_t cmdReg = 0;
    uint32_t sramReadAddr = 0;
    struct SramWord { uint32_t addr; uint32_t value; };
    std::vector<SramWord> sramWords;

public:
    uint32_t lastPrphWaddr = 0;
    uint32_t lastPrphWdat = 0;
    uint32_t lastPrphRaddr = 0;
    uint32_t prphReadVal = 0x13572468u;
    bool requireMacAwakeForPrph = false;
    uint32_t lastTxWrptr = 0;
    uint32_t lastRxWrptr = 0;
    unsigned txDoorbells = 0;
    unsigned rxDoorbells = 0;
    bool pnvmDoorbellRang = false;

    void setSram32(uint32_t addr, uint32_t val) {
        for (auto &w : sramWords) {
            if (w.addr == addr) { w.value = val; return; }
        }
        sramWords.push_back({addr, val});
    }

    SimBe200TransportPci() {
        regs[csr::hwRev / 4] = (uint32_t(csr::macTypeGl) << 4) | 0x2u;
        regs[csr::hwRfId / 4] = (uint32_t(csr::rfTypeFm) << 12) | 0x2u;
        regs[csr::gpCntrl / 4] = csr::gpHwRfKillSw;
        regs[csr::macAddr0Otp / 4] = 0x02be2000u;
        regs[csr::macAddr1Otp / 4] = 0x00003344u;
    }

    bool open() override { if (isOpen) return false; isOpen = true; return true; }
    bool close() override { if (!isOpen) return false; isOpen = false; return true; }
    uint32_t identity() override { return pci_id::be200Combined; }
    bool active() override { return true; }
    bool powered() override { return true; }
    uint16_t command() override { return cmdReg; }
    void memory(bool en) override { if (en) cmdReg |= 2; else cmdReg &= ~uint16_t(2); }
    uint64_t mapBar0() override { if (!isOpen || isMapped) return 0; isMapped = true; return 0x4000; }
    void unmap() override { isMapped = false; }
    void sleepMs(unsigned) override {}
    int messageInterrupt() override { return 0; }
    bool checkDma32() override { return true; }

    bool read32(uint32_t offset, uint32_t &value) override {
        if (!isMapped || (offset & 3) || offset >= sizeof(regs)) return false;
        if (offset == csr::hbusTargPrphRdat) {
            if (requireMacAwakeForPrph && (regs[csr::gpCntrl / 4] & csr::gpMacStatus) == 0) {
                return false;
            }
            value = prphReadVal;
            return true;
        }
        if (offset == csr::hbusTargMemRdat) {
            if ((regs[csr::gpCntrl / 4] & csr::gpMacStatus) == 0) return false;
            value = 0;
            for (const auto &w : sramWords) {
                if (w.addr == sramReadAddr) { value = w.value; break; }
            }
            sramReadAddr += 4u;
            return true;
        }
        value = regs[offset / 4];
        return true;
    }

    bool write32(uint32_t offset, uint32_t value) override {
        if (!isMapped || (offset & 3) || offset >= sizeof(regs)) return false;
        if (offset == csr::gpCntrl) {
            if (value & csr::gpSwReset) value &= ~(csr::gpSwReset | csr::gpMacStatus | csr::gpBzMacAccessReq | csr::gpMacInit);
            else if (value & csr::gpBzMacAccessReq)
                value |= csr::gpMacStatus;
            else
                value &= ~csr::gpMacStatus;
            value |= csr::gpHwRfKillSw;
        } else if (offset == csr::hbusTargMemRaddr) {
            sramReadAddr = value;
        } else if (offset == csr::hbusTargPrphRaddr) {
            if (requireMacAwakeForPrph && (regs[csr::gpCntrl / 4] & csr::gpMacStatus) == 0) {
                return false;
            }
            lastPrphRaddr = value;
        } else if (offset == csr::hbusTargPrphWaddr) {
            if (requireMacAwakeForPrph && (regs[csr::gpCntrl / 4] & csr::gpMacStatus) == 0) {
                return false;
            }
            lastPrphWaddr = value;
        } else if (offset == csr::hbusTargPrphWdat) {
            if (requireMacAwakeForPrph && (regs[csr::gpCntrl / 4] & csr::gpMacStatus) == 0) {
                return false;
            }
            lastPrphWdat = value;
            const uint32_t expectedAddr =
                ((csr::uregDoorbellToIsr6 + csr::umacPrphOffset) & csr::prphMaskBz) | csr::prphAccessSizeDword;
            if (lastPrphWaddr == expectedAddr && value == csr::doorbellPnvmBit) {
                pnvmDoorbellRang = true;
            }
        } else if (offset == csr::hbusTargWrptr) {
            const uint32_t q = value >> csr::hbusWrptrQueueShift;
            if (q >= 512u) {
                lastRxWrptr = value;
                ++rxDoorbells;
            } else {
                lastTxWrptr = value;
                ++txDoorbells;
            }
        }
        regs[offset / 4] = value;
        return true;
    }

    void forceMacSleep() {
        regs[csr::gpCntrl / 4] &= ~(csr::gpMacStatus | csr::gpBzMacAccessReq);
    }

    uint32_t gpCntrl() const { return regs[csr::gpCntrl / 4]; }

    uint64_t reg64(uint32_t offset) const {
        return uint64_t(regs[offset / 4]) | (uint64_t(regs[(offset + 4) / 4]) << 32);
    }
};

// Hardware-side helper that consumes the next free RX BD and publishes a BZ 4-byte completion.
void hwInjectRxPacket(SimDma &dma, const ContextInfoV2 &ci, const PrphScratch &scratch,
                      uint32_t rxRingSize, uint32_t &hwUsedIdx, uint32_t &hwFreeConsumed,
                      uint8_t groupId, uint8_t cmd, uint8_t version, uint16_t seq,
                      const uint8_t *payload, uint16_t payloadLen) {
    auto *freeBds = reinterpret_cast<const RxTransferDesc *>(
        dma.lookupMut(scratch.ctrlCfg.rbdCfg.freeRbdAddr, rxRingSize * sizeof(RxTransferDesc)));
    assert(freeBds != nullptr);
    RxTransferDesc bd{};
    memcpy(&bd, &freeBds[hwFreeConsumed % rxRingSize], sizeof(bd));
    ++hwFreeConsumed;
    assert(bd.rbid >= 1 && bd.rbid <= rxRingSize);

    uint8_t *rxBuf = dma.lookupMut(bd.addr, RxRing::rxBufferBytes);
    assert(rxBuf != nullptr);

    // Verified against Linux pcie/rx.c:1508-1545: on BZ/AX210+, ALL RX packets use 4-byte CmdHeader.
    (void)version;
    const uint32_t frameLen = sizeof(CmdHeader) + payloadLen;
    uint32_t lenAndFlags = frameLen & rxFrameSizeMask;
    memcpy(rxBuf, &lenAndFlags, 4);
    CmdHeader sh{cmd, groupId, seq};
    memcpy(rxBuf + 4, &sh, sizeof(sh));
    if (payload && payloadLen) memcpy(rxBuf + 4 + sizeof(CmdHeader), payload, payloadLen);

    auto *usedBds = dma.lookupMut(ci.mcrBaseAddr, rxRingSize * sizeof(RxCompletionDescBz));
    assert(usedBds != nullptr);
    RxCompletionDescBz cd{};
    cd.rbid = bd.rbid;
    cd.flags = 0;
    memcpy(usedBds + (hwUsedIdx % rxRingSize) * sizeof(cd), &cd, sizeof(cd));
    hwUsedIdx = (hwUsedIdx + 1) % rxRingSize;

    auto *rbStts = dma.lookupMut(ci.crHeadIdxArrBaseAddr, sizeof(uint16_t));
    assert(rbStts != nullptr);
    uint16_t closed = uint16_t(hwUsedIdx);
    memcpy(rbStts, &closed, sizeof(closed));
}

struct CapturedMsg {
    uint8_t groupId;
    uint8_t cmd;
    uint8_t version;
    uint16_t seq;
    bool notification;
    bool wide;
    std::vector<uint8_t> payload;
};

void captureCallback(void *ctx, const RxMessage &msg) {
    auto *out = static_cast<std::vector<CapturedMsg> *>(ctx);
    CapturedMsg item{msg.groupId, msg.cmd, msg.version, msg.sequence, msg.notification, msg.wide, {}};
    if (msg.payload && msg.payloadLen) item.payload.assign(msg.payload, msg.payload + msg.payloadLen);
    out->push_back(item);
}

void testFullPhase1Pipeline() {
    SimBe200TransportPci pci;
    SimDma dma;

    CommandRing cmdRing(dma, 0);
    RxRing rxRing(dma, 0);
    assert(cmdRing.init());
    assert(rxRing.init(64));

    uint8_t iml[64]{0x11}, lmac0[64]{0x22}, umac0[64]{0x33};
    FirmwareChunk lmac[1] = {{0x00200000, lmac0, sizeof(lmac0)}};
    FirmwareChunk umac[1] = {{0x00c00000, umac0, sizeof(umac0)}};
    BootImages imgs{iml, sizeof(iml), lmac, 1, umac, 1, nullptr, 0};
    RingAddrs rings{cmdRing.dmaAddr(), CommandRing::capacity, rxRing.freeBdDma(),
                    rxRing.usedBdDma(), rxRing.rbStatusDma(), rxRing.size()};

    Boot boot(pci, dma);
    assert(boot.start(imgs, rings) == BootStatus::Ok);
    assert(rxRing.restockAll(pci));
    // 63 usable slots -> round_down(63, 8) = 56, BZ RX queue 0 -> (512 << 16) | 56.
    assert(pci.rxDoorbells == 1);
    assert(pci.lastRxWrptr == csr::hbusWrptrRxBz(0, 56));

    // Read ContextInfoV2 & PrphScratch directly from hardware-visible CSR addresses.
    ContextInfoV2 ci{};
    memcpy(&ci, dma.lookupMut(pci.reg64(csr::ctxtInfoAddr), sizeof(ci)), sizeof(ci));
    PrphScratch scratch{};
    memcpy(&scratch, dma.lookupMut(ci.prphScratchBaseAddr, sizeof(scratch)), sizeof(scratch));

    uint32_t hwUsed = 0, hwFree = 0;

    // 1. Hardware injects ALIVE notification over BZ RX ring.
    AliveNtfV8 alive{};
    alive.v6.status = aliveStatusOk;
    alive.v6.lmacData[0].ucodeMajor = 110;
    alive.v6.lmacData[0].dbgPtrs.errorEventTablePtr = 0x802f74a0u;
    alive.v6.lmacData[1].dbgPtrs.errorEventTablePtr = 0x003040a0u;
    alive.v6.umacData.umacMajor = 110;
    alive.v6.umacData.errorInfoAddr = 0xc0254ae0u;
    alive.v6.skuId[0] = 0x00051120u;
    hwInjectRxPacket(dma, ci, scratch, rxRing.size(), hwUsed, hwFree,
                     cmdGroupLegacy, cmdAliveNtfy, 0, seqRxNotificationBit,
                     reinterpret_cast<const uint8_t *>(&alive), sizeof(alive));

    std::vector<CapturedMsg> rxLog;
    assert(rxRing.poll(pci, captureCallback, &rxLog) == 1);
    assert(rxLog.size() == 1);
    assert(rxLog[0].notification && rxLog[0].groupId == cmdGroupLegacy && rxLog[0].cmd == cmdAliveNtfy);
    assert(boot.completeAlive(rxLog[0].payload.data(), uint32_t(rxLog[0].payload.size())) == BootStatus::Ok);
    assert(boot.info().aliveInfo.umacErrAddr == 0x00254ae0u);
    assert(boot.info().aliveInfo.lmac1ErrAddr == 0x002f74a0u);
    assert(boot.info().aliveInfo.lmac2ErrAddr == 0x003040a0u);

    // Verify HBUS SRAM auto-incrementing readout matches Linux iwl_trans_pcie_read_mem.
    pci.setSram32(0x00254ae0u, 0x00000001u);
    pci.setSram32(0x00254ae4u, 0x0010070du);
    pci.setSram32(0x00254ae8u, 0xdead0001u);
    pci.setSram32(0x00254aecu, 0xdead0002u);
    uint32_t sramBuf[4]{};
    assert(readSram32(pci, 0x00254ae0u, sramBuf, 4));
    assert(sramBuf[0] == 1u && sramBuf[1] == 0x0010070du &&
           sramBuf[2] == 0xdead0001u && sramBuf[3] == 0xdead0002u);
    // Reject invalid/unaligned/zero SRAM read arguments cleanly.
    assert(!readSram32(pci, 0, sramBuf, 4));
    assert(!readSram32(pci, 0x00254ae2u, sramBuf, 4));
    assert(!readSram32(pci, 0x00254ae0u, nullptr, 4));
    assert(!readSram32(pci, 0x00254ae0u, sramBuf, 0));

    // Verify writeUmacPrph / readUmacPrph grab NIC access when MAC is asleep and release after.
    pci.requireMacAwakeForPrph = true;
    pci.forceMacSleep();
    assert((pci.gpCntrl() & csr::gpMacStatus) == 0);
    assert(writeUmacPrph(pci, csr::uregChick, csr::uregChickMsixEnable) &&
           "writeUmacPrph must grab gpBzMacAccessReq when MAC is asleep");
    assert((pci.gpCntrl() & csr::gpBzMacAccessReq) == 0 &&
           "writeUmacPrph must release gpBzMacAccessReq after grabbing");
    uint32_t prphVal = 0;
    assert(readUmacPrph(pci, csr::uregChick, prphVal) && prphVal == pci.prphReadVal &&
           "readUmacPrph must grab gpBzMacAccessReq when MAC is asleep");
    assert((pci.gpCntrl() & csr::gpBzMacAccessReq) == 0);
    pci.requireMacAwakeForPrph = false;

    // 2. Stage and kick fragmented 2-chunk PNVM (matching c110 IWL_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG),
    //    verify PrphScratch.pnvmCfg points to PrphScratchMemDescAddrArray + UMAC PRPH doorbell.
    uint8_t pnvm0[16]{};
    uint8_t pnvm1[32]{};
    memset(pnvm0, 0xaa, sizeof(pnvm0));
    memset(pnvm1, 0xbb, sizeof(pnvm1));
    PnvmLoader pnvm(dma);
    assert(pnvm.stageAndKick(pci, boot, pnvm0, sizeof(pnvm0), pnvm1, sizeof(pnvm1), true));
    assert(pnvm.isKicked() && !pnvm.isReady());
    assert(pci.pnvmDoorbellRang);

    PrphScratch updatedScratch{};
    memcpy(&updatedScratch, dma.lookupMut(ci.prphScratchBaseAddr, sizeof(updatedScratch)), sizeof(updatedScratch));
    assert(updatedScratch.ctrlCfg.pnvmCfg.pnvmBaseAddr == pnvm.dmaAddr());
    assert(updatedScratch.ctrlCfg.pnvmCfg.pnvmSize == sizeof(pnvm0) + sizeof(pnvm1));
    const uint8_t *descMem = dma.lookupMut(pnvm.dmaAddr(), sizeof(PrphScratchMemDescAddrArray));
    assert(descMem != nullptr);
    PrphScratchMemDescAddrArray arr{};
    memcpy(&arr, descMem, sizeof(arr));
    assert(arr.memDescs[0] != 0 && arr.memDescs[1] != 0 && arr.memDescs[2] == 0);
    const uint8_t *seg0 = dma.lookupMut(arr.memDescs[0], sizeof(pnvm0));
    const uint8_t *seg1 = dma.lookupMut(arr.memDescs[1], sizeof(pnvm1));
    assert(seg0 && memcmp(seg0, pnvm0, sizeof(pnvm0)) == 0);
    assert(seg1 && memcmp(seg1, pnvm1, sizeof(pnvm1)) == 0);

    // Hardware injects PNVM_INIT_COMPLETE_NTFY (group=0x0c, cmd=0xfe, status=0).
    PnvmInitCompleteNtfy pnvmDone{0};
    hwInjectRxPacket(dma, ci, scratch, rxRing.size(), hwUsed, hwFree,
                     cmdGroupRegNvm, cmdPnvmInitCompleteNtfy, 1, seqRxNotificationBit,
                     reinterpret_cast<const uint8_t *>(&pnvmDone), sizeof(pnvmDone));
    rxLog.clear();
    assert(rxRing.poll(pci, captureCallback, &rxLog) == 1);
    assert(rxLog[0].wide && rxLog[0].groupId == cmdGroupRegNvm && rxLog[0].cmd == cmdPnvmInitCompleteNtfy);
    RxMessage pnvmMsg{rxLog[0].groupId, rxLog[0].cmd, rxLog[0].version, rxLog[0].seq,
                      rxLog[0].notification, rxLog[0].wide, rxLog[0].payload.data(),
                      uint32_t(rxLog[0].payload.size())};
    assert(pnvm.completeNotification(pnvmMsg));
    assert(pnvm.isReady() && pnvm.status() == 0);

    // 3. Submit wide HCMD over Gen3 TFH CommandRing and verify TFD + doorbell + response ack.
    const uint8_t reqBody[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint16_t seq = 0;
    assert(cmdRing.submit(pci, 0x0c, 0x04, 2, reqBody, sizeof(reqBody), seq));
    assert(cmdRing.pending() == 1);
    assert(pci.txDoorbells == 1);
    assert(pci.lastTxWrptr == csr::hbusWrptrTx(0, 1));

    const auto *tfdMem = dma.lookupMut(ci.mtrBaseAddr, sizeof(TfhTfd));
    assert(tfdMem != nullptr);
    TfhTfd tfd{};
    memcpy(&tfd, tfdMem, sizeof(tfd));
    assert(tfd.numTbs == 1);
    assert(tfd.tbs[0].len == sizeof(CmdHeaderWide) + sizeof(reqBody));
    const uint8_t *cmdBuf = dma.lookupMut(tfd.tbs[0].addr, tfd.tbs[0].len);
    assert(cmdBuf != nullptr);
    CmdHeaderWide sentHdr{};
    memcpy(&sentHdr, cmdBuf, sizeof(sentHdr));
    assert(sentHdr.groupId == 0x0c && sentHdr.cmd == 0x04 && sentHdr.version == 2);
    assert(sentHdr.sequence == seq && sentHdr.length == sizeof(reqBody));
    assert(memcmp(cmdBuf + sizeof(sentHdr), reqBody, sizeof(reqBody)) == 0);

    // Hardware sends matching command response over RX ring.
    const uint8_t respBody[4] = {0, 0, 0, 0};
    hwInjectRxPacket(dma, ci, scratch, rxRing.size(), hwUsed, hwFree,
                     0x0c, 0x04, 0, seq, respBody, sizeof(respBody));
    rxLog.clear();
    assert(rxRing.poll(pci, captureCallback, &rxLog) == 1);
    assert(!rxLog[0].notification && rxLog[0].seq == seq && rxLog[0].payload.size() == sizeof(respBody));
    assert(cmdRing.acknowledge(rxLog[0].seq));
    assert(cmdRing.pending() == 0);
    // Double-ack must fail cleanly.
    assert(!cmdRing.acknowledge(rxLog[0].seq));

    // 4. Legacy group (groupId == 0) HCMD MUST be rewritten to LONG_GROUP (0x01) on wire
    //    per Linux iwl-trans.c:361-364 (wide_cmd_header -> DEF_ID); BE200 UMAC asserts 0x20000038 on group 0!
    const uint8_t legacyBody[4] = {0xaa, 0xbb, 0xcc, 0xdd};
    uint16_t legacySeq = 0;
    assert(cmdRing.submit(pci, cmdGroupLegacy, 0x6a, 0, legacyBody, sizeof(legacyBody), legacySeq));
    const auto *tfdRingMem = dma.lookupMut(ci.mtrBaseAddr, 2 * sizeof(TfhTfd));
    assert(tfdRingMem != nullptr);
    const auto *tfd1Mem = tfdRingMem + sizeof(TfhTfd);
    TfhTfd tfd1{};
    memcpy(&tfd1, tfd1Mem, sizeof(tfd1));
    assert(tfd1.numTbs == 1 && tfd1.tbs[0].len == sizeof(CmdHeaderWide) + sizeof(legacyBody));
    const uint8_t *legacyBuf = dma.lookupMut(tfd1.tbs[0].addr, tfd1.tbs[0].len);
    CmdHeaderWide legacyHdr{};
    memcpy(&legacyHdr, legacyBuf, sizeof(legacyHdr));
    assert(legacyHdr.groupId == cmdGroupLong && legacyHdr.cmd == 0x6a && legacyHdr.version == 0);
    assert(legacyHdr.sequence == legacySeq && legacyHdr.length == sizeof(legacyBody));
    assert(memcmp(legacyBuf + sizeof(legacyHdr), legacyBody, sizeof(legacyBody)) == 0);
    assert(cmdRing.acknowledge(legacySeq));

    // 4b. HCMD > IWL_FIRST_TB_SIZE (20 B, e.g. 28 B PHY_CONFIGURATION_CMD -> 36 B total) MUST split
    //     into TB0 (20 B, 64-byte aligned) + TB1 (16 B, separate cacheline) per Linux pcie/tx-gen2.c:1280-1299!
    uint8_t bigBody[28]{};
    for (unsigned i = 0; i < sizeof(bigBody); ++i) bigBody[i] = uint8_t(0x20 + i);
    uint16_t bigSeq = 0;
    assert(cmdRing.submit(pci, cmdGroupLegacy, 0x6a, 0, bigBody, sizeof(bigBody), bigSeq));
    const auto *tfdRing3 = dma.lookupMut(ci.mtrBaseAddr, 3 * sizeof(TfhTfd));
    assert(tfdRing3 != nullptr);
    TfhTfd tfd2{};
    memcpy(&tfd2, tfdRing3 + 2 * sizeof(TfhTfd), sizeof(tfd2));
    assert(tfd2.numTbs == 2);
    assert(tfd2.tbs[0].len == 20u);
    assert(tfd2.tbs[1].len == sizeof(CmdHeaderWide) + sizeof(bigBody) - 20u);
    assert(tfd2.tbs[1].addr >= tfd2.tbs[0].addr + 64u);
    const uint8_t *tb0 = dma.lookupMut(tfd2.tbs[0].addr, tfd2.tbs[0].len);
    const uint8_t *tb1 = dma.lookupMut(tfd2.tbs[1].addr, tfd2.tbs[1].len);
    assert(tb0 != nullptr && tb1 != nullptr);
    std::vector<uint8_t> reassembled;
    reassembled.insert(reassembled.end(), tb0, tb0 + tfd2.tbs[0].len);
    reassembled.insert(reassembled.end(), tb1, tb1 + tfd2.tbs[1].len);
    CmdHeaderWide bigHdr{};
    memcpy(&bigHdr, reassembled.data(), sizeof(bigHdr));
    assert(bigHdr.groupId == cmdGroupLong && bigHdr.cmd == 0x6a && bigHdr.version == 0);
    assert(bigHdr.sequence == bigSeq && bigHdr.length == sizeof(bigBody));
    assert(memcmp(reassembled.data() + sizeof(bigHdr), bigBody, sizeof(bigBody)) == 0);
    assert(cmdRing.acknowledge(bigSeq));

    // 5. Verify CommandRing 16-bit HBUS_TARG_WRPTR wraparound (cfg/bz.c:23 max_tfd_queue_size=65536):
    //    Crossing capacity=128 (slot 127 -> nextWrite=128, NOT 0!) and 255 -> 256 must never wrap early.
    for (uint32_t targetPtr = cmdRing.writeIndex(); targetPtr < 260u; ++targetPtr) {
        const uint8_t ping[4] = {uint8_t(targetPtr & 0xffu), 0x55, 0xaa, 0x01};
        uint16_t pseq = 0;
        assert(cmdRing.submit(pci, 0x03, 0x0b, 0, ping, sizeof(ping), pseq));
        assert(pseq == uint16_t(targetPtr & 0xffu));
        const uint32_t expectWr = (targetPtr + 1u) & 0xffffu;
        assert(pci.lastTxWrptr == csr::hbusWrptrTx(0, expectWr));
        assert(cmdRing.writeIndex() == expectWr);
        // Verify TFD landed at ring slot (targetPtr & (capacity - 1)).
        const uint32_t slot = targetPtr & (CommandRing::capacity - 1u);
        const auto *ringBase = dma.lookupMut(ci.mtrBaseAddr, CommandRing::capacity * sizeof(TfhTfd));
        TfhTfd ptfd{};
        memcpy(&ptfd, ringBase + slot * sizeof(TfhTfd), sizeof(ptfd));
        assert(ptfd.numTbs == 1 && ptfd.tbs[0].len == sizeof(CmdHeaderWide) + sizeof(ping));
        const uint8_t *pbuf = dma.lookupMut(ptfd.tbs[0].addr, ptfd.tbs[0].len);
        CmdHeaderWide phdr{};
        memcpy(&phdr, pbuf, sizeof(phdr));
        assert(phdr.sequence == pseq);
        assert(pbuf[sizeof(phdr)] == uint8_t(targetPtr & 0xffu));
        // Wrong sequence must be rejected; matching sequence clears slot.
        assert(!cmdRing.acknowledge(uint16_t(pseq ^ 0x80u)));
        assert(cmdRing.acknowledge(pseq));
        assert(cmdRing.pending() == 0);
    }

    // 6. parseRxPacket must reject FH_RSCSR_FRAME_INVALID (0x55550000).
    uint8_t invalidPkt[16]{};
    const uint32_t sentinel = rxFrameInvalid;
    memcpy(invalidPkt, &sentinel, 4);
    RxMessage parsedInvalid{};
    assert(!parseRxPacket(invalidPkt, sizeof(invalidPkt), parsedInvalid));

    // Clean teardown must leak zero DMA blocks.
    pnvm.reset();
    // Also verify unfragmented contiguous PNVM fallback (fragmented = false).
    assert(pnvm.stageAndKick(pci, boot, pnvm0, sizeof(pnvm0), pnvm1, sizeof(pnvm1), false));
    PrphScratch contigScratch{};
    memcpy(&contigScratch, dma.lookupMut(ci.prphScratchBaseAddr, sizeof(contigScratch)), sizeof(contigScratch));
    assert(contigScratch.ctrlCfg.pnvmCfg.pnvmBaseAddr == pnvm.dmaAddr());
    assert(contigScratch.ctrlCfg.pnvmCfg.pnvmSize == sizeof(pnvm0) + sizeof(pnvm1));
    const uint8_t *contigMem = dma.lookupMut(pnvm.dmaAddr(), sizeof(pnvm0) + sizeof(pnvm1));
    assert(contigMem && memcmp(contigMem, pnvm0, sizeof(pnvm0)) == 0);
    assert(memcmp(contigMem + sizeof(pnvm0), pnvm1, sizeof(pnvm1)) == 0);
    pnvm.reset();

    // 4. RxRing::poll supports canContinue early pause (preserving unread descriptors + hasPending)
    //    and recycles multi-RB fragmented completions + FH_RSCSR_FRAME_INVALID markers cleanly.
    {
        uint32_t hwUsed2 = hwUsed, hwFree2 = hwFree;
        uint8_t dummyBody[4]{0x11, 0x22, 0x33, 0x44};
        for (int k = 0; k < 3; ++k) {
            hwInjectRxPacket(dma, ci, scratch, rxRing.size(), hwUsed2, hwFree2,
                             cmdGroupLegacy, 0xc1u, 0, seqRxNotificationBit,
                             dummyBody, sizeof(dummyBody));
        }
        struct PauseCtx {
            std::vector<CapturedMsg> msgs;
            unsigned limit = 1;
        } pctx{};
        auto pauseCb = [](void *c, const RxMessage &m) {
            auto *ctx = static_cast<PauseCtx *>(c);
            CapturedMsg cap{m.groupId, m.cmd, m.version, m.sequence, m.notification, m.wide, {}};
            if (m.payload && m.payloadLen) cap.payload.assign(m.payload, m.payload + m.payloadLen);
            ctx->msgs.push_back(std::move(cap));
        };
        auto canCont = [](void *c) -> bool {
            auto *ctx = static_cast<PauseCtx *>(c);
            return ctx->msgs.size() < ctx->limit;
        };
        assert(rxRing.poll(pci, pauseCb, &pctx, canCont) == 1);
        assert(pctx.msgs.size() == 1 && rxRing.hasPending());
        // Repeated poll while still blocked must return 0 without popping/dropping the next RB.
        assert(rxRing.poll(pci, pauseCb, &pctx, canCont) == 0);
        assert(pctx.msgs.size() == 1 && rxRing.hasPending());
        pctx.limit = 10;
        assert(rxRing.poll(pci, pauseCb, &pctx, canCont) == 2);
        assert(pctx.msgs.size() == 3 && !rxRing.hasPending());

        // Inject 2-RB fragmented completion (e.g. >4 KiB A-MSDU): incomplete first half must wait,
        // and once final unfragmented RB lands, both RBs recycle cleanly without returning -1!
        const uint32_t mask = rxRing.size() - 1u;
        auto *freeBase = dma.lookupMut(rxRing.freeBdDma(), rxRing.size() * sizeof(RxTransferDesc));
        auto *usedBase = dma.lookupMut(rxRing.usedBdDma(), rxRing.size() * sizeof(RxCompletionDescBz));
        auto *rbSt = dma.lookupMut(rxRing.rbStatusDma(), 4096);
        RxTransferDesc bd0{}, bd1{};
        memcpy(&bd0, freeBase + hwFree2 * sizeof(RxTransferDesc), sizeof(bd0));
        hwFree2 = (hwFree2 + 1u) & mask;
        memcpy(&bd1, freeBase + hwFree2 * sizeof(RxTransferDesc), sizeof(bd1));
        hwFree2 = (hwFree2 + 1u) & mask;

        RxCompletionDescBz frag0{bd0.rbid, rxCdFlagFragmented, 0};
        memcpy(usedBase + hwUsed2 * sizeof(RxCompletionDescBz), &frag0, sizeof(frag0));
        hwUsed2 = (hwUsed2 + 1u) & mask;
        uint16_t closed1 = uint16_t(hwUsed2);
        memcpy(rbSt, &closed1, sizeof(closed1));
        // Only first fragment closed -> must return 0 (wait) and keep hasPending()==true.
        assert(rxRing.poll(pci, pauseCb, &pctx) == 0 && rxRing.hasPending());

        RxCompletionDescBz frag1{bd1.rbid, 0, 0};
        memcpy(usedBase + hwUsed2 * sizeof(RxCompletionDescBz), &frag1, sizeof(frag1));
        hwUsed2 = (hwUsed2 + 1u) & mask;
        uint16_t closed2 = uint16_t(hwUsed2);
        memcpy(rbSt, &closed2, sizeof(closed2));
        // Both fragments closed -> recycles both RBs cleanly with rc == 0 and !hasPending().
        assert(rxRing.poll(pci, pauseCb, &pctx) == 0 && !rxRing.hasPending());

        // Single-RB FH_RSCSR_FRAME_INVALID marker also recycles cleanly without faulting.
        RxTransferDesc bdInv{};
        memcpy(&bdInv, freeBase + hwFree2 * sizeof(RxTransferDesc), sizeof(bdInv));
        hwFree2 = (hwFree2 + 1u) & mask;
        uint32_t invWord = rxFrameInvalid;
        memcpy(dma.lookupMut(bdInv.addr, 4), &invWord, sizeof(invWord));
        RxCompletionDescBz invCd{bdInv.rbid, 0, 0};
        memcpy(usedBase + hwUsed2 * sizeof(RxCompletionDescBz), &invCd, sizeof(invCd));
        hwUsed2 = (hwUsed2 + 1u) & mask;
        uint16_t closed3 = uint16_t(hwUsed2);
        memcpy(rbSt, &closed3, sizeof(closed3));
        assert(rxRing.poll(pci, pauseCb, &pctx) == 0 && !rxRing.hasPending());
        hwUsed = hwUsed2;
        hwFree = hwFree2;
    }

    assert(boot.stop());
    rxRing.reset();
    cmdRing.reset();
    assert(dma.liveCount() == 0);
}

void testNegativeCases() {
    SimBe200TransportPci pci;
    SimDma dma;

    // 1. PNVM loader rejects staging before Alive.
    Boot boot(pci, dma);
    PnvmLoader pnvm(dma);
    uint8_t dummy[8]{1};
    assert(!pnvm.stageAndKick(pci, boot, dummy, sizeof(dummy), dummy, sizeof(dummy)));
    assert(dma.liveCount() == 0);

    // 2. Non-zero PNVM completion status (e.g. 0x00050001 from live BE200 with no UEFI reduce-power
    //    table) succeeds per Linux fw/pnvm.c:23-39 while recording status; truncated/duplicate fail.
    {
        SimBe200TransportPci pci2;
        SimDma dma2;
        CommandRing cmd2(dma2, 0);
        RxRing rx2(dma2, 0);
        assert(cmd2.init() && rx2.init(16));
        uint8_t iml2[64]{1}, lmac2[64]{2}, umac2[64]{3};
        FirmwareChunk lc[1] = {{0x00200000, lmac2, sizeof(lmac2)}};
        FirmwareChunk uc[1] = {{0x00c00000, umac2, sizeof(umac2)}};
        BootImages imgs2{iml2, sizeof(iml2), lc, 1, uc, 1, nullptr, 0};
        RingAddrs rings2{cmd2.dmaAddr(), CommandRing::capacity, rx2.freeBdDma(),
                         rx2.usedBdDma(), rx2.rbStatusDma(), rx2.size()};
        Boot boot2(pci2, dma2);
        assert(boot2.start(imgs2, rings2) == BootStatus::Ok);
        AliveNtfV6 okAlive{};
        okAlive.status = aliveStatusOk;
        assert(boot2.completeAlive(reinterpret_cast<const uint8_t *>(&okAlive), sizeof(okAlive)) == BootStatus::Ok);
        PnvmLoader pnvm2(dma2);
        assert(pnvm2.stageAndKick(pci2, boot2, dummy, sizeof(dummy), dummy, sizeof(dummy)));
        uint8_t shortBuf[2]{0, 0};
        RxMessage truncMsg{cmdGroupRegNvm, cmdPnvmInitCompleteNtfy, 1, seqRxNotificationBit, true, true,
                           shortBuf, sizeof(shortBuf)};
        assert(!pnvm2.completeNotification(truncMsg));
        assert(!pnvm2.isReady());

        PnvmInitCompleteNtfy hwPnvm{0x00050001u};
        RxMessage okMsg{cmdGroupRegNvm, cmdPnvmInitCompleteNtfy, 1, seqRxNotificationBit, true, true,
                        reinterpret_cast<const uint8_t *>(&hwPnvm), sizeof(hwPnvm)};
        assert(pnvm2.completeNotification(okMsg));
        assert(pnvm2.isReady() && pnvm2.status() == 0x00050001u);
        assert(!pnvm2.completeNotification(okMsg)); // duplicate rejected
        pnvm2.reset();
        assert(boot2.stop());
        rx2.reset();
        cmd2.reset();
        assert(dma2.liveCount() == 0);
    }

    // 3. RxRing rejects bad rbid (0) and double-delivery without corrupting state.
    RxRing rx(dma, 0);
    assert(!rx.init(0));
    assert(!rx.init(10)); // non-power-of-two
    assert(rx.init(16));
    assert(pci.open() && pci.mapBar0() >= 0x3000);
    assert(rx.restockAll(pci));

    // Corrupt completion descriptor 0 with rbid=0 and advance closed_rb_num=1.
    auto *used = dma.lookupMut(rx.usedBdDma(), 16 * sizeof(RxCompletionDescBz));
    RxCompletionDescBz badCd{0, 0, 0};
    memcpy(used, &badCd, sizeof(badCd));
    uint16_t closed = 1;
    memcpy(dma.lookupMut(rx.rbStatusDma(), sizeof(uint16_t)), &closed, sizeof(closed));
    std::vector<CapturedMsg> log;
    assert(rx.poll(pci, captureCallback, &log) == -1);

    rx.reset();
    pci.unmap();
    pci.close();
    assert(dma.liveCount() == 0);
}

} // namespace

int main() {
    testFullPhase1Pipeline();
    testNegativeCases();
    printf("BE200 PNVM + Gen3 TFH HCMD + BZ MQ RX simulation passed\n");
    return 0;
}

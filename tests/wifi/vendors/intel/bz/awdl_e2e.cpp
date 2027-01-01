// End-to-end -DWA_AWDL simulation verifying Linux iwlmld-exact BE200 c110 AWDL ROC_CMD (0x03/0x0e)
// + ROC_NOTIF (0x03/0xf8) + AUX_STA 11 (TID 8) + TXPATH_FLUSH (0x01/0x1e) + Station coexistence:
// 1) Standalone AWDL 20 MHz ROC visit on ch 149: AUX_STA 11 added per ROC, ROC_NOTIF gates
//    readyVisit(), announcements transmit on single antenna (antA) ONLY while ROC is active,
//    peer MI RX calibrates GP2 clock, and visit end issues ROC_CMD(REMOVE) + AUX_STA teardown.
// 2) Stuck AUX_STA TX recalled for Station scan/join: simulated FW withholds TX_RSP on AWDL
//    announcement -> recall triggers ROC_CMD(REMOVE) + TXPATH_FLUSH (0x01/0x1e) reclaiming the
//    pending TX slot immediately (preventing the 5 s recall hang / 8 s card reboot loop!) ->
//    Station scans & joins ch 36 AP cleanly.
// 3) Linked Station (ch 36 & ch 149) + AWDL 20 MHz ROC coexistence: verifies ROC works alongside
//    associated Station without touching Station MAC 0 / PHY 0, and Station Ethernet stays healthy.
#include "targets/intel/machine.hpp"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

using namespace wa;
using namespace wa::intel::bz;
using namespace wa::intel::be200;

namespace {

class SimDma final : public DmaAllocator {
    struct Slot { uint8_t *buf; uint64_t io; uint32_t size; bool live; };
    std::vector<Slot> slots;
    uint64_t nextIo = 0x90000000ULL;

public:
    ~SimDma() { for (auto &s : slots) ::free(s.buf); }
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
                assert(s.live);
                s.live = false;
                block = {};
                return;
            }
        }
        assert(false);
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

struct CapturedDirectTx {
    uint16_t flags;
    uint32_t rateNFlags;
    std::vector<uint8_t> dot11;
};

class SimBe200RocAir final : public Pci {
    SimDma &dma;
    uint32_t regs[0x1000]{};
    bool isOpen = false;
    bool isMapped = false;
    uint16_t cmdReg = 0;
    uint32_t lastPrphWaddr = 0;
    uint32_t cmdReadPtr = 0;
    uint32_t hwUsedIdx = 0;
    uint32_t hwFreeConsumed = 0;
    uint32_t rxRingSize = 64;
    uint32_t nextGp2 = 200000u;

    struct SimTxq {
        bool active = false;
        uint32_t staMask = 0;
        uint8_t tid = 0;
        uint32_t qid = 0;
        uint64_t tfdDma = 0;
        uint64_t bcDma = 0;
        uint32_t readPtr = 0;
        uint32_t writePtr = 0;
    };
    SimTxq txqs[16]{};
    uint32_t nextQid = 32;
    uint32_t nextInitPtr = 5;

public:
    const uint8_t apBssid[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
    const uint8_t staMac[6] = {0x02, 0xbe, 0x20, 0x00, 0x00, 0x77};
    const uint8_t awdlMac[6] = {0x02, 0xbe, 0x20, 0xaa, 0xbb, 0x01};
    const uint8_t peerMac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x99};
    const uint8_t awdlBssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    uint8_t apChannel = 36;
    bool withholdAuxTxResp = false;
    bool deferRocNotif = true;
    bool rocNotifQueued = false;
    bool rocActive = false;
    uint32_t rocChannel = 0;

    unsigned rxDoorbells = 0;
    unsigned staMacRemoves = 0;
    bool staMacAssoc = false;
    bool sta0Flushed = false;
    unsigned awdlMacAdds = 0;
    unsigned awdlMacRemoves = 0;
    unsigned auxStaAdds = 0;
    unsigned auxStaRemoves = 0;
    unsigned rocAdds = 0;
    unsigned rocRemoves = 0;
    unsigned txFlushCount = 0;
    unsigned announcementsTx = 0;
    unsigned phy2Adds = 0;
    unsigned link3Adds = 0;
    std::vector<CapturedDirectTx> directTx;

    explicit SimBe200RocAir(SimDma &d) : dma(d) {
        regs[csr::hwRev / 4] = (uint32_t(csr::macTypeGl) << 4) | 0x2u;
        regs[csr::hwRfId / 4] = (uint32_t(csr::rfTypeFm) << 12) | 0x2u;
        regs[csr::gpCntrl / 4] = csr::gpHwRfKillSw;
        regs[csr::macAddr0Otp / 4] = (uint32_t(staMac[0]) << 24) | (uint32_t(staMac[1]) << 16) |
                                     (uint32_t(staMac[2]) << 8) | uint32_t(staMac[3]);
        regs[csr::macAddr1Otp / 4] = (uint32_t(staMac[4]) << 8) | uint32_t(staMac[5]);
    }

    void raiseAliveIrq() { regs[csr::intStatus / 4] |= csr::intBitAlive; }

    void deliverPendingRocStart(bool success = true) {
        if (!rocNotifQueued) return;
        rocNotifQueued = false;
        rocActive = success;
        RocNotif n{success ? 1u : 0u, success ? 1u : 0u, roc_activity::hotspot};
        injectRx(mld_cmd::grpMacConf, mld_cmd::rocNotif, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&n), sizeof(n));
    }

    static std::vector<uint8_t> readTfd(SimDma &d, const TfhTfd &tfd) {
        assert(tfd.numTbs >= 1 && tfd.numTbs <= 2 && tfd.tbs[0].len <= 20u);
        std::vector<uint8_t> out;
        for (uint16_t tb = 0; tb < tfd.numTbs; ++tb) {
            const uint8_t *seg = d.lookupMut(tfd.tbs[tb].addr, tfd.tbs[tb].len);
            assert(seg != nullptr);
            out.insert(out.end(), seg, seg + tfd.tbs[tb].len);
        }
        return out;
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
#ifdef WA_EVENT_PROBE
    uint64_t uptimeUs() const override { return 0; }
#endif
    int messageInterrupt() override { return 0; }
    bool checkDma32() override { return true; }

    bool read32(uint32_t offset, uint32_t &value) override {
        if (!isMapped || (offset & 3) || offset >= sizeof(regs)) return false;
        value = regs[offset / 4];
        return true;
    }

    ContextInfoV2 readCi() {
        const uint64_t ciIo = uint64_t(regs[csr::ctxtInfoAddr / 4]) |
                              (uint64_t(regs[(csr::ctxtInfoAddr + 4) / 4]) << 32);
        ContextInfoV2 ci{};
        memcpy(&ci, dma.lookupMut(ciIo, sizeof(ci)), sizeof(ci));
        return ci;
    }

    PrphScratch readScratch(const ContextInfoV2 &ci) {
        PrphScratch sc{};
        memcpy(&sc, dma.lookupMut(ci.prphScratchBaseAddr, sizeof(sc)), sizeof(sc));
        return sc;
    }

    void injectRx(uint8_t groupId, uint8_t cmd, uint8_t version, uint16_t seq,
                  const uint8_t *payload, uint16_t payloadLen) {
        const auto ci = readCi();
        const auto sc = readScratch(ci);
        const auto *freeBds = reinterpret_cast<const RxTransferDesc *>(
            dma.lookupMut(sc.ctrlCfg.rbdCfg.freeRbdAddr, rxRingSize * sizeof(RxTransferDesc)));
        RxTransferDesc bd{};
        memcpy(&bd, &freeBds[hwFreeConsumed % rxRingSize], sizeof(bd));
        ++hwFreeConsumed;
        uint8_t *rxBuf = dma.lookupMut(bd.addr, RxRing::rxBufferBytes);
        assert(rxBuf != nullptr);

        (void)version;
        const uint32_t frameLen = sizeof(CmdHeader) + payloadLen;
        const uint32_t lenAndFlags = frameLen & rxFrameSizeMask;
        memcpy(rxBuf, &lenAndFlags, 4);
        CmdHeader sh{cmd, groupId, seq};
        memcpy(rxBuf + 4, &sh, sizeof(sh));
        if (payload && payloadLen) memcpy(rxBuf + 4 + sizeof(CmdHeader), payload, payloadLen);

        RxCompletionDescBz cd{bd.rbid, 0, 0};
        auto *usedBds = dma.lookupMut(ci.mcrBaseAddr, rxRingSize * sizeof(cd));
        memcpy(usedBds + (hwUsedIdx % rxRingSize) * sizeof(cd), &cd, sizeof(cd));
        hwUsedIdx = (hwUsedIdx + 1u) % rxRingSize;
        const uint16_t closed = uint16_t(hwUsedIdx);
        memcpy(dma.lookupMut(ci.crHeadIdxArrBaseAddr, sizeof(closed)), &closed, sizeof(closed));
    }

    void injectAirFrame(uint8_t channel, const uint8_t *dot11, uint16_t len, uint32_t gp2 = 0) {
        if (!gp2) {
            nextGp2 += 1000u;
            gp2 = nextGp2;
        }
        std::vector<uint8_t> buf(sizeof(RxMpduDescV3) + len, 0);
        RxMpduDescV3 desc{};
        desc.mpduLen = len;
        desc.macPhyBand = (channel <= 14 ? 1u : 0u) << 6;
        desc.status = rx_status::crcOk | rx_status::overrunOk | rx_status::secNone;
        desc.rateNFlags = rate_v2::modHe | rate_v2::nssMskV3 | (2u << rate_v2::chanWidthPos) | rate_v2::antAb;
        desc.energyA = 42;
        desc.energyB = 44;
        desc.channel = channel;
        desc.gp2OnAirRise = gp2;
        memcpy(buf.data(), &desc, sizeof(desc));
        memcpy(buf.data() + sizeof(desc), dot11, len);
        injectRx(cmdGroupLegacy, data_cmd::rxMpduCmd, 0, seqRxNotificationBit,
                 buf.data(), uint16_t(buf.size()));
    }

    std::vector<uint8_t> buildBeacon(uint8_t channel, const char *ssid) const {
        std::vector<uint8_t> f(36, 0);
        f[0] = 0x80;
        memset(f.data() + 4, 0xff, 6);
        memcpy(f.data() + 10, apBssid, 6);
        memcpy(f.data() + 16, apBssid, 6);
        f[32] = 100; f[33] = 0;
        f[34] = 0x01; f[35] = 0x04;
        const uint8_t slen = uint8_t(strlen(ssid));
        f.push_back(0); f.push_back(slen);
        f.insert(f.end(), ssid, ssid + slen);
        const uint8_t rates[] = {1, 4, 0x8c, 0x18, 0x98, 0xb0};
        f.insert(f.end(), rates, rates + sizeof(rates));
        f.push_back(3); f.push_back(1); f.push_back(channel);
        return f;
    }

    bool write32(uint32_t offset, uint32_t value) override {
        if (!isMapped || (offset & 3) || offset >= sizeof(regs)) return false;
        if (offset == csr::intStatus) {
            regs[offset / 4] &= ~value;
            return true;
        } else if (offset == csr::gpCntrl) {
            if (value & csr::gpSwReset) {
                value &= ~(csr::gpSwReset | csr::gpMacStatus | csr::gpBzMacAccessReq | csr::gpMacInit | csr::gpRomStart);
            } else if ((value & (csr::gpBzMacAccessReq | csr::gpMacInit)) ==
                       (csr::gpBzMacAccessReq | csr::gpMacInit)) {
                value |= csr::gpMacStatus;
            }
            value |= csr::gpHwRfKillSw;
        } else if (offset == csr::hbusTargPrphWaddr) {
            lastPrphWaddr = value;
        } else if (offset == csr::hbusTargPrphWdat) {
            const uint32_t expected =
                ((csr::uregDoorbellToIsr6 + csr::umacPrphOffset) & csr::prphMaskBz) | csr::prphAccessSizeDword;
            if (lastPrphWaddr == expected && value == csr::doorbellPnvmBit) {
                PnvmInitCompleteNtfy done{0};
                injectRx(cmdGroupRegNvm, cmdPnvmInitCompleteNtfy, 0, seqRxNotificationBit,
                         reinterpret_cast<const uint8_t *>(&done), sizeof(done));
            }
        } else if (offset == csr::hbusTargWrptr) {
            const uint32_t qid = value >> csr::hbusWrptrQueueShift;
            const uint32_t ptr = value & 0xffffu;
            if (qid >= 512u) ++rxDoorbells;
            else if (qid == 0) handleCmdQueue(ptr);
            else handleTxQueue(qid, ptr);
        }
        regs[offset / 4] = value;
        return true;
    }

    void handleCmdQueue(uint32_t nextWrite) {
        const auto ci = readCi();
        const auto *tfds = dma.lookupMut(ci.mtrBaseAddr, CommandRing::capacity * sizeof(TfhTfd));
        while (cmdReadPtr != nextWrite) {
            const uint32_t cmdSlot = cmdReadPtr & (CommandRing::capacity - 1u);
            TfhTfd tfd{};
            memcpy(&tfd, tfds + cmdSlot * sizeof(TfhTfd), sizeof(tfd));
            const auto tfdBytes = readTfd(dma, tfd);
            const uint8_t *buf = tfdBytes.data();
            CmdHeaderWide wh{};
            memcpy(&wh, buf, sizeof(wh));
            assert(wh.groupId != cmdGroupLegacy);
            assert(wh.version == mld_cmd::wireVersion);

            if (wh.groupId == mld_cmd::grpDataPath && wh.cmd == mld_cmd::scdQueueConfig) {
                assert(wh.length == sizeof(ScdQueueCfgCmd));
                ScdQueueCfgCmd scd{};
                memcpy(&scd, buf + sizeof(wh), sizeof(scd));
                if (scd.operation == scd_queue_op::add) {
                    assert(scd.u.add.cbSize == encodeTfdCbSize(TxQueue::capacity));
                    if (scd.u.add.staMask == (1u << awdl_id::auxStaId)) {
                        assert(scd.u.add.tid == 8u && "AUX_STA TXQ must use IWL_MAX_TID_COUNT (8)");
                    }
                    SimTxq *slot = nullptr;
                    for (auto &q : txqs) { if (!q.active) { slot = &q; break; } }
                    assert(slot != nullptr);
                    const uint32_t qid = nextQid++;
                    const uint32_t initPtr = nextInitPtr;
                    nextInitPtr = (nextInitPtr + 3u) & (TxQueue::capacity - 1u);
                    *slot = {true, scd.u.add.staMask, scd.u.add.tid, qid,
                             scd.u.add.tfdqDramAddr, scd.u.add.bcDramAddr, initPtr, initPtr};
                    if (scd.u.add.staMask == 1u) sta0Flushed = false;
                    TxQueueCfgRsp rsp{uint16_t(qid), 0, uint16_t(initPtr), 0};
                    injectRx(wh.groupId, wh.cmd, 0, wh.sequence,
                             reinterpret_cast<const uint8_t *>(&rsp), sizeof(rsp));
                } else if (scd.operation == scd_queue_op::remove) {
                    bool found = false;
                    for (auto &q : txqs) {
                        if (q.active && q.staMask == scd.u.remove.staMask && q.tid == scd.u.remove.tid) {
                            assert(q.readPtr == q.writePtr &&
                                   "TXQ must be empty/flushed before SCD_QUEUE_CONFIG REMOVE");
                            q.active = false;
                            found = true;
                            break;
                        }
                    }
                    assert(found);
                    uint32_t ok = 0;
                    injectRx(wh.groupId, wh.cmd, 0, wh.sequence, reinterpret_cast<const uint8_t *>(&ok), 4);
                } else {
                    assert(false);
                }
                cmdReadPtr = (cmdReadPtr + 1u) & 0xffffu;
                continue;
            }

            if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::txPathFlush) {
                assert(wh.length == sizeof(TxPathFlushCmd));
                TxPathFlushCmd fl{};
                memcpy(&fl, buf + sizeof(wh), sizeof(fl));
                TxPathFlushRsp rsp{};
                rsp.staId = uint16_t(fl.staId);
                uint16_t n = 0;
                for (auto &q : txqs) {
                    if (q.active && (q.staMask & (1u << fl.staId)) &&
                        (fl.tidMask & (1u << q.tid))) {
                        rsp.queues[n].tid = q.tid;
                        rsp.queues[n].queueNum = uint16_t(q.qid);
                        rsp.queues[n].readBeforeFlush = uint16_t(q.readPtr);
                        q.readPtr = q.writePtr;
                        rsp.queues[n].readAfterFlush = uint16_t(q.readPtr);
                        ++n;
                    }
                }
                rsp.numFlushedQueues = n;
                if (fl.staId == 0u) sta0Flushed = true;
                ++txFlushCount;
                injectRx(wh.groupId, wh.cmd, 0, wh.sequence,
                         reinterpret_cast<const uint8_t *>(&rsp), sizeof(rsp));
                cmdReadPtr = (cmdReadPtr + 1u) & 0xffffu;
                continue;
            }

            uint32_t ok = 0;
            injectRx(wh.groupId, wh.cmd, 0, wh.sequence, reinterpret_cast<const uint8_t *>(&ok), 4);

            if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::phyConfig) {
                injectRx(mld_cmd::grpLegacy, mld_cmd::initCompleteNotif, 0, seqRxNotificationBit, nullptr, 0);
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::rocCmd) {
                assert(wh.length == sizeof(RocCmdV6));
                RocCmdV6 rc{};
                memcpy(&rc, buf + sizeof(wh), sizeof(rc));
                assert(rc.activity == roc_activity::hotspot);
                if (rc.action == uint32_t(CtxtAction::Add)) {
                    assert(rc.staId == awdl_id::auxStaId);
                    assert(rc.channelInfo.width == phy_width::mhz20);
                    assert(memcmp(rc.nodeAddr, awdlMac, 6) == 0);
                    assert(rc.maxDelay == auxRocMaxDelayTu);
                    assert(rc.duration >= 10u && rc.duration <= 10000u);
                    ++rocAdds;
                    rocChannel = rc.channelInfo.channel;
                    rocNotifQueued = true;
                    if (!deferRocNotif) deliverPendingRocStart(true);
                } else if (rc.action == uint32_t(CtxtAction::Remove)) {
                    assert(rc.staId == 0u && rc.duration == 0u);
                    ++rocRemoves;
                    rocActive = false;
                    rocNotifQueued = false;
                } else {
                    assert(false);
                }
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::auxSta) {
                AuxStaCmd aux{};
                assert(wh.length == sizeof(aux));
                memcpy(&aux, buf + sizeof(wh), sizeof(aux));
                const uint8_t zeroMac[6]{};
                assert(aux.staId == awdl_id::auxStaId && aux.lmacId == 0u &&
                       memcmp(aux.macAddr, zeroMac, 6) == 0);
                ++auxStaAdds;
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::staRemove) {
                RemoveStaCmd rm{};
                memcpy(&rm, buf + sizeof(wh), sizeof(rm));
                if (rm.staId == 0u) {
                    assert(!staMacAssoc &&
                           "MAC_CONFIG(is_assoc=0) must precede STA_REMOVE(0) (UMAC 0x20103311)");
                    assert(sta0Flushed &&
                           "TXPATH_FLUSH(0) must precede STA_REMOVE(0)");
                }
                for (const auto &q : txqs) {
                    assert(!(q.active && (q.staMask & (1u << rm.staId))) &&
                           "All TVQM queues for STA must be removed BEFORE STA_REMOVE");
                }
                if (rm.staId == awdl_id::auxStaId) ++auxStaRemoves;
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::macConfig) {
                MacConfigCmd mc{};
                memcpy(&mc, buf + sizeof(wh), sizeof(mc));
                if (mc.idAndColor == 0) {
                    if (mc.action == uint32_t(CtxtAction::Add)) staMacAssoc = false;
                    else if (mc.action == uint32_t(CtxtAction::Modify)) staMacAssoc = (mc.client.isAssoc != 0);
                    else if (mc.action == uint32_t(CtxtAction::Remove)) {
                        staMacAssoc = false;
                        ++staMacRemoves;
                    }
                }
                if (mc.idAndColor == awdl_id::macId) {
                    if (mc.action == uint32_t(CtxtAction::Add)) ++awdlMacAdds;
                    if (mc.action == uint32_t(CtxtAction::Remove)) ++awdlMacRemoves;
                }
            } else if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::phyContext) {
                PhyContextCmd pc{};
                memcpy(&pc, buf + sizeof(wh), sizeof(pc));
                if (pc.idAndColor == awdl_id::ownPhyId && pc.action == uint32_t(CtxtAction::Add)) ++phy2Adds;
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::linkConfig) {
                LinkConfigCmd lc{};
                memcpy(&lc, buf + sizeof(wh), sizeof(lc));
                if (lc.linkId == awdl_id::linkId && lc.action == uint32_t(CtxtAction::Add)) ++link3Adds;
            } else if (wh.groupId == scan_cmd::grpLong && wh.cmd == scan_cmd::scanReqUmac) {
                ScanReqUmacV18 req{};
                memcpy(&req, buf + sizeof(wh), sizeof(req));
                assert(!rocActive && "ROC must be stopped before UMAC scan starts");
                const auto bcn = buildBeacon(apChannel, "BE200Home");
                injectAirFrame(apChannel, bcn.data(), uint16_t(bcn.size()));
                ScanCompleteUmac comp{};
                comp.uid = req.uid;
                comp.status = 1;
                injectRx(scan_cmd::grpLegacy, scan_cmd::scanCompleteUmac, 0, seqRxNotificationBit,
                         reinterpret_cast<const uint8_t *>(&comp), sizeof(comp));
            }
            cmdReadPtr = (cmdReadPtr + 1u) & 0xffffu;
        }
    }

    void handleTxQueue(uint32_t qid, uint32_t nextWrite) {
        SimTxq *q = nullptr;
        for (auto &cand : txqs) {
            if (cand.active && cand.qid == qid) { q = &cand; break; }
        }
        assert(q != nullptr);
        q->writePtr = nextWrite;
        if (q->staMask == (1u << 0)) handleStationTx(*q, nextWrite);
        else handleAuxTx(*q, nextWrite);
    }

    void handleStationTx(SimTxq &q, uint32_t nextWrite) {
        const auto *tfds = dma.lookupMut(q.tfdDma, TxQueue::capacity * sizeof(TfhTfd));
        const auto *bcTbl = dma.lookupMut(q.bcDma, TxQueue::bcTblBytes);
        while (q.readPtr != nextWrite) {
            const uint32_t slot = q.readPtr & (TxQueue::capacity - 1u);
            TfhTfd tfd{};
            memcpy(&tfd, tfds + slot * sizeof(TfhTfd), sizeof(tfd));
            const auto tfdBytes = readTfd(dma, tfd);
            const uint8_t *buf = tfdBytes.data();
            CmdHeader hdr{};
            TxCmdV12 tc{};
            memcpy(&hdr, buf, sizeof(hdr));
            memcpy(&tc, buf + sizeof(hdr), sizeof(tc));
            assert((tc.flags & tx_flags::cmdRate) == 0 && "Station STA 0 must never set cmdRate");
            uint16_t bcEnt = 0;
            memcpy(&bcEnt, bcTbl + slot * sizeof(uint16_t), sizeof(bcEnt));
            assert(bcEnt == uint16_t(tc.len & 0x3fffu));
            const uint32_t mh = ((tc.offloadAssist >> 8) & 0x1fu) * 2u;
            const uint32_t pad = (tc.offloadAssist & (1u << 13)) ? 2u : 0u;
            const uint8_t *raw = buf + sizeof(hdr) + sizeof(tc);
            std::vector<uint8_t> dot11(raw, raw + mh);
            dot11.insert(dot11.end(), raw + mh + pad, raw + tc.len + pad);

            const uint32_t nextRead = (q.readPtr + 1u) & 0xffffu;
            struct __attribute__((packed)) WireTxRespV9 {
                TxRespV9 body;
                uint32_t ssn;
            } rsp{};
            rsp.body.frameCount = 1;
            rsp.body.txQueue = uint16_t(q.qid);
            rsp.body.status.status = tx_status::success;
            rsp.body.status.sequence = 0;
            rsp.ssn = nextRead;
            injectRx(cmdGroupLegacy, data_cmd::txCmd, 0, hdr.sequence,
                     reinterpret_cast<const uint8_t *>(&rsp), sizeof(rsp));

            if (dot11[0] == 0xb0) {
                uint8_t resp[30]{};
                resp[0] = 0xb0;
                memcpy(resp + 4, staMac, 6);
                memcpy(resp + 10, apBssid, 6);
                memcpy(resp + 16, apBssid, 6);
                resp[26] = 2;
                injectAirFrame(apChannel, resp, sizeof(resp));
            } else if (dot11[0] == 0x00) {
                uint8_t resp[36]{};
                resp[0] = 0x10;
                memcpy(resp + 4, staMac, 6);
                memcpy(resp + 10, apBssid, 6);
                memcpy(resp + 16, apBssid, 6);
                resp[24] = 0x01; resp[25] = 0x04;
                resp[28] = 0x05; resp[29] = 0xc0;
                const uint8_t rates[] = {1, 4, 0x8c, 0x18, 0x98, 0xb0};
                memcpy(resp + 30, rates, sizeof(rates));
                injectAirFrame(apChannel, resp, sizeof(resp));
            } else if (dot11[0] == 0x08 && dot11.size() >= 32) {
                std::vector<uint8_t> echo = dot11;
                echo[1] = 0x02;
                memcpy(echo.data() + 4, staMac, 6);
                memcpy(echo.data() + 10, apBssid, 6);
                memcpy(echo.data() + 16, dot11.data() + 16, 6);
                injectAirFrame(apChannel, echo.data(), uint16_t(echo.size()));
            }
            q.readPtr = nextRead;
        }
    }

    void handleAuxTx(SimTxq &q, uint32_t nextWrite) {
        assert(q.staMask == (1u << awdl_id::auxStaId) && q.tid == txq_tid::aux);
        // Real BE200 silicon: AUX_STA 11 is suspended unless ROC_CMD is active!
        if (!rocActive) return;
        const auto *tfds = dma.lookupMut(q.tfdDma, TxQueue::capacity * sizeof(TfhTfd));
        const auto *bcTbl = dma.lookupMut(q.bcDma, TxQueue::bcTblBytes);
        while (q.readPtr != nextWrite) {
            const uint32_t slot = q.readPtr & (TxQueue::capacity - 1u);
            TfhTfd tfd{};
            memcpy(&tfd, tfds + slot * sizeof(TfhTfd), sizeof(tfd));
            const auto tfdBytes = readTfd(dma, tfd);
            const uint8_t *buf = tfdBytes.data();
            CmdHeader hdr{};
            TxCmdV12 tc{};
            memcpy(&hdr, buf, sizeof(hdr));
            memcpy(&tc, buf + sizeof(hdr), sizeof(tc));
            uint16_t bcEnt = 0;
            memcpy(&bcEnt, bcTbl + slot * sizeof(uint16_t), sizeof(bcEnt));
            assert(bcEnt == uint16_t(tc.len & 0x3fffu));
            assert((tc.flags & tx_flags::encryptDis) != 0);
            assert((tc.flags & tx_flags::cmdRate) != 0);
            // Linux mld/tx.c:580: AUX_STA explicit rate uses SINGLE antenna (antA), NEVER antAb!
            assert((tc.rateNFlags & rate_v2::antAb) == rate_v2::antA);

            const uint32_t mh = ((tc.offloadAssist >> 8) & 0x1fu) * 2u;
            const uint32_t pad = (tc.offloadAssist & (1u << 13)) ? 2u : 0u;
            const uint8_t *raw = buf + sizeof(hdr) + sizeof(tc);
            std::vector<uint8_t> dot11(raw, raw + mh);
            dot11.insert(dot11.end(), raw + mh + pad, raw + tc.len + pad);
            directTx.push_back({tc.flags, tc.rateNFlags, dot11});
            if (dot11[0] == 0xd0) ++announcementsTx;

            if (withholdAuxTxResp) {
                // Deliberately keep slot pending in FW to verify TXPATH_FLUSH on recall!
                return;
            }
            const uint32_t nextRead = (q.readPtr + 1u) & 0xffffu;
            struct __attribute__((packed)) WireTxRespV9 {
                TxRespV9 body;
                uint32_t ssn;
            } rsp{};
            rsp.body.frameCount = 1;
            rsp.body.txQueue = uint16_t(q.qid);
            rsp.body.status.status = tx_status::success;
            rsp.body.status.sequence = 0;
            rsp.ssn = nextRead;
            injectRx(cmdGroupLegacy, data_cmd::txCmd, 0, hdr.sequence,
                     reinterpret_cast<const uint8_t *>(&rsp), sizeof(rsp));
            q.readPtr = nextRead;
        }
    }
};

class NullAuth final : public Authenticator {
public:
    bool start(const Profile &, const uint8_t *, const Credential &, bool) override { return false; }
    Output respond(const uint8_t *, unsigned, bool, Answer &) override { return Output::Failure; }
    bool commit() override { return false; }
    void clear() override {}
};

class SimHost final : public Host {
public:
#ifdef WA_EVENT_PROBE
    DeliveryProbes probeState{};
    DeliveryProbes &probes() override { return probeState; }
#endif
    bool joinedFlag = false;
    bool scanDone = false;
    std::vector<std::vector<uint8_t>> rxEth;
    void found(uint64_t, const Profile &, const uint8_t *, unsigned) override {}
    void scanned(uint64_t, Result) override { scanDone = true; }
    bool stopping() const override { return false; }
    void joined(uint64_t, const Profile &, uint16_t, const LinkPhy &) override { joinedFlag = true; }
    void ended(uint64_t, Cause, uint16_t) override { joinedFlag = false; }
    bool ethernet(uint64_t, const uint8_t *pkt, unsigned n, Ac) override {
        rxEth.emplace_back(pkt, pkt + n);
        return true;
    }
};

Region makeAwdlRegion() {
    Region r{};
    memcpy(r.code, "CN", 3);
    r.indoors = true;
    const uint8_t chs[] = {1, 6, 36, 40, 44, 48, 149, 153, 157, 161};
    r.count = sizeof(chs);
    for (unsigned i = 0; i < r.count; ++i) r.rules[i] = {chs[i], 40, true, false, false};
    r.wideCount = 2;
    r.wide[0] = ChannelSpec(5, 149, 155, 80);
    r.wide[1] = ChannelSpec(5, 36, 42, 80);
    return r;
}

void bootMachine(Machine &machine, SimBe200RocAir &pci, uint64_t &now) {
    static uint8_t iml[64]{0x11}, lmac0[64]{0x22}, umac0[64]{0x33};
    static uint8_t p0[16]{0xaa}, p1[32]{0xbb};
    FirmwareChunk lmac[1] = {{0x00200000, lmac0, sizeof(lmac0)}};
    FirmwareChunk umac[1] = {{0x00c00000, umac0, sizeof(umac0)}};
    BootImages imgs{iml, sizeof(iml), lmac, 1, umac, 1, nullptr, 0};
    PnvmChunks pnvm{p0, sizeof(p0), p1, sizeof(p1)};

    assert(machine.start(imgs, pnvm, 64));
    pci.raiseAliveIrq();
    now += 1000;
    assert(machine.session.update(now));

    AliveNtfV8 alive{};
    alive.v6.status = aliveStatusOk;
    alive.v6.lmacData[0].ucodeMajor = 110;
    alive.v6.umacData.umacMajor = 110;
    alive.v6.skuId[0] = 0x00051120u;
    pci.injectRx(cmdGroupLegacy, cmdAliveNtfy, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&alive), sizeof(alive));

    for (int i = 0; i < 32 && !machine.isReady(); ++i) {
        now += 1000;
        assert(machine.session.update(now));
    }
    assert(machine.isReady());
}

void publishAwdlPlan(RadioState &radio, const SimBe200RocAir &pci, uint64_t epoch,
                     uint8_t channel, uint8_t opClass, uint64_t sessionId, uint64_t gen) {
    auto &p = radio.proximity.plan;
    p = {};
    p.enabled = true;
    p.session = sessionId;
    p.generation = gen;
    p.scheduleGeneration = gen;
    memcpy(p.air.local, pci.awdlMac, 6);
    memcpy(p.air.master, pci.awdlMac, 6);
    memcpy(p.air.bssid, pci.awdlBssid, 6);
    memcpy(p.root, pci.awdlMac, 6);
    p.air.primary = channel;
    p.air.timing = {epoch, 0, 16, 4, 4, 16, 0};
    for (unsigned i = 0; i < 16; ++i) p.air.slots[i] = {channel, opClass};
    p.bitmap = 0xffffu;
    p.offset = 0;
    uint8_t mi[34] = {24, 28, 0};
    mi[31] = 7;
    assert(p.periodic.replace(mi, sizeof(mi)));
    radio.proximity.data.enabled = true;
    __atomic_store_n(&radio.proximity.revision, gen, __ATOMIC_RELEASE);
}

void injectPeerMi(SimBe200RocAir &pci, uint64_t epoch, uint64_t atUs, uint8_t channel,
                  uint8_t opClass, uint32_t gp2) {
    Announcement ann{};
    memcpy(ann.local, pci.peerMac, 6);
    memcpy(ann.master, pci.awdlMac, 6);
    memcpy(ann.bssid, pci.awdlBssid, 6);
    ann.primary = channel;
    ann.kind = 3;
    ann.timing = {epoch, 0, 16, 4, 4, 16, 0};
    for (unsigned i = 0; i < 16; ++i) ann.slots[i] = {channel, opClass};
    uint8_t mi[34] = {24, 28, 0};
    mi[31] = 7;
    uint8_t frame[512]{};
    const size_t n = wa_awdl_write(&ann, atUs, mi, sizeof(mi), frame, sizeof(frame));
    assert(n >= 30);
    pci.injectAirFrame(channel, frame, uint16_t(n), gp2);
}

void stepAll(Machine &machine, RadioState &radio, uint64_t &now, uint64_t deltaUs = 2000,
             bool suspended = false, const ScanPlan *pending = nullptr) {
    now += deltaUs;
    assert(machine.session.update(now));
    assert(static_cast<Runtime &>(machine.session).discovery(
        suspended, machine.session.stationAddress(), pending));
    if (radio.proximity.opening) {
        radio.proximity.window.published = true;
        radio.proximity.opening = false;
    }
    if (radio.proximity.finished) radio.proximity.finished = 0;
}

void testStandaloneRocGatingAndGp2Clock() {
    SimDma dma;
    SimBe200RocAir pci(dma);
    RadioState radio(makeAwdlRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    NullAuth auth;
    Machine machine(pci, dma, radio, core, counters, host, auth);

    uint64_t now = 1000000ULL;
    bootMachine(machine, pci, now);

    // Publish 80 MHz plan on ch 149 (OpClass 128); BE200 ROC permits 20 MHz only -> auto-stepped to 20 MHz!
    const uint64_t epoch = now;
    publishAwdlPlan(radio, pci, epoch, 149, 128, 1, 1);
    for (unsigned i = 1; i < 16; ++i) radio.proximity.plan.air.slots[i] = {0, 0};
    radio.proximity.plan.bitmap = 0x0001u;

    // Step until ROC_CMD(ADD) is sent; window MUST NOT open before ROC_NOTIF arrives!
    for (int i = 0; i < 6 && pci.rocAdds == 0; ++i) stepAll(machine, radio, now, 1000);
    assert(pci.awdlMacAdds == 1 && pci.auxStaAdds == 1 && pci.rocAdds == 1);
    assert(pci.rocChannel == 149 && pci.phy2Adds == 0 && pci.link3Adds == 0);
    assert(!radio.proximity.window.published && pci.announcementsTx == 0 &&
           "Window and AUX_STA TX must wait for ROC_NOTIF(started=1, success=1)");

    // Deliver ROC_NOTIF(started=1, success=1) -> readyVisit opens window & announcements transmit!
    pci.deliverPendingRocStart(true);
    for (int i = 0; i < 6 && (!radio.proximity.window.published || pci.announcementsTx == 0); ++i) {
        stepAll(machine, radio, now, 1000);
    }
    assert(radio.proximity.window.published && radio.proximity.window.channel == 149);
    assert(machine.isAwdlActive() && pci.announcementsTx >= 1);

    // Inject two peer MIs with GP2 ticks -> verifies Gp2RxClock Mapped calibration.
    injectPeerMi(pci, epoch, now, 149, 128, 500000u);
    stepAll(machine, radio, now, 1000);
    assert(radio.proximity.count >= 1 && radio.proximity.batch[0].moment.source == RxMoment::Arrival);
    radio.proximity.count = 0;
    injectPeerMi(pci, epoch, now + 1000, 149, 128, 501000u);
    stepAll(machine, radio, now, 1200);
    assert(radio.proximity.count >= 1 && radio.proximity.batch[0].moment.source == RxMoment::Mapped);

    // Advance past slot 0 end -> ROC_CMD(REMOVE) + AUX_STA removal cleanly ends visit!
    now = epoch + 66000ULL;
    for (int i = 0; i < 6; ++i) stepAll(machine, radio, now, 2000);
    assert(pci.rocRemoves == 1 && pci.auxStaRemoves == 1 && !machine.isAwdlActive());
    assert(machine.totalTxPending() == 0);

    assert(machine.shutdown(Cause::Requested));
    assert(pci.awdlMacRemoves == 1 && pci.staMacRemoves == 1 && dma.liveCount() == 0);
}

void testStuckAuxTxFlushedOnRecallAndStationJoins() {
    SimDma dma;
    SimBe200RocAir pci(dma);
    pci.deferRocNotif = false;
    pci.withholdAuxTxResp = true; // Reproduce live stuck AUX TX slot!
    pci.apChannel = 36;
    RadioState radio(makeAwdlRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    NullAuth auth;
    Machine machine(pci, dma, radio, core, counters, host, auth);

    uint64_t now = 2000000ULL;
    bootMachine(machine, pci, now);

    // Start AWDL ROC visit -> announcement is submitted to directAuxQueue and held pending!
    publishAwdlPlan(radio, pci, now, 149, 128, 2, 1);
    for (int i = 0; i < 8 && machine.totalTxPending() == 0; ++i) stepAll(machine, radio, now, 1000);
    assert(pci.rocAdds == 1 && machine.totalTxPending() >= 1);

    // Now Station requests a scan/join (matching Tahoe engine.cpp suspending AWDL discovery) ->
    // Coordinator recalls AWDL visit -> ROC_CMD(REMOVE) + TXPATH_FLUSH (0x01/0x1e) MUST
    // immediately reclaim the stuck AUX TX slot in milliseconds (no 5 s timeout) & let Station scan + join!
    ScanPlan scan{};
    scan.method = ScanMethod::Active;
    scan.specified = 1;
    scan.channels[36] = 2;
    scan.deadlineUs = now + 2000000ULL;
    for (int i = 0; i < 6 && !machine.session.available(); ++i) {
        stepAll(machine, radio, now, 1000, true, &scan);
    }
    assert(machine.session.available());
    assert(pci.rocRemoves == 1 && pci.txFlushCount == 1 && pci.auxStaRemoves == 1);
    assert(machine.totalTxPending() == 0 && !machine.isFaulted());

    assert(machine.session.scan(10, scan, now));
    for (int i = 0; i < 12 && !host.scanDone; ++i) stepAll(machine, radio, now, 2000, true);
    assert(host.scanDone && !machine.isFaulted());

    // Join ch 36 AP immediately after scan — zero 5 s recall timeout or card reboot!
    Join join{};
    memcpy(join.name, "BE200Home", 9);
    join.length = 9;
    join.protection = Protection::Open;
    assert(machine.session.join(11, join, now));
    bool sentBcn = false;
    for (int i = 0; i < 12 && !host.joinedFlag; ++i) {
        stepAll(machine, radio, now, 5000, true);
        if (machine.mldState().isAssociated() && !sentBcn) {
            const auto bcn = pci.buildBeacon(36, "BE200Home");
            pci.injectAirFrame(36, bcn.data(), uint16_t(bcn.size()));
            sentBcn = true;
        }
    }
    assert(host.joinedFlag && machine.session.online() && !machine.isFaulted());

    // Verify Station Ethernet works after AWDL ROC coexistence!
    uint8_t wifiEth[60]{};
    const uint8_t dst[6] = {0x02, 0x55, 0x66, 0x77, 0x88, 0x99};
    memcpy(wifiEth, dst, 6);
    memcpy(wifiEth + 6, pci.staMac, 6);
    wifiEth[12] = 0x08; wifiEth[13] = 0x00;
    memcpy(wifiEth + 14, "HomeAfterROC", 12);
    const Flow staFlow{machine.session.station().id(), {}};
    assert(machine.session.send(staFlow, now, wifiEth, sizeof(wifiEth)) == Offer::Queued);
    for (int i = 0; i < 6 && host.rxEth.empty(); ++i) stepAll(machine, radio, now, 5000, true);
    assert(host.rxEth.size() == 1 && memcmp(host.rxEth[0].data() + 14, "HomeAfterROC", 12) == 0);
    assert(pci.staMacRemoves == 0);

    assert(machine.shutdown(Cause::Requested) && dma.liveCount() == 0);
}

void testLinkedSameChannelRocCoexistence() {
    SimDma dma;
    SimBe200RocAir pci(dma);
    pci.deferRocNotif = false;
    pci.apChannel = 149;
    RadioState radio(makeAwdlRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    NullAuth auth;
    Machine machine(pci, dma, radio, core, counters, host, auth);

    uint64_t now = 3000000ULL;
    bootMachine(machine, pci, now);

    ScanPlan scan{};
    scan.method = ScanMethod::Active;
    scan.specified = 1;
    scan.channels[149] = 2;
    scan.deadlineUs = now + 2000000ULL;
    assert(machine.session.scan(1, scan, now));
    for (int i = 0; i < 6; ++i) { now += 5000; assert(machine.session.update(now)); }

    Join join{};
    memcpy(join.name, "BE200Home", 9);
    join.length = 9;
    join.protection = Protection::Open;
    assert(machine.session.join(2, join, now));
    bool sentBcn = false;
    for (int i = 0; i < 12 && !host.joinedFlag; ++i) {
        now += 5000;
        assert(machine.session.update(now));
        if (machine.mldState().isAssociated() && !sentBcn) {
            const auto bcn = pci.buildBeacon(149, "BE200Home");
            pci.injectAirFrame(149, bcn.data(), uint16_t(bcn.size()));
            sentBcn = true;
        }
    }
    assert(host.joinedFlag && machine.session.online());

    // While Station is associated, BE200 honestly declines exclusive 20 MHz ROC_CMD visits
    // so AWDL background announcements NEVER preempt Station VHT80/HE80 RX/TX (live: 5061 visits,
    // 4363 rxDiscarded, 448 ms TX stall). Station Ethernet continues uninterrupted.
    const uint64_t epoch = now;
    publishAwdlPlan(radio, pci, epoch, 149, 124, 3, 1);
    for (unsigned i = 1; i < 16; ++i) radio.proximity.plan.air.slots[i] = {0, 0};
    radio.proximity.plan.bitmap = 0x0001u;

    for (int i = 0; i < 16; ++i) stepAll(machine, radio, now, 1000);
    assert(pci.rocAdds == 0 && pci.auxStaAdds == 0 && !machine.isAwdlActive() &&
           "Linked Station must not be preempted by exclusive 20 MHz AWDL ROC_CMD");
    assert(pci.phy2Adds == 0 && pci.link3Adds == 0);

    uint8_t wifiEth[60]{};
    const uint8_t dst[6] = {0x02, 0x55, 0x66, 0x77, 0x88, 0x99};
    memcpy(wifiEth, dst, 6);
    memcpy(wifiEth + 6, pci.staMac, 6);
    wifiEth[12] = 0x08; wifiEth[13] = 0x00;
    memcpy(wifiEth + 14, "NoRocPreempt", 12);
    const Flow staFlow{machine.session.station().id(), {}};
    assert(machine.session.send(staFlow, now, wifiEth, sizeof(wifiEth)) == Offer::Queued);
    for (int i = 0; i < 6 && host.rxEth.empty(); ++i) stepAll(machine, radio, now, 2000);
    assert(host.rxEth.size() == 1 && memcmp(host.rxEth[0].data() + 14, "NoRocPreempt", 12) == 0);

    // Station leave tears down STA 0 in Linux IEEE80211_VIF_REMOVE_AP_AFTER_DISASSOC order
    // (MAC is_assoc=0 -> TXPATH_FLUSH -> SCD_REMOVE -> STA_REMOVE) and keeps MAC 0 resident.
    assert(machine.session.leave(Cause::Requested));
    for (int i = 0; i < 10 && !machine.session.idle(); ++i) stepAll(machine, radio, now, 2000, true);
    assert(machine.session.idle() && pci.rocAdds == 0 && pci.rocRemoves == 0 && pci.auxStaRemoves == 0);
    assert(pci.staMacRemoves == 0);

    // Once unassociated, standalone AWDL ROC_CMD resumes cleanly and runs 22 superframes (>132 HCMDs)
    // so CommandRing crosses capacity=128 (0x7f -> 0x80) without wrapping HBUS_TARG_WRPTR to 0.
    for (unsigned cycle = 1; cycle <= 22; ++cycle) {
        const uint32_t beforeAdds = pci.rocAdds;
        const uint64_t awStart = epoch + uint64_t(cycle) * 16ULL * 65536ULL;
        now = awStart;
        for (int i = 0; i < 10 && pci.rocAdds == beforeAdds; ++i) stepAll(machine, radio, now, 1000);
        assert(pci.rocAdds == beforeAdds + 1);
        now = awStart + 66000ULL;
        for (int i = 0; i < 6 && machine.isAwdlActive(); ++i) stepAll(machine, radio, now, 2000);
        assert(!machine.isAwdlActive() && !machine.isFaulted());
    }
    assert(pci.awdlMacAdds == 1 && pci.rocAdds == 22 && pci.rocRemoves == 22);
    assert(machine.cmdState().writeIndex() >= 140u && machine.cmdState().pending() == 0);

    assert(machine.shutdown(Cause::Requested) && dma.liveCount() == 0);
}

} // namespace

int main() {
    testStandaloneRocGatingAndGp2Clock();
    testStuckAuxTxFlushedOnRecallAndStationJoins();
    testLinkedSameChannelRocCoexistence();
    printf("BE200 WA_AWDL ROC_CMD + TXPATH_FLUSH + Station coexistence simulation PASSED\n");
    return 0;
}

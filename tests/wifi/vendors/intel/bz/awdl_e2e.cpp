// Full end-to-end -DWA_AWDL simulation wiring BE200 c110 Machine (DiscoveryPort + VisitPort +
// DirectPort + AwdlController + Gp2RxClock + dedicated direct TXQ 2) into WhateverAir's real
// shared Coordinator + DiscoveryWork + DirectWork + discovery.rs + control.rs + wifi.rs:
// 1) Offline standalone AWDL on ch 149 80 MHz (PHY 2 own + LINK 3 + STA 10 + TLC v6 + GP2 clock +
//    announcement TX + peer MI RX + bidirectional AWDL IPv6 data + consecutive-slot reuse).
// 2) Linked cross-channel MCC: Wi-Fi AP on ch 36 (PHY 0) + AWDL visit on ch 149 80 MHz (PHY 2 own)
//    -> bidirectional AWDL data -> clean off-home teardown -> Wi-Fi ch 36 Ethernet resumes intact.
// 3) Linked same-channel home: Wi-Fi AP on ch 149 + AWDL on ch 149 -> LINK 3 shares Station PHY 0
//    (zero PHY 2 created!) -> bidirectional AWDL data -> clean teardown before PHY 0 removal & shutdown.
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

class SimBe200AwdlAir final : public Pci {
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
    };
    SimTxq txqs[12]{};
    uint32_t nextQid = 32;
    uint32_t nextInitPtr = 5;

public:
    const uint8_t apBssid[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
    const uint8_t staMac[6] = {0x02, 0xbe, 0x20, 0x00, 0x00, 0x77};
    const uint8_t awdlMac[6] = {0x02, 0xbe, 0x20, 0xaa, 0xbb, 0x01};
    const uint8_t peerMac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x99};
    const uint8_t awdlBssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    uint8_t apChannel = 36;
    uint8_t activeAwdlChannel = 149;

    unsigned rxDoorbells = 0;
    unsigned staMacRemoves = 0;
    unsigned awdlMacAdds = 0;
    unsigned awdlMacRemoves = 0;
    unsigned auxStaAdds = 0;
    unsigned auxStaRemoves = 0;
    unsigned phy2Adds = 0;
    unsigned phy2Removes = 0;
    unsigned link3AddsOnPhy0 = 0;
    unsigned link3AddsOnPhy2 = 0;
    unsigned link3Removes = 0;
    unsigned phy0Removes = 0;
    bool link3ActiveWhenPhy0Removed = false;
    uint32_t link3BoundPhy = 0xffffffffu;
    bool link3CurrentlyActive = false;
    unsigned tlcConfigs = 0;
    TlcConfigCmdV6 lastTlc{};
    std::vector<CapturedDirectTx> directTx;
    unsigned announcementsTx = 0;
    unsigned directDataTx = 0;
    bool echoDirectData = true;
    uint16_t peerDataSeq = 1;

    explicit SimBe200AwdlAir(SimDma &d) : dma(d) {
        regs[csr::hwRev / 4] = (uint32_t(csr::macTypeGl) << 4) | 0x2u;
        regs[csr::hwRfId / 4] = (uint32_t(csr::rfTypeFm) << 12) | 0x2u;
        regs[csr::gpCntrl / 4] = csr::gpHwRfKillSw;
        regs[csr::macAddr0Otp / 4] = (uint32_t(staMac[0]) << 24) | (uint32_t(staMac[1]) << 16) |
                                     (uint32_t(staMac[2]) << 8) | uint32_t(staMac[3]);
        regs[csr::macAddr1Otp / 4] = (uint32_t(staMac[4]) << 8) | uint32_t(staMac[5]);
    }

    void raiseAliveIrq() { regs[csr::intStatus / 4] |= csr::intBitAlive; }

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

        // BZ hardware ALWAYS uses 4-byte CmdHeader for all RX packets.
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
        desc.rateNFlags = rate_v2::modHe | rate_v2::nssMskV2 | (2u << rate_v2::chanWidthPos) | rate_v2::antAb;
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
            TfhTfd tfd{};
            memcpy(&tfd, tfds + cmdReadPtr * sizeof(TfhTfd), sizeof(tfd));
            const auto tfdBytes = readTfd(dma, tfd);
            const uint8_t *buf = tfdBytes.data();
            CmdHeaderWide wh{};
            memcpy(&wh, buf, sizeof(wh));
            // BE200 FW red lines: NEVER issue AUX ROC (0x03/0x0e) or raw legacy group 0x00 on wire!
            assert(!(wh.groupId == mld_cmd::grpMacConf && wh.cmd == 0x0e));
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
                             scd.u.add.tfdqDramAddr, scd.u.add.bcDramAddr, initPtr};
                    TxQueueCfgRsp rsp{uint16_t(qid), 0, uint16_t(initPtr), 0};
                    injectRx(wh.groupId, wh.cmd, 0, wh.sequence,
                             reinterpret_cast<const uint8_t *>(&rsp), sizeof(rsp));
                } else if (scd.operation == scd_queue_op::remove) {
                    bool found = false;
                    for (auto &q : txqs) {
                        if (q.active && q.staMask == scd.u.remove.staMask && q.tid == scd.u.remove.tid) {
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
                cmdReadPtr = (cmdReadPtr + 1u) % CommandRing::capacity;
                continue;
            }

            uint32_t ok = 0;
            assert(wh.groupId != cmdGroupLegacy &&
                   "BE200 firmware rejects wide HCMDs with group_id == 0 (UMAC 0x20000038)");
            injectRx(wh.groupId, wh.cmd, 0, wh.sequence, reinterpret_cast<const uint8_t *>(&ok), 4);

            if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::phyConfig) {
                injectRx(mld_cmd::grpLegacy, mld_cmd::initCompleteNotif, 0, seqRxNotificationBit, nullptr, 0);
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
                for (const auto &q : txqs) {
                    assert(!(q.active && (q.staMask & (1u << rm.staId))) &&
                           "All TVQM queues for STA must be removed BEFORE STA_REMOVE");
                }
                if (rm.staId == awdl_id::auxStaId) ++auxStaRemoves;
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::macConfig) {
                MacConfigCmd mc{};
                memcpy(&mc, buf + sizeof(wh), sizeof(mc));
                if (mc.action == uint32_t(CtxtAction::Add)) {
                    assert(mc.client.isAssoc == 0 && mc.client.assocId == 0);
                }
                if (mc.action == uint32_t(CtxtAction::Remove)) {
                    assert(mc.macType == 0 && mc.filterFlags == 0);
                }
                if (mc.idAndColor == 0 && mc.action == uint32_t(CtxtAction::Remove)) ++staMacRemoves;
                if (mc.idAndColor == awdl_id::macId) {
                    if (mc.action == uint32_t(CtxtAction::Add)) {
                        assert(mc.macType == mac_type::bssSta);
                        ++awdlMacAdds;
                    }
                    if (mc.action == uint32_t(CtxtAction::Remove)) ++awdlMacRemoves;
                }
            } else if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::phyContext) {
                PhyContextCmd pc{};
                memcpy(&pc, buf + sizeof(wh), sizeof(pc));
                assert(pc.lmacId == 0u);
                if (pc.idAndColor == 0 && pc.action == uint32_t(CtxtAction::Remove)) {
                    ++phy0Removes;
                    if (link3CurrentlyActive) link3ActiveWhenPhy0Removed = true;
                }
                if (pc.idAndColor == awdl_id::ownPhyId) {
                    if (pc.action == uint32_t(CtxtAction::Add)) ++phy2Adds;
                    if (pc.action == uint32_t(CtxtAction::Remove)) ++phy2Removes;
                }
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::linkConfig) {
                LinkConfigCmd lc{};
                memcpy(&lc, buf + sizeof(wh), sizeof(lc));
                assert(lc.shortSlot <= 1u && "LINK_CONFIG_CMD short_slot must be boolean 0/1");
                if (lc.action == uint32_t(CtxtAction::Add)) {
                    assert(lc.phyId == 0xffffffffu && lc.active == 0 && lc.modifyMask == 0);
                    if (lc.linkId == awdl_id::linkId) {
                        link3BoundPhy = 0xffffffffu;
                        link3CurrentlyActive = false;
                    }
                }
                if (lc.linkId == awdl_id::linkId) {
                    assert((lc.modifyMask & link_modify::beaconTiming) == 0 &&
                           "Unassociated AWDL link must never set LINK_CONTEXT_MODIFY_BEACON_TIMING");
                    if (lc.action == uint32_t(CtxtAction::Modify)) {
                        if (!link3CurrentlyActive && lc.active == 0u) {
                            link3BoundPhy = lc.phyId;
                        } else if (!link3CurrentlyActive && lc.active == 1u) {
                            assert(link3BoundPhy != 0xffffffffu &&
                                   "AWDL LINK 3 must bind phyId while inactive before activating");
                            link3CurrentlyActive = true;
                            if (link3BoundPhy == 0) ++link3AddsOnPhy0;
                            else if (link3BoundPhy == awdl_id::ownPhyId) ++link3AddsOnPhy2;
                        } else if (link3CurrentlyActive && lc.active == 0u) {
                            link3CurrentlyActive = false;
                        }
                    } else if (lc.action == uint32_t(CtxtAction::Remove)) {
                        assert(!link3CurrentlyActive && lc.phyId == 0xffffffffu);
                        link3BoundPhy = 0xffffffffu;
                        ++link3Removes;
                    }
                }
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::staConfig) {
                StaCfgCmd sc{};
                memcpy(&sc, buf + sizeof(wh), sizeof(sc));
                if (sc.linkMask == (1u << awdl_id::linkId)) {
                    // Single primary AWDL peer STA 10 invariant!
                    assert(sc.staId == awdl_id::primaryStaId);
                }
            } else if (wh.groupId == awdl_cmd::grpDataPath && wh.cmd == awdl_cmd::tlcConfig) {
                assert(wh.length == sizeof(TlcConfigCmdV6));
                TlcConfigCmdV6 tmp{};
                memcpy(&tmp, buf + sizeof(wh), sizeof(tmp));
                if (tmp.staMask == (1u << awdl_id::primaryStaId)) {
                    lastTlc = tmp;
                    ++tlcConfigs;
                }
            } else if (wh.groupId == scan_cmd::grpLong && wh.cmd == scan_cmd::scanReqUmac) {
                ScanReqUmacV18 req{};
                memcpy(&req, buf + sizeof(wh), sizeof(req));
                assert(req.uid < 4u);
                const auto bcn = buildBeacon(apChannel, "BE200Home");
                injectAirFrame(apChannel, bcn.data(), uint16_t(bcn.size()));
                ScanCompleteUmac comp{};
                comp.uid = req.uid;
                comp.status = 1; // IWL_SCAN_OFFLOAD_COMPLETED (fw/api/scan.h:184)
                injectRx(scan_cmd::grpLegacy, scan_cmd::scanCompleteUmac, 0, seqRxNotificationBit,
                         reinterpret_cast<const uint8_t *>(&comp), sizeof(comp));
            }
            cmdReadPtr = (cmdReadPtr + 1u) % CommandRing::capacity;
        }
    }

    void handleTxQueue(uint32_t qid, uint32_t nextWrite) {
        SimTxq *q = nullptr;
        for (auto &cand : txqs) {
            if (cand.active && cand.qid == qid) { q = &cand; break; }
        }
        assert(q != nullptr);
        if (q->staMask == (1u << 0)) handleStationTx(*q, nextWrite);
        else handleDirectTx(*q, nextWrite);
    }

    void handleStationTx(SimTxq &q, uint32_t nextWrite) {
        const auto *tfds = dma.lookupMut(q.tfdDma, TxQueue::capacity * sizeof(TfhTfd));
        const auto *bcTbl = dma.lookupMut(q.bcDma, TxQueue::bcTblBytes);
        while (q.readPtr != nextWrite) {
            TfhTfd tfd{};
            memcpy(&tfd, tfds + q.readPtr * sizeof(TfhTfd), sizeof(tfd));
            const auto tfdBytes = readTfd(dma, tfd);
            const uint8_t *buf = tfdBytes.data();
            CmdHeader hdr{};
            TxCmdV12 tc{};
            memcpy(&hdr, buf, sizeof(hdr));
            memcpy(&tc, buf + sizeof(hdr), sizeof(tc));
            uint16_t bcEnt = 0;
            memcpy(&bcEnt, bcTbl + q.readPtr * sizeof(uint16_t), sizeof(bcEnt));
            assert(bcEnt == uint16_t(tc.len & 0x3fffu));
            const uint32_t mh = ((tc.offloadAssist >> 8) & 0x1fu) * 2u;
            const uint32_t pad = (tc.offloadAssist & (1u << 13)) ? 2u : 0u;
            const uint8_t *raw = buf + sizeof(hdr) + sizeof(tc);
            std::vector<uint8_t> dot11(raw, raw + mh);
            dot11.insert(dot11.end(), raw + mh + pad, raw + tc.len + pad);

            TxRespV9 rsp{};
            rsp.frameCount = 1;
            rsp.txQueue = uint16_t(q.qid);
            rsp.status.status = tx_status::success;
            rsp.status.sequence = hdr.sequence;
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
            q.readPtr = (q.readPtr + 1u) % TxQueue::capacity;
        }
    }

    void handleDirectTx(SimTxq &q, uint32_t nextWrite) {
        const auto *tfds = dma.lookupMut(q.tfdDma, TxQueue::capacity * sizeof(TfhTfd));
        const auto *bcTbl = dma.lookupMut(q.bcDma, TxQueue::bcTblBytes);
        while (q.readPtr != nextWrite) {
            TfhTfd tfd{};
            memcpy(&tfd, tfds + q.readPtr * sizeof(TfhTfd), sizeof(tfd));
            const auto tfdBytes = readTfd(dma, tfd);
            const uint8_t *buf = tfdBytes.data();
            CmdHeader hdr{};
            TxCmdV12 tc{};
            memcpy(&hdr, buf, sizeof(hdr));
            memcpy(&tc, buf + sizeof(hdr), sizeof(tc));
            uint16_t bcEnt = 0;
            memcpy(&bcEnt, bcTbl + q.readPtr * sizeof(uint16_t), sizeof(bcEnt));
            assert(bcEnt == uint16_t(tc.len & 0x3fffu));
            assert((tc.flags & tx_flags::encryptDis) != 0 && "AWDL frames must never request HW cipher");

            const uint32_t mh = ((tc.offloadAssist >> 8) & 0x1fu) * 2u;
            const uint32_t pad = (tc.offloadAssist & (1u << 13)) ? 2u : 0u;
            const uint8_t *raw = buf + sizeof(hdr) + sizeof(tc);
            std::vector<uint8_t> dot11(raw, raw + mh);
            dot11.insert(dot11.end(), raw + mh + pad, raw + tc.len + pad);
            directTx.push_back({tc.flags, tc.rateNFlags, dot11});

            TxRespV9 rsp{};
            rsp.frameCount = 1;
            rsp.txQueue = uint16_t(q.qid);
            rsp.status.status = tx_status::success;
            rsp.status.sequence = hdr.sequence;
            injectRx(cmdGroupLegacy, data_cmd::txCmd, 0, hdr.sequence,
                     reinterpret_cast<const uint8_t *>(&rsp), sizeof(rsp));

            if (dot11[0] == 0xd0) {
                assert(q.staMask == (1u << awdl_id::auxStaId) && q.tid == txq_tid::aux);
                ++announcementsTx;
            } else if ((dot11[0] == 0x08 || dot11[0] == 0x88) && !(dot11[1] & 3u) &&
                       dot11.size() >= mh + 16) {
                assert(q.staMask == (1u << awdl_id::primaryStaId) && q.tid == txq_tid::be);
                ++directDataTx;
                // Simulated iPhone peer echoes AWDL IPv6 data frame back (swap DA/SA, keep AWDL BSSID)!
                if (echoDirectData && dot11.size() >= mh + 16 + 40) {
                    std::vector<uint8_t> echo = dot11;
                    memcpy(echo.data() + 4, awdlMac, 6);
                    memcpy(echo.data() + 10, peerMac, 6);
                    memcpy(echo.data() + 16, awdlBssid, 6);
                    // Swap IPv6 src/dst (fe80::) while keeping UDP pseudo-header checksum invariant.
                    uint8_t *ip = echo.data() + mh + 16;
                    uint8_t tmp[16];
                    memcpy(tmp, ip + 8, 16);
                    memcpy(ip + 8, ip + 24, 16);
                    memcpy(ip + 24, tmp, 16);
                    const uint16_t seq = peerDataSeq++;
                    echo[22] = uint8_t((seq & 0x0fu) << 4);
                    echo[23] = uint8_t((seq >> 4) & 0xffu);
                    injectAirFrame(activeAwdlChannel, echo.data(), uint16_t(echo.size()));
                }
            }
            q.readPtr = (q.readPtr + 1u) % TxQueue::capacity;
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

void bootMachine(Machine &machine, SimBe200AwdlAir &pci, uint64_t &now) {
    static uint8_t iml[64]{0x11}, lmac0[64]{0x22}, umac0[64]{0x33};
    static uint8_t p0[16]{0xaa}, p1[32]{0xbb};
    FirmwareChunk lmac[1] = {{0x00200000, lmac0, sizeof(lmac0)}};
    FirmwareChunk umac[1] = {{0x00c00000, umac0, sizeof(umac0)}};
    BootImages imgs{iml, sizeof(iml), lmac, 1, umac, 1, nullptr, 0};
    PnvmChunks pnvm{p0, sizeof(p0), p1, sizeof(p1)};

    assert(machine.start(imgs, pnvm, 64));
    assert(pci.rxDoorbells == 0 && !machine.aliveIrqObserved());
    pci.raiseAliveIrq();
    now += 1000;
    assert(machine.session.update(now));
    assert(machine.aliveIrqObserved() && pci.rxDoorbells == 1);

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

void publishAwdlPlan(RadioState &radio, const SimBe200AwdlAir &pci, uint64_t epoch,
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

void registerPeer(RadioState &radio, const SimBe200AwdlAir &pci, uint8_t channel, uint64_t now) {
    auto &q = radio.proximity.data.wanted[0];
    q = {};
    memcpy(q.destination.bytes, pci.peerMac, 6);
    q.key = 1;
    q.lifetime = 1;
    q.since = now;
    q.admitted = true;
    q.count = 16;
    for (unsigned i = 0; i < 16; ++i) q.slots[i] = channel;
    // Advertise 2x2 VHT80 peer capability (HT + VHT MCS 0-9).
    q.caps.htValid = 2;
    q.caps.htCap = 0x01ef;
    q.caps.htMcs[0] = 0xff;
    q.caps.htMcs[1] = 0xff;
    q.caps.htAmpdu = 0x1b;
    q.caps.vhtValid = 1;
    q.caps.vhtCap = 0x338001b0;
    q.caps.vhtRx = 0xfffa;
    q.caps.vhtTx = 0xfffa;
}

void injectPeerMi(SimBe200AwdlAir &pci, uint64_t epoch, uint64_t atUs, uint8_t channel,
                  uint8_t opClass, uint32_t gp2) {
    Announcement ann{};
    memcpy(ann.local, pci.peerMac, 6);
    memcpy(ann.master, pci.awdlMac, 6);
    memcpy(ann.bssid, pci.awdlBssid, 6);
    ann.primary = channel;
    ann.kind = 3; // MI
    ann.timing = {epoch, 0, 16, 4, 4, 16, 0};
    for (unsigned i = 0; i < 16; ++i) ann.slots[i] = {channel, opClass};
    uint8_t mi[34] = {24, 28, 0};
    mi[31] = 7;
    uint8_t frame[512]{};
    const size_t n = wa_awdl_write(&ann, atUs, mi, sizeof(mi), frame, sizeof(frame));
    assert(n >= 30);
    pci.injectAirFrame(channel, frame, uint16_t(n), gp2);
}

std::vector<uint8_t> makeIpv6AwdlEth(const uint8_t *dst, const uint8_t *src, const char *tag) {
    // 14 B Ethernet + 40 B IPv6 (fe80:: -> fe80::, NextHdr=UDP 17) + 8 B UDP + 12 B payload = 74 B.
    constexpr uint16_t udpLen = 20;
    std::vector<uint8_t> pkt(14 + 40 + udpLen, 0);
    memcpy(pkt.data(), dst, 6);
    memcpy(pkt.data() + 6, src, 6);
    pkt[12] = 0x86; pkt[13] = 0xdd; // IPv6 EtherType
    uint8_t *ip = pkt.data() + 14;
    ip[0] = 0x60;                   // IPv6 version 6
    ip[4] = uint8_t(udpLen >> 8);
    ip[5] = uint8_t(udpLen & 0xffu);
    ip[6] = 17;                     // UDP
    ip[7] = 64;                     // Hop limit
    ip[8] = 0xfe; ip[9] = 0x80; ip[23] = 0x01; // src fe80::1
    ip[24] = 0xfe; ip[25] = 0x80; ip[39] = 0x02; // dst fe80::2
    uint8_t *udp = ip + 40;
    udp[0] = 0x22; udp[1] = 0x3d;   // src port 8765
    udp[2] = 0x22; udp[3] = 0x3e;   // dst port 8766
    udp[4] = uint8_t(udpLen >> 8);
    udp[5] = uint8_t(udpLen & 0xffu);
    const size_t tlen = strlen(tag);
    memcpy(udp + 8, tag, tlen < 12 ? tlen : 12);
    return pkt;
}

void stepAll(Machine &machine, RadioState &radio, uint64_t &now, uint64_t deltaUs = 2000) {
    now += deltaUs;
    assert(machine.session.update(now));
    assert(static_cast<Runtime &>(machine.session).discovery(false, machine.session.stationAddress(), nullptr));
    // Simulate frontend publishing opened AWDL window (event 41) so DirectWork transmits!
    if (radio.proximity.opening) {
        radio.proximity.window.published = true;
        radio.proximity.opening = false;
    }
    if (radio.proximity.finished) {
        radio.proximity.finished = 0;
    }
}

void testOfflineStandaloneAwdl() {
    SimDma dma;
    SimBe200AwdlAir pci(dma);
    RadioState radio(makeAwdlRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    NullAuth auth;
    Machine machine(pci, dma, radio, core, counters, host, auth);

    uint64_t now = 1000000ULL;
    bootMachine(machine, pci, now);

    // Activate standalone AWDL on ch 149 (80 MHz, OpClass 128).
    const uint64_t epoch = now;
    publishAwdlPlan(radio, pci, epoch, 149, 128, 1, 1);
    registerPeer(radio, pci, 149, now);

    // Step until virtual BSS_STA MAC 2 + PHY 2 + LINK 3 are up and window opens.
    for (int i = 0; i < 8 && !radio.proximity.window.published; ++i) {
        stepAll(machine, radio, now, 1000);
    }
    assert(pci.awdlMacAdds == 1 && pci.auxStaAdds == 1 && pci.phy2Adds == 1 && pci.link3AddsOnPhy2 == 1);
    assert(radio.proximity.window.published && radio.proximity.window.channel == 149);
    assert(machine.awdlState().channel() == ChannelSpec(5, 149, 155, 80));

    // Inject two peer MI announcements with GP2 ticks -> verifies Gp2RxClock Mapped calibration + batch delivery!
    injectPeerMi(pci, epoch, now, 149, 128, 500000u);
    stepAll(machine, radio, now, 1000);
    assert(radio.proximity.count >= 1);
    assert(radio.proximity.batch[0].moment.source == RxMoment::Arrival);
    radio.proximity.count = 0;

    injectPeerMi(pci, epoch, now + 1000, 149, 128, 501000u);
    stepAll(machine, radio, now, 1200);
    assert(radio.proximity.count >= 1);
    assert(radio.proximity.batch[0].moment.source == RxMoment::Mapped);
    radio.proximity.count = 0;

    // Queue outbound IPv6 AWDL direct data -> verify STA 10 + TLC v6 + TXQ 2 + decap RX!
    const auto eth = makeIpv6AwdlEth(pci.peerMac, pci.awdlMac, "AWDL_SOLO!");
    MacAddress peerAddr{};
    memcpy(peerAddr.bytes, pci.peerMac, 6);
    assert(radio.proximity.data.outgoing.push(DirectKind::Data, peerAddr, 1, 1, 1, 1,
                                              now + 500000ULL, eth.data(), unsigned(eth.size())));
    for (int i = 0; i < 12 && radio.proximity.data.received == 0; ++i) {
        stepAll(machine, radio, now, 1000);
    }
    assert(pci.announcementsTx >= 1 && pci.directDataTx >= 1);
    assert(pci.tlcConfigs >= 1 && pci.lastTlc.staMask == (1u << awdl_id::primaryStaId) &&
           pci.lastTlc.maxChWidth == tlc_cw::mhz80 && pci.lastTlc.maxMpduLen == awdl_id::maxMpduLen);
    // Data frame to active STA 10 uses FW TLC (cmdRate cleared), while announcements set cmdRate!
    bool sawTlcData = false;
    bool sawCmdRateAnn = false;
    for (const auto &tx : pci.directTx) {
        if (tx.dot11[0] == 0xd0 && (tx.flags & tx_flags::cmdRate)) sawCmdRateAnn = true;
        if ((tx.dot11[0] == 0x08 || tx.dot11[0] == 0x88) && !(tx.flags & tx_flags::cmdRate)) sawTlcData = true;
    }
    assert(sawTlcData && sawCmdRateAnn);
    assert(radio.proximity.data.received == 1);
    assert(memcmp(radio.proximity.data.input[0].bytes + 62, "AWDL_SOLO!", 10) == 0);

    // Advance into the NEXT 65.536 ms slot: standalone tuning MUST reuse PHY 2 without extra PHY_CONTEXT ADD!
    const unsigned phyAddsBefore = pci.phy2Adds;
    now = epoch + 65536ULL + 1000ULL;
    for (int i = 0; i < 8; ++i) stepAll(machine, radio, now, 1000);
    assert(pci.phy2Adds == phyAddsBefore && "Consecutive standalone slot must reuse PHY 2");

    assert(machine.shutdown(Cause::Requested));
    assert(pci.awdlMacRemoves == 1 && pci.auxStaRemoves == 1 && pci.staMacRemoves == 1 && dma.liveCount() == 0);
}

void testLinkedCrossChannelMccAndSameChannelHome() {
    // --- Scenario 2: Cross-channel MCC (Wi-Fi on ch 36 + AWDL on ch 149 80 MHz) ---
    {
        SimDma dma;
        SimBe200AwdlAir pci(dma);
        pci.apChannel = 36;
        pci.activeAwdlChannel = 149;
        RadioState radio(makeAwdlRegion());
        Control core{};
        assert(core.apply(Step::Init, 1));
        Counters counters{};
        SimHost host;
        NullAuth auth;
        Machine machine(pci, dma, radio, core, counters, host, auth);

        uint64_t now = 2000000ULL;
        bootMachine(machine, pci, now);

        // Scan & join Wi-Fi AP on ch 36.
        ScanPlan scan{};
        scan.method = ScanMethod::Active;
        scan.specified = 1;
        scan.channels[36] = 2;
        scan.deadlineUs = now + 2000000ULL;
        assert(machine.session.scan(1, scan, now));
        for (int i = 0; i < 6; ++i) { now += 5000; assert(machine.session.update(now)); }
        assert(host.scanDone);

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
                const auto bcn = pci.buildBeacon(36, "BE200Home");
                pci.injectAirFrame(36, bcn.data(), uint16_t(bcn.size()));
                sentBcn = true;
            }
        }
        assert(host.joinedFlag && machine.session.online());

        // Start AWDL on ch 149 80 MHz in slot 0 only (slots 1..15 idle) so the MCC visit
        // naturally ends and returns home to ch 36 while AWDL MAC 2 remains enabled!
        const uint64_t epoch = now;
        publishAwdlPlan(radio, pci, epoch, 149, 128, 2, 1);
        for (unsigned i = 1; i < 16; ++i) radio.proximity.plan.air.slots[i] = {0, 0};
        radio.proximity.plan.bitmap = 0x0001u;
        registerPeer(radio, pci, 149, now);
        for (unsigned i = 1; i < 16; ++i) radio.proximity.data.wanted[0].slots[i] = 0;

        for (int i = 0; i < 10 && !radio.proximity.window.published; ++i) {
            stepAll(machine, radio, now, 1000);
        }
        assert(radio.proximity.window.published && radio.proximity.window.channel == 149);
        assert(pci.phy2Adds == 1 && pci.link3AddsOnPhy2 == 1 && pci.link3AddsOnPhy0 == 0);

        // Exchange direct AWDL data on ch 149 during off-home MCC visit!
        injectPeerMi(pci, epoch, now, 149, 128, 600000u);
        stepAll(machine, radio, now, 1000);
        const auto ethAwdl = makeIpv6AwdlEth(pci.peerMac, pci.awdlMac, "AWDL_MCC!!");
        MacAddress peerAddr{};
        memcpy(peerAddr.bytes, pci.peerMac, 6);
        assert(radio.proximity.data.outgoing.push(DirectKind::Data, peerAddr, 2, 2, 1, 2,
                                                  now + 500000ULL, ethAwdl.data(), unsigned(ethAwdl.size())));
        for (int i = 0; i < 12 && radio.proximity.data.received == 0; ++i) {
            stepAll(machine, radio, now, 1000);
        }
        assert(radio.proximity.data.received == 1);
        assert(memcmp(radio.proximity.data.input[0].bytes + 62, "AWDL_MCC!!", 10) == 0);

        // Advance past slot 0 end while AWDL plan stays enabled: finishVisit() MUST release
        // off-home PHY 2 + LINK 3 while keeping AWDL MAC 2 active!
        now = epoch + 66000ULL;
        for (int i = 0; i < 8; ++i) stepAll(machine, radio, now, 2000);
        assert(machine.awdlState().hasIdentity() && !machine.awdlState().hasLink() &&
               !machine.awdlState().usesOwnPhy());
        assert(pci.phy2Removes == 1 && pci.link3Removes == 1);
        assert(pci.staMacRemoves == 0 && machine.session.online());

        // Verify Wi-Fi ch 36 Ethernet still works seamlessly after MCC excursion!
        uint8_t wifiEth[60]{};
        const uint8_t dst[6] = {0x02, 0x55, 0x66, 0x77, 0x88, 0x99};
        memcpy(wifiEth, dst, 6);
        memcpy(wifiEth + 6, pci.staMac, 6);
        wifiEth[12] = 0x08; wifiEth[13] = 0x00;
        memcpy(wifiEth + 14, "HomeAfterMCC", 12);
        const Flow staFlow{machine.session.station().id(), {}};
        assert(machine.session.send(staFlow, now, wifiEth, sizeof(wifiEth)) == Offer::Queued);
        for (int i = 0; i < 6 && host.rxEth.empty(); ++i) {
            now += 5000;
            assert(machine.session.update(now));
        }
        assert(host.rxEth.size() == 1 && memcmp(host.rxEth[0].data() + 14, "HomeAfterMCC", 12) == 0);
        assert(machine.shutdown(Cause::Requested) && dma.liveCount() == 0);
    }

    // --- Scenario 3: Same-channel Home (Wi-Fi on ch 149 + AWDL on ch 149 -> shares PHY 0!) ---
    {
        SimDma dma;
        SimBe200AwdlAir pci(dma);
        pci.apChannel = 149;
        pci.activeAwdlChannel = 149;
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

        // AWDL on same ch 149 (home sharing, 20 MHz matching open AP home width -> shares PHY 0!).
        const uint64_t epoch = now;
        publishAwdlPlan(radio, pci, epoch, 149, 124, 3, 1);
        registerPeer(radio, pci, 149, now);

        for (int i = 0; i < 10 && !radio.proximity.window.published; ++i) {
            stepAll(machine, radio, now, 1000);
        }
        assert(radio.proximity.window.published && radio.proximity.window.channel == 149);

        injectPeerMi(pci, epoch, now, 149, 124, 700000u);
        stepAll(machine, radio, now, 1000);
        const auto ethHome = makeIpv6AwdlEth(pci.peerMac, pci.awdlMac, "AWDL_HOME!");
        MacAddress peerAddr{};
        memcpy(peerAddr.bytes, pci.peerMac, 6);
        assert(radio.proximity.data.outgoing.push(DirectKind::Data, peerAddr, 3, 3, 1, 3,
                                                  now + 500000ULL, ethHome.data(), unsigned(ethHome.size())));
        for (int i = 0; i < 12 && radio.proximity.data.received == 0; ++i) {
            stepAll(machine, radio, now, 1000);
        }
        assert(radio.proximity.data.received == 1);
        assert(memcmp(radio.proximity.data.input[0].bytes + 62, "AWDL_HOME!", 10) == 0);
        // MUST have shared Station PHY 0 with ZERO PHY 2 created!
        assert(pci.phy2Adds == 0 && pci.link3AddsOnPhy0 == 1 && pci.link3AddsOnPhy2 == 0);

        // Station leave MUST tear down LINK 3 BEFORE removing Station PHY 0!
        assert(machine.session.leave(Cause::Requested));
        for (int i = 0; i < 8 && !machine.session.idle(); ++i) {
            stepAll(machine, radio, now, 2000);
        }
        assert(machine.session.idle() && pci.phy0Removes == 1 && !pci.link3ActiveWhenPhy0Removed);
        assert(pci.staMacRemoves == 0);

        assert(machine.shutdown(Cause::Requested) && dma.liveCount() == 0);
    }
}

} // namespace

int main() {
    testOfflineStandaloneAwdl();
    testLinkedCrossChannelMccAndSameChannelHome();
    printf("BE200 WA_AWDL end-to-end (Offline + Cross-Channel MCC + Same-Channel Home) PASSED\n");
    return 0;
}

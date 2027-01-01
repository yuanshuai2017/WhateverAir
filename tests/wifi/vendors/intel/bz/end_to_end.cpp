// End-to-end offline simulation connecting BE200 c110 hardware components through WhateverAir's real
// shared Rust core + protocols + Coordinator/Client state machines:
// 1) Boot -> ALIVE -> PNVM -> persistent MAC 0 -> scan -> Open AP join -> bidirectional Ethernet ->
//    leave preserving MAC 0 -> Private MAC rotation -> clean leak-free shutdown.
// 2) WPA2-Personal CCMP-128 + WMM QoS: 4-way handshake -> PTK/GTK (with NO_TX) -> QoS TX (2-byte
//    alignment pad + offload_assist + encryptDis cleared) -> hardware-decrypted CCMP RX (8-byte ExtIV
//    parsing & stripping + PN replay rejection + bad MIC rejection) -> dynamic WMM contention update.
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
    uint64_t nextIo = 0x70000000ULL;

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

struct TxCapture {
    uint16_t seq;
    uint16_t flags;
    uint32_t offloadAssist;
    uint16_t cmdLen;
    std::vector<uint8_t> dot11; // unpadded 802.11 frame reconstructed per offload_assist
};

struct SecKeyCapture {
    uint32_t action;
    uint32_t keyId;
    uint32_t keyFlags;
    uint8_t key[16];
};

// Independent simulated BE200 card + over-the-air AP responder (Open or WPA2-Personal + WMM).
class SimBe200Air final : public Pci {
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
    uint64_t nextApPn = 10;
    uint32_t sramReadAddr = 0;
    struct SramWord { uint32_t addr; uint32_t value; };
    std::vector<SramWord> sramWords;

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
    uint32_t nextInitPtr = 3;

public:
    const uint8_t apBssid[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
    const uint8_t staMac[6] = {0x02, 0xbe, 0x20, 0x00, 0x00, 0x77};
    bool secureAp = false;
    bool wmmAp = false;
    bool useBaNotifForQos = false;
    bool assertOnPhyCfg = false;
    uint8_t wmmCount = 0;
    bool kickSeen = false;
    bool romStartSeen = false;
    bool pnvmKicked = false;
    bool swResetSeen = false;
    bool fhIntCleared = false;
    const Machine *observer = nullptr;
    unsigned rxDoorbells = 0;
    bool initExtSeen = false;
    bool phyCfgSeen = false;
    bool mccUpdateSeen = false;
    bool txAntSeen = false;
    bool socCfgSeen = false;
    bool rfhQueueSeen = false;
    bool scanCfgSeen = false;
    bool powerTableSeen = false;
    unsigned scdAddCount = 0;
    unsigned scdRemoveCount = 0;
    unsigned qosDataTxCount = 0;
    unsigned qosVoTxCount = 0;
    unsigned mgmtTxCount = 0;
    unsigned macRemoveCount = 0;
    unsigned macAddCount = 0;
    bool staMacAssoc = false;
    uint32_t link0BoundPhy = 0xffffffffu;
    bool link0Active = false;
    unsigned linkModifyCount = 0;
    unsigned staTlcCount = 0;
    unsigned sessionProtAddCount = 0;
    unsigned sessionProtRemoveCount = 0;
    bool sessionProtActive = false;
    uint32_t lastStaMfp = 0;
    LinkConfigCmd lastLinkModify{};
    std::vector<SecKeyCapture> secKeys;
    std::vector<TxCapture> txFrames;

    explicit SimBe200Air(SimDma &d) : dma(d) {
        regs[csr::hwRev / 4] = (uint32_t(csr::macTypeGl) << 4) | 0x2u;
        regs[csr::hwRfId / 4] = (uint32_t(csr::rfTypeFm) << 12) | 0x2u;
        regs[csr::gpCntrl / 4] = csr::gpHwRfKillSw;
        regs[csr::macAddr0Otp / 4] = (uint32_t(staMac[0]) << 24) | (uint32_t(staMac[1]) << 16) |
                                     (uint32_t(staMac[2]) << 8) | uint32_t(staMac[3]);
        regs[csr::macAddr1Otp / 4] = (uint32_t(staMac[4]) << 8) | uint32_t(staMac[5]);
    }

    void raiseAliveIrq() { regs[csr::intStatus / 4] |= csr::intBitAlive; }
    void raisePreBzBit25() { regs[csr::intStatus / 4] |= csr::intBitSwErr; }
    uint32_t reg(uint32_t offset) const { return regs[offset / 4]; }
    void setSram32(uint32_t addr, uint32_t val) {
        for (auto &w : sramWords) {
            if (w.addr == addr) { w.value = val; return; }
        }
        sramWords.push_back({addr, val});
    }

    static std::vector<uint8_t> readTfd(SimDma &d, const TfhTfd &tfd) {
        assert(tfd.numTbs >= 1 && tfd.numTbs <= 2 && tfd.tbs[0].len <= 20u);
        std::vector<uint8_t> out;
        for (uint16_t tb = 0; tb < tfd.numTbs; ++tb) {
            const uint8_t *seg = d.lookupMut(tfd.tbs[tb].addr, tfd.tbs[tb].len);
            assert(seg != nullptr);
            out.insert(out.end(), seg, seg + tfd.tbs[tb].len);
        }
        if (out.size() > 20u) assert(tfd.numTbs == 2 && tfd.tbs[0].len == 20u);
        else assert(tfd.numTbs == 1);
        return out;
    }

    bool openState() const { return isOpen; }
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

        // BZ hardware ALWAYS uses 4-byte CmdHeader for all RX packets (pcie/rx.c:1508-1545).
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
        regs[csr::intStatus / 4] |= csr::intBitFhRx;
        regs[csr::fhIntStatus / 4] |= 0x40030000u;
    }

    void injectAirFrame(uint8_t channel, const uint8_t *dot11, uint16_t len, uint32_t gp2 = 50000u,
                        uint32_t extraStatus = rx_status::secNone, bool addFcs = true,
                        bool addPadAfterIv = false) {
        std::vector<uint8_t> framed;
        if (addPadAfterIv) {
            const unsigned hdrLen = (dot11[0] == 0x88) ? 26u : 24u;
            const unsigned ivLen = (extraStatus & rx_status::decrypted) ? 8u : 0u;
            const unsigned split = hdrLen + ivLen;
            assert(split <= len);
            framed.insert(framed.end(), dot11, dot11 + split);
            framed.push_back(0);
            framed.push_back(0);
            framed.insert(framed.end(), dot11 + split, dot11 + len);
        } else {
            framed.assign(dot11, dot11 + len);
        }
        if (addFcs) {
            const uint8_t fcs[4] = {0xde, 0xad, 0xbe, 0xef};
            framed.insert(framed.end(), fcs, fcs + 4);
        }
        std::vector<uint8_t> buf(sizeof(RxMpduDescV3) + framed.size(), 0);
        RxMpduDescV3 desc{};
        desc.mpduLen = uint16_t(framed.size());
        desc.macFlags1 = addFcs ? 0x20u : 0u; // 4-byte FCS per BE200 RADA behavior
        desc.macFlags2 = addPadAfterIv ? rx_status::mflg2Pad : 0u;
        desc.macPhyBand = (channel <= 14 ? 1u : 0u) << 6;
        desc.status = rx_status::crcOk | rx_status::overrunOk | extraStatus;
        desc.rateNFlags = rate_v2::modOfdm | rate_v2::antAb;
        desc.energyA = 45;
        desc.energyB = 47;
        desc.channel = channel;
        desc.gp2OnAirRise = gp2;
        memcpy(buf.data(), &desc, sizeof(desc));
        memcpy(buf.data() + sizeof(desc), framed.data(), framed.size());
        injectRx(cmdGroupLegacy, data_cmd::rxMpduCmd, 0, seqRxNotificationBit,
                 buf.data(), uint16_t(buf.size()));
    }

    // Build an 802.11 frame with hardware-decrypted CCMP 8-byte ExtIV header inserted after MAC header.
    static std::vector<uint8_t> wrapCcmpExtIv(const std::vector<uint8_t> &plain, uint64_t pn,
                                              uint8_t keyId, bool extIvBit = true) {
        const unsigned hdrLen = (plain[0] == 0x88) ? 26u : 24u;
        std::vector<uint8_t> out;
        out.reserve(plain.size() + 8);
        out.insert(out.end(), plain.begin(), plain.begin() + hdrLen);
        uint8_t iv[8]{};
        iv[0] = uint8_t(pn & 0xffu);
        iv[1] = uint8_t((pn >> 8) & 0xffu);
        iv[2] = 0;
        iv[3] = uint8_t(((keyId & 3u) << 6) | (extIvBit ? 0x20u : 0u));
        iv[4] = uint8_t((pn >> 16) & 0xffu);
        iv[5] = uint8_t((pn >> 24) & 0xffu);
        iv[6] = uint8_t((pn >> 32) & 0xffu);
        iv[7] = uint8_t((pn >> 40) & 0xffu);
        out.insert(out.end(), iv, iv + 8);
        out.insert(out.end(), plain.begin() + hdrLen, plain.end());
        return out;
    }

    static void appendWmmParamIe(std::vector<uint8_t> &f, uint8_t paramCount, uint8_t aifsnBe = 3) {
        const uint8_t wmm[] = {
            0xdd, 24,
            0x00, 0x50, 0xf2, 0x02, 0x01, 0x01, // WMM Parameter Element
            uint8_t(paramCount & 0x0fu), 0x00,
            // BE (ACI=0), BK (ACI=1), VI (ACI=2), VO (ACI=3)
            uint8_t(0x00 | (aifsnBe & 0x0f)), 0xa4, 0x00, 0x00,
            0x27, 0xa4, 0x00, 0x00,
            0x42, 0x43, 0x5e, 0x00,
            0x62, 0x32, 0x2f, 0x00,
        };
        f.insert(f.end(), wmm, wmm + sizeof(wmm));
    }

    std::vector<uint8_t> buildBeacon(uint8_t channel, const char *ssid, uint8_t aifsnBe = 3) const {
        std::vector<uint8_t> f(36, 0);
        f[0] = 0x80; // Beacon
        memset(f.data() + 4, 0xff, 6);
        memcpy(f.data() + 10, apBssid, 6);
        memcpy(f.data() + 16, apBssid, 6);
        f[32] = 100; f[33] = 0; // beacon interval 100 TU
        f[34] = uint8_t(0x01 | (secureAp ? 0x10 : 0x00)); // ESS (+ Privacy if WPA2)
        f[35] = 0x04; // shortSlot
        const uint8_t slen = uint8_t(strlen(ssid));
        f.push_back(0); f.push_back(slen);
        f.insert(f.end(), ssid, ssid + slen);
        const uint8_t rates[] = {1, 4, 0x8c, 0x18, 0x98, 0xb0};
        f.insert(f.end(), rates, rates + sizeof(rates));
        f.push_back(3); f.push_back(1); f.push_back(channel);
        if (secureAp) {
            // WPA2-Personal RSN IE (CCMP-128 group + pairwise, PSK AKM).
            const uint8_t rsn[] = {
                48, 20,
                0x01, 0x00,                   // version 1
                0x00, 0x0f, 0xac, 0x04,       // group CCMP-128
                0x01, 0x00,                   // 1 pairwise
                0x00, 0x0f, 0xac, 0x04,       // pairwise CCMP-128
                0x01, 0x00,                   // 1 AKM
                0x00, 0x0f, 0xac, 0x02,       // PSK
                0x00, 0x00,                   // RSN caps
            };
            f.insert(f.end(), rsn, rsn + sizeof(rsn));
        }
        if (wmmAp) appendWmmParamIe(f, wmmCount, aifsnBe);
        return f;
    }

    void injectEapolFromAp(uint8_t msgNum, uint32_t gp2) {
        std::vector<uint8_t> f(32 + 12, 0);
        f[0] = 0x08; f[1] = 0x02; // Data FromDS
        memcpy(f.data() + 4, staMac, 6);
        memcpy(f.data() + 10, apBssid, 6);
        memcpy(f.data() + 16, apBssid, 6);
        const uint8_t snap[8] = {0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e};
        memcpy(f.data() + 24, snap, 8);
        // Synthetic EAPOL body identifiable by SimRsnAuth.
        f[32] = 0x02; f[33] = 0x03; f[34] = 0x00; f[35] = 0x08;
        f[36] = msgNum;
        injectAirFrame(36, f.data(), uint16_t(f.size()), gp2, rx_status::secNone);
    }

    bool write32(uint32_t offset, uint32_t value) override {
        if (!isMapped || (offset & 3) || offset >= sizeof(regs)) return false;
        if (offset == csr::hwIfConfig && (value & csr::autoFuncBootEna)) {
            kickSeen = true;
        } else if (offset == csr::intStatus) {
            regs[offset / 4] &= ~value;
            return true;
        } else if (offset == csr::fhIntStatus) {
            if (value == 0x40030000u) fhIntCleared = true;
            regs[offset / 4] &= ~value;
            return true;
        } else if (offset == csr::gpCntrl) {
            if (value & csr::gpSwReset) {
                swResetSeen = true;
                value &= ~(csr::gpSwReset | csr::gpMacStatus | csr::gpBzMacAccessReq | csr::gpMacInit | csr::gpRomStart);
            } else {
                if (value & csr::gpRomStart) romStartSeen = true;
                if ((value & (csr::gpBzMacAccessReq | csr::gpMacInit)) ==
                    (csr::gpBzMacAccessReq | csr::gpMacInit)) {
                    value |= csr::gpMacStatus;
                }
            }
            value |= csr::gpHwRfKillSw;
        } else if (offset == csr::hbusTargMemRaddr) {
            sramReadAddr = value;
        } else if (offset == csr::hbusTargPrphWaddr) {
            lastPrphWaddr = value;
        } else if (offset == csr::hbusTargPrphWdat) {
            const uint32_t expected =
                ((csr::uregDoorbellToIsr6 + csr::umacPrphOffset) & csr::prphMaskBz) | csr::prphAccessSizeDword;
            if (lastPrphWaddr == expected && value == csr::doorbellPnvmBit) {
                const auto ci = readCi();
                const auto sc = readScratch(ci);
                assert(sc.ctrlCfg.pnvmCfg.pnvmBaseAddr != 0 && sc.ctrlCfg.pnvmCfg.pnvmSize == 48u);
                const uint8_t *descMem = dma.lookupMut(sc.ctrlCfg.pnvmCfg.pnvmBaseAddr,
                                                       sizeof(PrphScratchMemDescAddrArray));
                assert(descMem != nullptr);
                PrphScratchMemDescAddrArray arr{};
                memcpy(&arr, descMem, sizeof(arr));
                assert(arr.memDescs[0] != 0 && arr.memDescs[1] != 0 && arr.memDescs[2] == 0);
                const uint8_t *seg0 = dma.lookupMut(arr.memDescs[0], 16);
                const uint8_t *seg1 = dma.lookupMut(arr.memDescs[1], 32);
                assert(seg0 && seg0[0] == 0xaa && seg1 && seg1[0] == 0xbb);
                pnvmKicked = true;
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
            assert(wh.version == mld_cmd::wireVersion);
            // Verified against Linux iwl-trans.c:361-364 & live BE200 silicon (UMAC 0x20000038 BAD_COMMAND):
            // wide HCMD transport MUST rewrite group_id 0 to IWL_ALWAYS_LONG_GROUP (0x01) on wire!
            assert(wh.groupId != cmdGroupLegacy &&
                   "BE200 firmware rejects wide HCMDs with group_id == 0 (UMAC 0x20000038)");
            // Verified against Linux mld/fw.c:295-318,491-565: boot/init HCMDs MUST be strictly
            // sequential (previous command already acknowledged before submitting the next)!
            if (observer && !observer->isReady()) {
                assert(observer->cmdState().pending() == 0 &&
                       "Boot HCMDs must not pipeline before previous command response is acknowledged");
            }

            if (wh.groupId == mld_cmd::grpDataPath && wh.cmd == mld_cmd::scdQueueConfig) {
                assert(wh.length == sizeof(ScdQueueCfgCmd));
                ScdQueueCfgCmd scd{};
                memcpy(&scd, buf + sizeof(wh), sizeof(scd));
                if (scd.operation == scd_queue_op::add) {
                    assert(scd.u.add.cbSize == encodeTfdCbSize(TxQueue::capacity));
                    assert(scd.u.add.tfdqDramAddr != 0 && scd.u.add.bcDramAddr != 0);
                    SimTxq *slot = nullptr;
                    for (auto &q : txqs) { if (!q.active) { slot = &q; break; } }
                    assert(slot != nullptr);
                    const uint32_t qid = nextQid++;
                    const uint32_t initPtr = nextInitPtr;
                    nextInitPtr = (nextInitPtr + 4u) & (TxQueue::capacity - 1u);
                    *slot = {true, scd.u.add.staMask, scd.u.add.tid, qid,
                             scd.u.add.tfdqDramAddr, scd.u.add.bcDramAddr, initPtr};
                    ++scdAddCount;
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
                    assert(found && "SCD REMOVE must match an active TVQM queue");
                    ++scdRemoveCount;
                    uint32_t ok = 0;
                    injectRx(wh.groupId, wh.cmd, 0, wh.sequence, reinterpret_cast<const uint8_t *>(&ok), 4);
                } else {
                    assert(false && "Unexpected SCD operation");
                }
                cmdReadPtr = (cmdReadPtr + 1u) & 0xffffu;
                continue;
            }

            uint32_t ok = (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::sessionProtection)
                              ? 1u
                              : 0u;
            if (!(assertOnPhyCfg && wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::phyConfig)) {
                injectRx(wh.groupId, wh.cmd, 0, wh.sequence, reinterpret_cast<const uint8_t *>(&ok), 4);
            }

            if (wh.groupId == mld_cmd::grpSystem && wh.cmd == mld_cmd::initExtendedCfg) {
                InitExtendedCfgCmd cfg{};
                assert(wh.length == sizeof(cfg));
                memcpy(&cfg, buf + sizeof(wh), sizeof(cfg));
                assert(cfg.initFlags == 4u);
                initExtSeen = true;
            } else if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::phyConfig) {
                PhyCfgCmdV3 cfg{};
                assert(wh.length == sizeof(cfg));
                memcpy(&cfg, buf + sizeof(wh), sizeof(cfg));
                assert(cfg.phyCfg == 0x00330018u && cfg.flowTrigger == 0x3d353fffu &&
                       cfg.eventTrigger == 0x382252afu);
                phyCfgSeen = true;
                if (assertOnPhyCfg) {
                    // Populate UMAC & LMAC1 SRAM error tables and raise SW_ERR instead of responding.
                    const uint32_t umac[9] = {
                        1u, 0x20000066u, 0x00c01122u, 0x00c03344u,
                        0x00c05566u, 0x00c07788u, 0x11112222u, 0x33334444u, 0x55556666u
                    };
                    const uint32_t lmac[9] = {
                        2u, 0x0000107au, 0x00000ef3u, 0x00000000u,
                        0x002c280au, 0x002bb0d0u, 0x00000000u, 0xaaaa0001u, 0xbbbb0002u
                    };
                    for (uint32_t i = 0; i < 9u; ++i) {
                        setSram32(0x00254ae0u + i * 4u, umac[i]);
                        setSram32(0x002f74a0u + i * 4u, lmac[i]);
                    }
                    // Verified on live BE200 (BZ) + Linux iwl-csr.h:637: SW_ERR is BIT(5), not BIT(25).
                    regs[csr::intStatus / 4] |= csr::intBitSwErrBz;
                    cmdReadPtr = (cmdReadPtr + 1u) & 0xffffu;
                    continue;
                }
                // Firmware delivers INIT_COMPLETE_NOTIF after PHY_CONFIGURATION_CMD!
                injectRx(mld_cmd::grpLegacy, mld_cmd::initCompleteNotif, 0, seqRxNotificationBit, nullptr, 0);
            } else if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::mccUpdate) {
                MccUpdateCmd mcc{};
                assert(wh.length == sizeof(mcc));
                memcpy(&mcc, buf + sizeof(wh), sizeof(mcc));
                assert(mcc.mcc == 0x5a5au && mcc.sourceId == 0x10u);
                mccUpdateSeen = true;
            } else if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::txAntConfig) {
                TxAntCfgCmd ant{};
                assert(wh.length == sizeof(ant));
                memcpy(&ant, buf + sizeof(wh), sizeof(ant));
                assert(ant.valid == 3u);
                txAntSeen = true;
            } else if (wh.groupId == mld_cmd::grpSystem && wh.cmd == mld_cmd::socConfig) {
                SocConfigCmd soc{};
                assert(wh.length == sizeof(soc));
                memcpy(&soc, buf + sizeof(wh), sizeof(soc));
                assert(soc.flags == 3u && soc.latency == 12000u);
                socCfgSeen = true;
            } else if (wh.groupId == mld_cmd::grpDataPath && wh.cmd == mld_cmd::rfhQueueConfig) {
                assert(false && "Single-RXQ non-split-RB boot must not send RFH_QUEUE_CONFIG_CMD");
                rfhQueueSeen = true;
            } else if (wh.groupId == scan_cmd::grpLong && wh.cmd == scan_cmd::scanCfg) {
                ScanConfigV5 scfg{};
                assert(wh.length == sizeof(scfg));
                memcpy(&scfg, buf + sizeof(wh), sizeof(scfg));
                assert(scfg.txChains == 3u && scfg.rxChains == 3u);
                scanCfgSeen = true;
            } else if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::powerTable) {
                DevicePowerCmd pwr{};
                assert(wh.length == sizeof(pwr));
                memcpy(&pwr, buf + sizeof(wh), sizeof(pwr));
                assert(pwr.flags == 0u);
                powerTableSeen = true;
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::staConfig) {
                StaCfgCmd sc{};
                assert(wh.length == sizeof(sc));
                memcpy(&sc, buf + sizeof(wh), sizeof(sc));
                if (sc.staId == 0u) lastStaMfp = sc.mfp;
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::sessionProtection) {
                SessionProtCmd sp{};
                assert(wh.length == sizeof(sp));
                memcpy(&sp, buf + sizeof(wh), sizeof(sp));
                assert(sp.idAndColor == 0u && sp.confId == session_prot_conf::assoc);
                if (sp.action == uint32_t(CtxtAction::Add)) {
                    ++sessionProtAddCount;
                    sessionProtActive = true;
                    SessionProtNotif sn{0u, 1u, 1u, session_prot_conf::assoc};
                    injectRx(mld_cmd::grpMacConf, mld_cmd::sessionProtNotif, 0, seqRxNotificationBit,
                             reinterpret_cast<const uint8_t *>(&sn), sizeof(sn));
                } else if (sp.action == uint32_t(CtxtAction::Remove)) {
                    ++sessionProtRemoveCount;
                    sessionProtActive = false;
                }
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::staRemove) {
                RemoveStaCmd rm{};
                memcpy(&rm, buf + sizeof(wh), sizeof(rm));
                for (const auto &q : txqs) {
                    assert(!(q.active && (q.staMask & (1u << rm.staId))) &&
                           "All TVQM queues for STA must be removed BEFORE STA_REMOVE");
                }
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::macConfig) {
                MacConfigCmd mc{};
                memcpy(&mc, buf + sizeof(wh), sizeof(mc));
                if (mc.action == uint32_t(CtxtAction::Add)) {
                    assert(mc.client.isAssoc == 0 && mc.client.assocId == 0 &&
                           "Adding a MAC context with is_assoc=1 is forbidden in BE200 FW");
                    staMacAssoc = false;
                    ++macAddCount;
                } else if (mc.action == uint32_t(CtxtAction::Modify)) {
                    staMacAssoc = (mc.client.isAssoc != 0);
                } else if (mc.action == uint32_t(CtxtAction::Remove)) {
                    assert(mc.macType == 0 && mc.filterFlags == 0 &&
                           "MAC_CONFIG_CMD REMOVE must clear macType/filterFlags");
                    staMacAssoc = false;
                    ++macRemoveCount;
                }
            } else if (wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::linkConfig) {
                LinkConfigCmd lc{};
                memcpy(&lc, buf + sizeof(wh), sizeof(lc));
                assert(lc.shortSlot <= 1u && "LINK_CONFIG_CMD short_slot must be boolean 0/1");
                if (lc.action == uint32_t(CtxtAction::Add)) {
                    assert(lc.phyId == 0xffffffffu && lc.active == 0 && lc.modifyMask == 0);
                    link0BoundPhy = 0xffffffffu;
                    link0Active = false;
                } else if (lc.action == uint32_t(CtxtAction::Modify)) {
                    if (!staMacAssoc) {
                        assert((lc.modifyMask & link_modify::beaconTiming) == 0 &&
                               "LINK_CONTEXT_MODIFY_BEACON_TIMING is forbidden before assoc");
                    }
                    if (!link0Active && lc.active == 0u) {
                        link0BoundPhy = lc.phyId;
                    } else if (!link0Active && lc.active == 1u) {
                        assert(link0BoundPhy != 0xffffffffu &&
                               "PHY ID must be bound while link is inactive before activating");
                        link0Active = true;
                    } else if (link0Active && lc.active == 0u) {
                        link0Active = false;
                    }
                    ++linkModifyCount;
                    lastLinkModify = lc;
                } else if (lc.action == uint32_t(CtxtAction::Remove)) {
                    assert(!link0Active && lc.phyId == 0xffffffffu);
                    link0BoundPhy = 0xffffffffu;
                }
            } else if (wh.groupId == mld_cmd::grpDataPath && wh.cmd == mld_cmd::tlcConfig) {
                assert(wh.length == sizeof(TlcConfigCmdV6));
                TlcConfigCmdV6 tlc{};
                memcpy(&tlc, buf + sizeof(wh), sizeof(tlc));
                if (tlc.staMask == 1u) ++staTlcCount;
            } else if (wh.groupId == mld_cmd::grpDataPath && wh.cmd == mld_cmd::secKey) {
                SecKeyCmd sk{};
                memcpy(&sk, buf + sizeof(wh), sizeof(sk));
                SecKeyCapture cap{sk.action, sk.u.add.keyId, sk.u.add.keyFlags, {}};
                if (sk.action == uint32_t(CtxtAction::Add)) memcpy(cap.key, sk.u.add.key, 16);
                secKeys.push_back(cap);
            } else if (wh.groupId == scan_cmd::grpLong && wh.cmd == scan_cmd::scanReqUmac) {
                ScanReqUmacV18 req{};
                memcpy(&req, buf + sizeof(wh), sizeof(req));
                assert(req.uid < 4u && "SCAN_REQ_UMAC uid must be < IWL_MAX_UMAC_SCANS (4)");
                const auto bcn = buildBeacon(36, secureAp ? "BE200WPA2" : "BE200Lab");
                injectAirFrame(36, bcn.data(), uint16_t(bcn.size()), 100000u);
                ScanCompleteUmac comp{};
                comp.uid = req.uid;
                comp.status = 1; // IWL_SCAN_OFFLOAD_COMPLETED (fw/api/scan.h:184)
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
        assert(q != nullptr && "Doorbell rung on unallocated TVQM queue");
        const auto *tfds = dma.lookupMut(q->tfdDma, TxQueue::capacity * sizeof(TfhTfd));
        const auto *bcTbl = dma.lookupMut(q->bcDma, TxQueue::bcTblBytes);
        assert(tfds != nullptr && bcTbl != nullptr);
        while (q->readPtr != nextWrite) {
            const uint32_t slot = q->readPtr & (TxQueue::capacity - 1u);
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
            assert(bcEnt == uint16_t(tc.len & 0x3fffu) && "BZ byte-count table entry mismatch");
            // Verified against Linux mld/tx.c:740-750: Station STA 0 MUST let FW TLC choose rate (never cmdRate)!
            assert((tc.flags & tx_flags::cmdRate) == 0 && tc.rateNFlags == 0u &&
                   "Station STA 0 TX_CMD must never set cmdRate");
            if (q->tid == txq_tid::be) ++qosDataTxCount;
            else if (q->tid == 6u) ++qosVoTxCount;
            else ++mgmtTxCount;

            const uint32_t mhBytes = ((tc.offloadAssist >> 8) & 0x1fu) * 2u;
            const uint32_t padBytes = (tc.offloadAssist & (1u << 13)) ? 2u : 0u;
            assert(mhBytes >= 10 && mhBytes <= tc.len);
            assert(tfdBytes.size() == sizeof(hdr) + sizeof(tc) + tc.len + padBytes);

            const uint8_t *rawFrame = buf + sizeof(hdr) + sizeof(tc);
            std::vector<uint8_t> dot11;
            dot11.reserve(tc.len);
            dot11.insert(dot11.end(), rawFrame, rawFrame + mhBytes);
            dot11.insert(dot11.end(), rawFrame + mhBytes + padBytes, rawFrame + tc.len + padBytes);
            if (dot11[0] == 0x88 && dot11.size() >= 26) {
                const uint8_t qosTid = uint8_t(dot11[24] & 0x0fu);
                assert(q->tid == qosTid && "QoS Data 802.11 TID must match TVQM queue TID!");
            }
            txFrames.push_back({hdr.sequence, tc.flags, tc.offloadAssist, tc.len, dot11});

            const uint32_t nextRead = (q->readPtr + 1u) & 0xffffu;
            if (useBaNotifForQos && dot11[0] == 0x88) {
                struct __attribute__((packed)) SingleBaNotif {
                    CompressedBaNotif hdr;
                    CompressedBaTfd tfd;
                } ba{};
                ba.hdr.staId = 0;
                ba.hdr.txed = 1;
                ba.hdr.done = 1;
                ba.hdr.tfdCnt = 1;
                ba.tfd.qNum = uint16_t(qid);
                ba.tfd.tfdIndex = uint16_t(nextRead);
                ba.tfd.tid = q->tid;
                injectRx(cmdGroupLegacy, data_cmd::baNotifCmd, 0, seqRxNotificationBit,
                         reinterpret_cast<const uint8_t *>(&ba), sizeof(ba));
            } else {
                // Real BE200 TX_RSP v9 (48 B = TxRespV9 + trailing uint32_t ssn; status.sequence unused).
                struct __attribute__((packed)) WireTxRespV9 {
                    TxRespV9 body;
                    uint32_t ssn;
                } rsp{};
                rsp.body.frameCount = 1;
                rsp.body.txQueue = uint16_t(qid);
                rsp.body.status.status = tx_status::success;
                rsp.body.status.sequence = 0;
                rsp.ssn = nextRead;
                injectRx(cmdGroupLegacy, data_cmd::txCmd, 0, hdr.sequence,
                         reinterpret_cast<const uint8_t *>(&rsp), sizeof(rsp));
            }

            const uint8_t fc0 = dot11[0];
            if (fc0 == 0xb0) {
                uint8_t resp[30]{};
                resp[0] = 0xb0;
                memcpy(resp + 4, staMac, 6);
                memcpy(resp + 10, apBssid, 6);
                memcpy(resp + 16, apBssid, 6);
                resp[26] = 2;
                injectAirFrame(36, resp, sizeof(resp), 120000u);
            } else if (fc0 == 0x00) {
                std::vector<uint8_t> resp(30, 0);
                resp[0] = 0x10; // Assoc Resp
                memcpy(resp.data() + 4, staMac, 6);
                memcpy(resp.data() + 10, apBssid, 6);
                memcpy(resp.data() + 16, apBssid, 6);
                resp[24] = uint8_t(0x01 | (secureAp ? 0x10 : 0x00));
                resp[25] = 0x04;
                resp[28] = 0x05; resp[29] = 0xc0; // AID 5
                const uint8_t rates[] = {1, 4, 0x8c, 0x18, 0x98, 0xb0};
                resp.insert(resp.end(), rates, rates + sizeof(rates));
                if (wmmAp) appendWmmParamIe(resp, wmmCount);
                injectAirFrame(36, resp.data(), uint16_t(resp.size()), 130000u);
                if (secureAp) injectEapolFromAp(1, 145000u);
            } else if ((fc0 == 0x08 || fc0 == 0x88) && dot11.size() >= mhBytes + 8) {
                const bool isEapol = dot11[mhBytes + 6] == 0x88 && dot11[mhBytes + 7] == 0x8e;
                if (isEapol && secureAp && dot11.size() >= mhBytes + 13) {
                    const uint8_t sentMsg = dot11[mhBytes + 12];
                    if (sentMsg == 2) injectEapolFromAp(3, 155000u);
                } else if (!isEapol) {
                    std::vector<uint8_t> echo = dot11;
                    echo[1] = uint8_t((dot11[1] & 0x40u) | 0x02u); // FromDS (+ Protected if secure)
                    memcpy(echo.data() + 4, staMac, 6);
                    memcpy(echo.data() + 10, apBssid, 6);
                    memcpy(echo.data() + 16, dot11.data() + 16, 6);
                    if (dot11[1] & 0x40u) {
                        const auto ccmp = wrapCcmpExtIv(echo, nextApPn++, 0, true);
                        injectAirFrame(36, ccmp.data(), uint16_t(ccmp.size()), 160000u,
                                       rx_status::secCcm | rx_status::decrypted | rx_status::micOk | rx_status::icvOk,
                                       true, echo[0] == 0x88);
                    } else {
                        injectAirFrame(36, echo.data(), uint16_t(echo.size()), 160000u,
                                       rx_status::secNone, true, echo[0] == 0x88);
                    }
                }
            }

            q->readPtr = nextRead;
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

// Minimal independent 4-way handshake Authenticator for testing WPA2-Personal key installation & CCMP.
class SimRsnAuth final : public Authenticator {
    bool active = false;
    bool committed = false;

public:
    uint8_t ptk[16] = {0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f};
    uint8_t gtk[16] = {0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f};

    bool start(const Profile &ap, const uint8_t *, const Credential &cred, bool) override {
        if (ap.protection != Protection::Personal || cred.form != Secret::Passphrase || !cred.size) return false;
        active = true;
        committed = false;
        return true;
    }
    Output respond(const uint8_t *msg, unsigned len, bool, Answer &ans) override {
        if (!active || len < 5) return Output::Failure;
        ans = {};
        if (msg[4] == 1) {
            ans.length = 12;
            ans.message[0] = 0x02; ans.message[1] = 0x03; ans.message[3] = 0x08;
            ans.message[4] = 2; // M2
            return Output::Second;
        }
        if (msg[4] == 3) {
            ans.length = 12;
            ans.message[0] = 0x02; ans.message[1] = 0x03; ans.message[3] = 0x08;
            ans.message[4] = 4; // M4
            ans.pair = 1;
            ans.group = 1;
            ans.slot = 1;
            ans.floor = 5;
            memcpy(ans.temporal, ptk, 16);
            memcpy(ans.gtk, gtk, 16);
            return Output::Fourth;
        }
        return Output::Skip;
    }
    bool commit() override { committed = true; return active; }
    void clear() override { active = false; committed = false; }
};

class SimHost final : public Host {
public:
#ifdef WA_EVENT_PROBE
    DeliveryProbes probeState{};
    DeliveryProbes &probes() override { return probeState; }
#endif
    unsigned foundCount = 0;
    bool scanDone = false;
    Result scanResult = Result::Failed;
    bool joinedFlag = false;
    uint16_t joinedAid = 0;
    bool endedFlag = false;
    std::vector<std::vector<uint8_t>> rxEth;

    void found(uint64_t, const Profile &, const uint8_t *, unsigned) override { ++foundCount; }
    void scanned(uint64_t, Result r) override { scanDone = true; scanResult = r; }
    bool stopping() const override { return false; }
    void joined(uint64_t, const Profile &, uint16_t aid, const LinkPhy &) override {
        joinedFlag = true;
        joinedAid = aid;
    }
    void ended(uint64_t, Cause, uint16_t) override { endedFlag = true; }
    bool ethernet(uint64_t, const uint8_t *pkt, unsigned n, Ac) override {
        rxEth.emplace_back(pkt, pkt + n);
        return true;
    }
};

Region makeTestRegion() {
    Region r{};
    memcpy(r.code, "US", 3);
    r.indoors = true;
    r.count = 2;
    r.rules[0] = {1, 40, true, false, false};
    r.rules[1] = {36, 40, true, false, false};
    return r;
}

void bootMachine(Machine &machine, SimBe200Air &pci, uint64_t &now) {
    static uint8_t iml[64]{0x11}, lmac0[64]{0x22}, umac0[64]{0x33};
    static uint8_t p0[16]{0xaa}, p1[32]{0xbb};
    FirmwareChunk lmac[1] = {{0x00200000, lmac0, sizeof(lmac0)}};
    FirmwareChunk umac[1] = {{0x00c00000, umac0, sizeof(umac0)}};
    BootImages imgs{iml, sizeof(iml), lmac, 1, umac, 1, nullptr, 0};
    PnvmChunks pnvm{p0, sizeof(p0), p1, sizeof(p1)};

    pci.observer = &machine;
    assert(machine.start(imgs, pnvm, 64));
    assert(pci.kickSeen && pci.romStartSeen && !machine.isReady());
    // RX ring MUST NOT be restocked before hardware raises ALIVE IRQ (pcie/rx.c:1199-1209)!
    assert(pci.rxDoorbells == 0 && !machine.aliveIrqObserved());
    now += 1000;
    assert(machine.session.update(now));
    assert(pci.rxDoorbells == 0 && !machine.aliveIrqObserved());

    // Hardware asserts ALIVE IRQ -> next poll acks BIT(0) and restocks RX ring!
    pci.raiseAliveIrq();
    now += 1000;
    assert(machine.session.update(now));
    assert(machine.aliveIrqObserved() && pci.rxDoorbells == 1 && !machine.isReady());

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
    assert(pci.pnvmKicked && pci.initExtSeen && pci.phyCfgSeen && machine.initCompleteObserved());
    assert(pci.reg(csr::intMask) == csr::intInitMaskBz && "Post-ALIVE must enable BZ CSR_INT_MASK");
    assert(pci.fhIntCleared && "MSI RX handler must clear CSR_FH_INT_STATUS");
    assert(pci.mccUpdateSeen && pci.txAntSeen && pci.socCfgSeen && !pci.rfhQueueSeen &&
           pci.scanCfgSeen && pci.powerTableSeen && machine.isReady());
    assert(machine.mldState().hasMac() && pci.macAddCount == 1 && pci.macRemoveCount == 0);
    assert(memcmp(machine.mldState().stationMac().bytes, pci.staMac, 6) == 0);
}

void testOpenStationLifecycle() {
    SimDma dma;
    SimBe200Air pci(dma);
    class SimDrainTransfer final : public Transfer {
        SimBe200Air &dev;
        InterruptGate gate{};
    public:
        bool drainedWhileOpen = false;
        explicit SimDrainTransfer(SimBe200Air &p) : dev(p) {}
        bool reserve(unsigned) override { return true; }
        DmaPage page(unsigned) const override { return {}; }
        bool release() override { return true; }
        void master(bool) override {}
        bool drained() override {
            drainedWhileOpen = dev.openState();
            return drainedWhileOpen;
        }
        bool bind(int) override { return true; }
        uint32_t interrupts() const override { return 0; }
        InterruptGate &interruptGate() override { return gate; }
        bool unbind() override { return true; }
        void delayUs(unsigned) override {}
    } xfer(pci);
    RadioState radio(makeTestRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    NullAuth auth;
    Machine machine(pci, dma, radio, core, counters, host, auth, &xfer);

    uint64_t now = 1000000ULL;
    bootMachine(machine, pci, now);

    // 1. Scan through shared Coordinator -> UmacScanner -> RX MPDU beacon -> Host::found & scanned!
    ScanPlan scan{};
    scan.method = ScanMethod::Active;
    scan.specified = 1;
    scan.channels[36] = 2;
    scan.deadlineUs = now + 2000000ULL;
    assert(machine.session.scan(1, scan, now));
    for (int i = 0; i < 6; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(host.foundCount >= 1 && host.scanDone && host.scanResult == Result::Complete);
    assert(machine.session.available());

    // 2. Join Open AP "BE200Lab".
    Join join{};
    memcpy(join.name, "BE200Lab", 8);
    join.length = 8;
    join.protection = Protection::Open;
    assert(machine.session.join(2, join, now));
    bool sentPostAssocBeacon = false;
    for (int i = 0; i < 12 && !host.joinedFlag; ++i) {
        now += 5000;
        assert(machine.session.update(now));
        if (machine.mldState().isAssociated() && !sentPostAssocBeacon) {
            const auto bcn = pci.buildBeacon(36, "BE200Lab");
            pci.injectAirFrame(36, bcn.data(), uint16_t(bcn.size()), 140000u);
            sentPostAssocBeacon = true;
        }
    }
    assert(host.joinedFlag && host.joinedAid == 5 && machine.session.online());
    assert(machine.mldState().isAssociated() && pci.staTlcCount >= 2);
    assert(pci.sessionProtAddCount == 1 && pci.sessionProtRemoveCount == 1 && !pci.sessionProtActive);
    assert(pci.lastStaMfp == 0u && "Open AP bind() must clear STA mfp=0");

    // 3. Bidirectional Ethernet TX -> 802.11 (encryptDis set) -> Sim AP echo -> Host::ethernet!
    uint8_t eth[60]{};
    const uint8_t peerEth[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    memcpy(eth, peerEth, 6);
    memcpy(eth + 6, pci.staMac, 6);
    eth[12] = 0x08; eth[13] = 0x00;
    memcpy(eth + 14, "HelloBE200!", 11);
    const Flow staFlow{machine.session.station().id(), {}};
    assert(machine.session.send(staFlow, now, eth, sizeof(eth)) == Offer::Queued);
    for (int i = 0; i < 6 && host.rxEth.empty(); ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(!pci.txFrames.empty());
    assert((pci.txFrames.back().flags & tx_flags::encryptDis) != 0);
    assert(pci.txFrames.back().offloadAssist == (12u << 8));
    assert(host.rxEth.size() == 1 && host.rxEth[0].size() == sizeof(eth));
    assert(memcmp(host.rxEth[0].data() + 14, "HelloBE200!", 11) == 0);

    // 4. Leave AP: wait for Deauth TX + clear(); MAC 0 MUST remain resident!
    assert(machine.session.leave(Cause::Requested));
    assert(host.endedFlag);
    for (int i = 0; i < 6 && !machine.session.idle(); ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(machine.session.idle() && !machine.session.online());
    assert(machine.mldState().hasMac() && !machine.mldState().hasLink());
    assert(pci.scdAddCount == 2 && pci.scdRemoveCount == 2 && pci.mgmtTxCount >= 3);
    assert(pci.macRemoveCount == 0 && "MAC 0 must remain resident after disconnect");

    // 5. Private Wi-Fi Address rotation serializes MAC REMOVE then ADD with zero pending commands left.
    const MacAddress rotated{{0x02, 0xbe, 0x20, 0x00, 0x00, 0x88}};
    assert(machine.session.localAddress(rotated));
    assert(pci.macRemoveCount == 1 && pci.macAddCount == 2);
    assert(machine.mldState().stationMac() == rotated);
    assert(machine.cmdState().pending() == 0);

    // 6. Full shutdown removes MAC 0, drains PCIe BEFORE closing PCI, issues BZ SW reset, frees DMA!
    assert(machine.shutdown(Cause::Requested));
    assert(xfer.drainedWhileOpen && "io->drained() must run while IOPCIDevice is still open");
    assert(!machine.mldState().hasMac() && pci.macRemoveCount == 2);
    assert(pci.swResetSeen && dma.liveCount() == 0);
}

void testPersonalCcmpAndWmm() {
    SimDma dma;
    SimBe200Air pci(dma);
    pci.secureAp = true;
    pci.wmmAp = true;
    pci.useBaNotifForQos = true;
    RadioState radio(makeTestRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    SimRsnAuth auth;
    Machine machine(pci, dma, radio, core, counters, host, auth);
    machine.session.mode = StationMode::Wmm;

    uint64_t now = 2000000ULL;
    bootMachine(machine, pci, now);

    // Scan & join WPA2-Personal + WMM AP.
    ScanPlan scan{};
    scan.method = ScanMethod::Active;
    scan.specified = 1;
    scan.channels[36] = 2;
    scan.deadlineUs = now + 2000000ULL;
    assert(machine.session.scan(10, scan, now));
    for (int i = 0; i < 6; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(host.foundCount >= 1 && host.scanDone);

    Join join{};
    memcpy(join.name, "BE200WPA2", 9);
    join.length = 9;
    join.protection = Protection::Personal;
    join.secret.form = Secret::Passphrase;
    join.secret.size = 12;
    memcpy(join.secret.data, "be200testpsk", 12);
    assert(machine.session.join(11, join, now));
    bool sentPostAssocBeacon = false;
    for (int i = 0; i < 20 && !host.joinedFlag; ++i) {
        now += 5000;
        assert(machine.session.update(now));
        if (machine.mldState().isAssociated() && !sentPostAssocBeacon) {
            const auto bcn = pci.buildBeacon(36, "BE200WPA2");
            pci.injectAirFrame(36, bcn.data(), uint16_t(bcn.size()), 140000u);
            sentPostAssocBeacon = true;
        }
    }
    assert(host.joinedFlag && machine.session.online());
    assert(pci.sessionProtAddCount == 1 && pci.sessionProtRemoveCount == 1 && !pci.sessionProtActive);
    assert(pci.lastStaMfp == 0u && "PTK installation must clear STA mfp=0 on non-MFP WPA2 AP");
    // Both PTK (slot 0, no NO_TX) and GTK (slot 1, with NO_TX + MCAST_KEY) must be installed in FW.
    assert(pci.secKeys.size() == 2);
    assert(pci.secKeys[0].action == uint32_t(CtxtAction::Add) && pci.secKeys[0].keyId == 0 &&
           pci.secKeys[0].keyFlags == sec_key_flags::cipherCcmp &&
           memcmp(pci.secKeys[0].key, auth.ptk, 16) == 0);
    assert(pci.secKeys[1].action == uint32_t(CtxtAction::Add) && pci.secKeys[1].keyId == 1 &&
           pci.secKeys[1].keyFlags == (sec_key_flags::cipherCcmp | sec_key_flags::mcastKey | sec_key_flags::noTx) &&
           memcmp(pci.secKeys[1].key, auth.gtk, 16) == 0);

    // Send QoS Data (Protected=1) -> encryptDis MUST be cleared, offload_assist MUST set mh=13 + PAD!
    uint8_t eth[60]{};
    const uint8_t peerEth[6] = {0x02, 0x33, 0x44, 0x55, 0x66, 0x77};
    memcpy(eth, peerEth, 6);
    memcpy(eth + 6, pci.staMac, 6);
    eth[12] = 0x08; eth[13] = 0x00;
    memcpy(eth + 14, "CCMP_BE200!", 11);
    const Flow staFlow{machine.session.station().id(), {}};
    assert(machine.session.send(staFlow, now, eth, sizeof(eth)) == Offer::Queued);
    for (int i = 0; i < 6 && host.rxEth.empty(); ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    const auto &dataTx = pci.txFrames.back();
    assert(dataTx.dot11[0] == 0x88 && (dataTx.dot11[1] & 0x40u) != 0);
    assert(pci.qosDataTxCount >= 1 && "QoS Data must route through dynamic TID 0 TVQM queue");
    assert((dataTx.flags & tx_flags::encryptDis) == 0 && "Protected frame must use HW CCMP");
    assert(dataTx.offloadAssist == ((13u << 8) | (1u << 13)) && "26-byte QoS header must set MH=13 + PAD");
    assert(host.rxEth.size() == 1 && host.rxEth[0].size() == sizeof(eth));
    assert(memcmp(host.rxEth[0].data() + 14, "CCMP_BE200!", 11) == 0);
    assert(machine.totalTxPending() == 0 && "BA_NOTIF (0xc5) must reclaim QoS Data TX slot");

    // Verify WMM Voice (TID 6) QoS Data routes to its own matching TID 6 TVQM queue & reclaims via BA_NOTIF!
    const Flow voFlow{machine.session.station().id(), {Interface::Station, 0, 6}};
    assert(machine.session.send(voFlow, now, eth, sizeof(eth)) == Offer::Queued);
    for (int i = 0; i < 6 && host.rxEth.size() < 2; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(pci.qosVoTxCount == 1 && host.rxEth.size() == 2 && machine.totalTxPending() == 0);

    // Replay check: injecting same PN=10 again MUST be rejected by shared Replay tracker!
    std::vector<uint8_t> replayFrame = dataTx.dot11;
    replayFrame[1] = 0x42; // FromDS + Protected
    memcpy(replayFrame.data() + 4, pci.staMac, 6);
    memcpy(replayFrame.data() + 10, pci.apBssid, 6);
    memcpy(replayFrame.data() + 16, peerEth, 6);
    const auto replayCcmp = SimBe200Air::wrapCcmpExtIv(replayFrame, 10, 0, true);
    pci.injectAirFrame(36, replayCcmp.data(), uint16_t(replayCcmp.size()), 170000u,
                       rx_status::secCcm | rx_status::decrypted | rx_status::micOk | rx_status::icvOk);
    // Bad MIC check: MUST drop & increment session.ignored!
    const auto badMicCcmp = SimBe200Air::wrapCcmpExtIv(replayFrame, 11, 0, true);
    pci.injectAirFrame(36, badMicCcmp.data(), uint16_t(badMicCcmp.size()), 171000u,
                       rx_status::secCcm | rx_status::decrypted); // micOk missing!
    // Malformed CCMP ExtIV (ExtIV bit cleared): MUST drop & increment session.ignored!
    const auto badIvCcmp = SimBe200Air::wrapCcmpExtIv(replayFrame, 12, 0, false);
    pci.injectAirFrame(36, badIvCcmp.data(), uint16_t(badIvCcmp.size()), 172000u,
                       rx_status::secCcm | rx_status::decrypted | rx_status::micOk | rx_status::icvOk);
    const uint32_t ignoredBefore = machine.session.ignored;
    now += 5000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 2 && "Replayed, bad-MIC, and malformed-IV frames must not be delivered");
    assert(machine.session.ignored == ignoredBefore + 2);

    // Dynamic WMM contention update via Beacon with new param_set_count (aifsnBe = 5).
    const unsigned modBefore = pci.linkModifyCount;
    pci.wmmCount = 1;
    const auto updatedBcn = pci.buildBeacon(36, "BE200WPA2", 5);
    pci.injectAirFrame(36, updatedBcn.data(), uint16_t(updatedBcn.size()), 180000u);
    for (int i = 0; i < 4; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(pci.linkModifyCount == modBefore + 1);
    assert(pci.lastLinkModify.ac[1].aifsn == 5 && pci.lastLinkModify.ac[1].fifosMask == (1u << 1));

    assert(machine.session.leave(Cause::Requested));
    assert(host.endedFlag);
    for (int i = 0; i < 6 && !machine.session.idle(); ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(machine.session.idle() && machine.shutdown(Cause::Requested));
    assert(dma.liveCount() == 0);
}

void testFwAssertCapture() {
    SimDma dma;
    SimBe200Air pci(dma);
    pci.assertOnPhyCfg = true;
    RadioState radio(makeTestRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    NullAuth auth;
    Machine machine(pci, dma, radio, core, counters, host, auth);
    pci.observer = &machine;

    static uint8_t iml[64]{0x11}, lmac0[64]{0x22}, umac0[64]{0x33};
    static uint8_t p0[16]{0xaa}, p1[32]{0xbb};
    FirmwareChunk lmac[1] = {{0x00200000, lmac0, sizeof(lmac0)}};
    FirmwareChunk umac[1] = {{0x00c00000, umac0, sizeof(umac0)}};
    BootImages imgs{iml, sizeof(iml), lmac, 1, umac, 1, nullptr, 0};
    PnvmChunks pnvm{p0, sizeof(p0), p1, sizeof(p1)};

    uint64_t now = 3000000ULL;
    assert(machine.start(imgs, pnvm, 64));
    pci.raiseAliveIrq();
    now += 1000;
    assert(machine.session.update(now));

    // Reproduce live BE200 silicon behavior: pre-BZ BIT(25) (0x02000000) fires at WaitAliveNtfy
    // before ALIVE_NTFY arrives with no firmware error; BZ MUST NOT treat BIT(25) as SW_ERR!
    pci.raisePreBzBit25();
    now += 1000;
    assert(machine.session.update(now));
    assert(!machine.isFaulted() && machine.bootStage() == BootPhase::WaitAliveNtfy);

    AliveNtfV8 alive{};
    alive.v6.status = aliveStatusOk;
    alive.v6.lmacData[0].ucodeMajor = 110;
    alive.v6.lmacData[0].dbgPtrs.errorEventTablePtr = 0x002f74a0u;
    alive.v6.umacData.umacMajor = 110;
    alive.v6.umacData.errorInfoAddr = 0x80254ae0u;
    alive.v6.skuId[0] = 0x00051120u;
    pci.injectRx(cmdGroupLegacy, cmdAliveNtfy, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&alive), sizeof(alive));

    bool faultStopped = false;
    for (int i = 0; i < 16; ++i) {
        now += 1000;
        if (!machine.session.update(now)) {
            faultStopped = true;
            break;
        }
    }
    assert(faultStopped && "SW_ERR_BZ (BIT 5) during PHY_CONFIGURATION_CMD must fault immediately");
    assert(machine.isFaulted() && !machine.isReady());
    assert(machine.bootStage() == BootPhase::WaitPhyCfgRsp);
    assert((machine.lastCsrIntValue() & csr::intBitSwErrBz) != 0);
    assert((machine.lastCsrIntValue() & csr::intBitSwErr) != 0 &&
           "Boot CSR_INT trace must OR-accumulate all observed interrupt bits");
    const auto &fw = machine.fwError();
    assert(fw.umacErrValid == 1u && fw.umacErrId == 0x20000066u &&
           fw.umacBlink1 == 0x00c01122u && fw.umacBlink2 == 0x00c03344u &&
           fw.umacData1 == 0x11112222u && fw.umacData2 == 0x33334444u &&
           fw.umacData3 == 0x55556666u);
    assert(fw.lmacErrValid == 2u && fw.lmacErrId == 0x0000107au &&
           fw.lmacHwStatus0 == 0x00000ef3u && fw.lmacBlink2 == 0x002c280au &&
           fw.lmacData1 == 0xaaaa0001u && fw.lmacData2 == 0xbbbb0002u);

    assert(machine.shutdown(Cause::Hardware));
    assert(dma.liveCount() == 0);
}

} // namespace

int main() {
    testOpenStationLifecycle();
    testPersonalCcmpAndWmm();
    testFwAssertCapture();
    printf("BE200 end-to-end Open + WPA2-Personal CCMP + WMM + FW assert simulation PASSED\n");
    return 0;
}

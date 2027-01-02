// End-to-end offline simulation connecting BE200 c110 hardware components through WhateverAir's real
// shared Rust core + protocols + Coordinator/Client state machines:
// 1) Boot -> ALIVE -> PNVM -> persistent MAC 0 -> scan -> Open AP join -> bidirectional Ethernet ->
//    leave preserving MAC 0 -> Private MAC rotation -> clean leak-free shutdown.
// 2) WPA2-Personal CCMP-128 + WMM QoS: 4-way handshake -> PTK/GTK (with NO_TX) -> QoS TX (2-byte
//    alignment pad + offload_assist + encryptDis cleared) -> hardware-decrypted CCMP RX (8-byte ExtIV
//    parsing & stripping + PN replay rejection + bad MIC rejection) -> dynamic WMM contention update.
#include "bridge/rsn.hpp"
#include "targets/intel/machine.hpp"
#include "targets/intel/station_build.hpp"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

extern "C" {
int wa_pmk(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
int wa_ptk(const uint8_t *, const uint8_t *, uint8_t *);
int wa_mic(const uint8_t *, const uint8_t *, size_t, uint8_t *);
int wa_unwrap(const uint8_t *, const uint8_t *, size_t, uint8_t *);
int wa_schedule(uint32_t *, const uint8_t *, int);
int wa_aes_encrypt(void *, const uint8_t *, uint8_t *);
}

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
    bool tkipGroupAp = false;
    bool externalEapol = false;
    bool wmmAp = false;
    bool he80Ap = false;
    bool useBaNotifForQos = false;
    bool assertOnPhyCfg = false;
    bool failNextRxBaid = false;
    bool withholdQosTxResp = false;
    unsigned injectBurstBeforeNextLinkModify = 0;
    uint16_t burstStartSn = 0;
    uint64_t burstStartPn = 0;
    uint32_t burstRate = 0;
    uint8_t burstPeerEth[6]{};
    uint32_t nextRxBaid = 5;
    uint8_t activeRxBaMask = 0;
    unsigned rxBaidAddCount = 0;
    unsigned rxBaidRemoveCount = 0;
    uint32_t lastTxRateForBa = 0;
    uint8_t wmmCount = 0;
    bool msixMode = false;
    uint32_t msixAutomask = 0;
    uint32_t irqEdgeCount = 0;
    bool irqEnabledInHost = false;
    InterruptGate *irqGate = nullptr;
    bool fhClearedBeforeInt = false;
    bool intClearedWithUnmasked = false;
    bool intMaskedOnPoll = false;
    unsigned pollClearOrderErrors = 0;
    bool sawFhClearSincePoll = false;
    bool sawMaskZeroSincePoll = false;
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
    struct MccCapture { uint16_t mcc; uint8_t sourceId; bool beforeTxAnt; };
    std::vector<MccCapture> mccUpdates;
    uint32_t mccReplyStatus = mcc_status::newProfile;
    bool mccReplyAsV8 = true;
    bool txAntSeen = false;
    bool btCfgSeen = false;
    bool socCfgSeen = false;
    bool rfhQueueSeen = false;
    bool scanCfgSeen = false;
    bool powerTableSeen = false;
    unsigned macPowerCount = 0;
    MacPowerCmd lastMacPower{};
    unsigned scdAddCount = 0;
    unsigned scdRemoveCount = 0;
    unsigned sta0FlushCount = 0;
    bool sta0Flushed = false;
    unsigned qosDataTxCount = 0;
    unsigned qosVoTxCount = 0;
    unsigned mgmtTxCount = 0;
    unsigned macRemoveCount = 0;
    unsigned macAddCount = 0;
    unsigned scanReqCount = 0;
    unsigned scanAbortCount = 0;
    bool deferScanComplete = false;
    bool failNextScanReq = false;
    uint32_t pendingScanUid = 0;
    bool hasPendingScan = false;
    ScanReqUmacV18 lastScanReq{};
    bool staMacAssoc = false;
    bool link0Exists = false;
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

    void completeDeferredScan(uint8_t status = scan_complete_status::completed) {
        if (!hasPendingScan) return;
        hasPendingScan = false;
        ScanCompleteUmac comp{};
        comp.uid = pendingScanUid;
        comp.status = status;
        injectRx(scan_cmd::grpLegacy, scan_cmd::scanCompleteUmac, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&comp), sizeof(comp));
    }

    void raiseAliveIrq() {
        if (msixMode) {
            regs[csr::msixHwIntCausesAd / 4] |= csr::msixHwAliveBit;
            if ((regs[csr::msixHwIntMaskAd / 4] & csr::msixHwAliveBit) == 0) fireIrqEdge();
        } else {
            regs[csr::intStatus / 4] |= csr::intBitAlive;
            if (regs[csr::intMask / 4] & csr::intBitAlive) fireIrqEdge();
        }
    }
    void fireIrqEdge() {
        if (!irqEnabledInHost) return;
        if (msixMode) {
            if (msixAutomask & 1u) return; // Hardware automask suppresses edge until W1C!
            msixAutomask |= 1u;
        }
        ++irqEdgeCount;
        if (irqGate) irqGate->raise();
    }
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
        if (msixMode) {
            regs[csr::msixFhIntCausesAd / 4] |= 1u; // MSIX_FH_INT_CAUSES_Q0
            if ((regs[csr::msixFhIntMaskAd / 4] & 1u) == 0) fireIrqEdge();
        } else {
            const bool wasAsserted = (regs[csr::intStatus / 4] & regs[csr::intMask / 4]) != 0;
            regs[csr::intStatus / 4] |= csr::intBitFhRx;
            regs[csr::fhIntStatus / 4] |= 0x40030000u;
            // Edge-triggered MSI only fires on 0 -> 1 transition of (CSR_INT & CSR_INT_MASK)!
            if (!wasAsserted && (regs[csr::intMask / 4] & csr::intBitFhRx) != 0) fireIrqEdge();
        }
    }

    void setRxRingSize(uint32_t n) { rxRingSize = n; }

    void reclaimWithheldQosQueue(uint8_t tid, uint16_t count, uint32_t rate) {
        struct __attribute__((packed)) SingleBaNotif {
            CompressedBaNotif hdr;
            CompressedBaTfd tfd;
        } ba{};
        ba.hdr.staId = 0;
        ba.hdr.txed = count;
        ba.hdr.done = count;
        ba.hdr.txRate = rate;
        ba.hdr.tfdCnt = 1;
        for (const auto &tq : txqs) {
            if (tq.active && (tq.staMask & 1u) && tq.tid == tid) {
                ba.tfd.qNum = uint16_t(tq.qid);
                ba.tfd.tfdIndex = uint16_t(tq.readPtr);
                ba.tfd.tid = tid;
                break;
            }
        }
        assert(ba.tfd.qNum != 0);
        injectRx(cmdGroupLegacy, data_cmd::baNotifCmd, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&ba), sizeof(ba));
    }

    void injectAirFrame(uint8_t channel, const uint8_t *dot11, uint16_t len, uint32_t gp2 = 50000u,
                        uint32_t extraStatus = rx_status::secNone, bool addFcs = true,
                        bool addPadAfterIv = false, uint32_t rateOverride = 0,
                        uint16_t phyInfo = 0, uint32_t reorderData = 0x7f000000u) {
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
        desc.phyInfo = phyInfo;
        desc.macPhyBand = (channel <= 14 ? 1u : 0u) << 6;
        desc.status = rx_status::crcOk | rx_status::overrunOk | extraStatus;
        desc.reorderData = reorderData;
        desc.rateNFlags = rateOverride ? rateOverride : (rate_v2::modOfdm | rate_v2::antAb);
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

    static void appendHe80Ies(std::vector<uint8_t> &f, uint8_t primaryCh, uint8_t centerCh) {
        // HT Capabilities (ID 45, 26 B): 40 MHz + LDPC + SGI20/40 + 2x2 MCS 0..15.
        uint8_t htCap[28]{45, 26};
        htCap[2] = 0x6f; htCap[3] = 0x01; // LDPC | 40MHz | SGI20 | SGI40 | RX_STBC_1
        htCap[4] = 0x17;                  // max A-MPDU exp=3, spacing=5
        htCap[5] = 0xff; htCap[6] = 0xff; // 2-SS MCS 0..15
        f.insert(f.end(), htCap, htCap + sizeof(htCap));

        // HT Operation (ID 61, 22 B): primaryCh, secondary channel above (+1).
        uint8_t htOp[24]{61, 22};
        htOp[2] = primaryCh;
        htOp[3] = 0x05; // sec ch above + any channel width
        f.insert(f.end(), htOp, htOp + sizeof(htOp));

        // VHT Capabilities (ID 191, 12 B): LDPC + SGI80 + RX_STBC_1 + max A-MPDU exp=7 + 2-SS MCS 0..9.
        uint8_t vhtCap[14]{191, 12};
        const uint32_t vcap = 0x03800130u; // max_ampdu=7, RX_STBC_1, SGI80, RXLDPC
        memcpy(vhtCap + 2, &vcap, 4);
        const uint16_t vhtMcs = 0xfffa; // 2-SS MCS 0..9
        memcpy(vhtCap + 6, &vhtMcs, 2);
        memcpy(vhtCap + 10, &vhtMcs, 2);
        f.insert(f.end(), vhtCap, vhtCap + sizeof(vhtCap));

        // VHT Operation (ID 192, 5 B): 80 MHz centered on centerCh.
        const uint8_t vhtOp[] = {192, 5, 1, centerCh, 0, 0xfc, 0xff};
        f.insert(f.end(), vhtOp, vhtOp + sizeof(vhtOp));

        // HE Capabilities (ID 255 ext 35, 22 B): 2-SS HE80 MCS 0..11, LDPC, STBC, HTC/BSR/OMI/BQR.
        uint8_t heCap[24]{255, 22, 35};
        heCap[3] = 0x01; heCap[4] = 0x08; heCap[5] = 0x08; heCap[6] = 0x1a; heCap[7] = 0x04;
        heCap[9] = 0x44; heCap[10] = 0x20; heCap[11] = 0x08; heCap[18] = 0x80; // 5G 40/80, LDPC, STBC, 16us nom pad
        const uint16_t heMcs = 0xfffa; // 2-SS MCS 0..11
        memcpy(heCap + 20, &heMcs, 2);
        memcpy(heCap + 22, &heMcs, 2);
        f.insert(f.end(), heCap, heCap + sizeof(heCap));

        // HE Operation (ID 255 ext 36, 7 B): BSS Color 27 enabled.
        const uint8_t heOp[] = {255, 7, 36, 0x04, 0x00, 0x00, 27, 0xfc, 0xff};
        f.insert(f.end(), heOp, heOp + sizeof(heOp));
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
            if (tkipGroupAp) {
                // Mixed WPA/WPA2 router: RSN IE with Group TKIP, Pairwise [TKIP, CCMP], PSK + WPA1 IE.
                const uint8_t rsn[] = {
                    48, 24,
                    0x01, 0x00,
                    0x00, 0x0f, 0xac, 0x02,       // group TKIP
                    0x02, 0x00,                   // 2 pairwise suites
                    0x00, 0x0f, 0xac, 0x02,       // pairwise TKIP
                    0x00, 0x0f, 0xac, 0x04,       // pairwise CCMP-128
                    0x01, 0x00,                   // 1 AKM
                    0x00, 0x0f, 0xac, 0x02,       // PSK
                    0x00, 0x00,
                };
                const uint8_t wpa1[] = {
                    221, 22,
                    0x00, 0x50, 0xf2, 0x01, 0x01, 0x00,
                    0x00, 0x50, 0xf2, 0x02,
                    0x01, 0x00, 0x00, 0x50, 0xf2, 0x02,
                    0x01, 0x00, 0x00, 0x50, 0xf2, 0x02,
                };
                f.insert(f.end(), rsn, rsn + sizeof(rsn));
                f.insert(f.end(), wpa1, wpa1 + sizeof(wpa1));
            } else {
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
        }
        if (wmmAp) appendWmmParamIe(f, wmmCount, aifsnBe);
        if (he80Ap) appendHe80Ies(f, channel, uint8_t(channel + 6));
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
        } else if (offset == csr::intMask) {
            if (value == 0u) {
                sawMaskZeroSincePoll = true;
                intMaskedOnPoll = true;
            }
            const bool wasAsserted = (regs[csr::intStatus / 4] & regs[csr::intMask / 4]) != 0;
            regs[offset / 4] = value;
            if (!msixMode && !wasAsserted && (regs[csr::intStatus / 4] & value) != 0) fireIrqEdge();
            return true;
        } else if (offset == csr::intStatus) {
            if (regs[csr::fhIntStatus / 4] != 0 && !sawFhClearSincePoll) ++pollClearOrderErrors;
            if (sawFhClearSincePoll) fhClearedBeforeInt = true;
            if ((value & ~csr::intInitMaskBz) == ~csr::intInitMaskBz) intClearedWithUnmasked = true;
            regs[offset / 4] &= ~value;
            sawFhClearSincePoll = false;
            return true;
        } else if (offset == csr::fhIntStatus) {
            if ((value & 0x40030000u) == 0x40030000u) fhIntCleared = true;
            sawFhClearSincePoll = true;
            regs[offset / 4] &= ~value;
            return true;
        } else if (offset == csr::msixFhIntCausesAd || offset == csr::msixHwIntCausesAd) {
            regs[offset / 4] &= ~value;
            return true;
        } else if (offset == csr::msixBase + 0x810u) {
            msixAutomask &= ~value;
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
                    if (scd.u.add.staMask == 1u) sta0Flushed = false;
                    ++scdAddCount;
                    TxQueueCfgRsp rsp{uint16_t(qid), 0, uint16_t(initPtr), 0};
                    injectRx(wh.groupId, wh.cmd, 0, wh.sequence,
                             reinterpret_cast<const uint8_t *>(&rsp), sizeof(rsp));
                } else if (scd.operation == scd_queue_op::remove) {
                    if (scd.u.remove.staMask == 1u && scd.u.remove.tid == txq_tid::mgmt) {
                        assert(!staMacAssoc &&
                               "MAC_CONFIG(is_assoc=0) must precede STA 0 mgmt TXQ removal (UMAC 0x20103311)");
                        assert(sta0Flushed &&
                               "TXPATH_FLUSH(0) must precede STA 0 TXQ removal (Linux mld/sta.c:921)");
                    }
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
                        rsp.queues[n].readAfterFlush = uint16_t(q.readPtr);
                        ++n;
                    }
                }
                rsp.numFlushedQueues = n;
                if (fl.staId == 0u) {
                    ++sta0FlushCount;
                    sta0Flushed = true;
                }
                injectRx(wh.groupId, wh.cmd, 0, wh.sequence,
                         reinterpret_cast<const uint8_t *>(&rsp), sizeof(rsp));
                cmdReadPtr = (cmdReadPtr + 1u) & 0xffffu;
                continue;
            }

            if (wh.groupId == mld_cmd::grpDataPath && wh.cmd == 0x16u) { // RX_BAID_ALLOCATION_CONFIG_CMD
                assert(wh.length == 16u);
                uint32_t action = 0, staMask = 0;
                memcpy(&action, buf + sizeof(wh), 4);
                memcpy(&staMask, buf + sizeof(wh) + 4, 4);
                assert(staMask == 1u);
                if (action == 0u) { // add
                    const uint8_t tid = buf[sizeof(wh) + 8];
                    ++rxBaidAddCount;
                    uint32_t rspBaid = failNextRxBaid ? 0x7fu : nextRxBaid++;
                    failNextRxBaid = false;
                    if (rspBaid < 32u) activeRxBaMask |= uint8_t(1u << tid);
                    injectRx(wh.groupId, wh.cmd, 0, wh.sequence,
                             reinterpret_cast<const uint8_t *>(&rspBaid), 4);
                } else if (action == 2u) { // remove
                    uint32_t tid = 0;
                    memcpy(&tid, buf + sizeof(wh) + 8, 4);
                    assert(tid < 8u && (activeRxBaMask & (1u << tid)) != 0);
                    activeRxBaMask &= uint8_t(~(1u << tid));
                    ++rxBaidRemoveCount;
                    uint32_t ok = 0;
                    injectRx(wh.groupId, wh.cmd, 0, wh.sequence, reinterpret_cast<const uint8_t *>(&ok), 4);
                } else {
                    assert(false);
                }
                cmdReadPtr = (cmdReadPtr + 1u) & 0xffffu;
                continue;
            }

            // Live BE200 c110 firmware returns non-zero first dwords on successful MLD control
            // commands (e.g. SESSION_PROTECTION_CMD, SEC_KEY_CMD); Linux iwl_mld_send_cmd_pdu
            // treats the HCMD ACK itself as success without assuming payload[0] == 0.
            uint32_t ok = ((wh.groupId == mld_cmd::grpMacConf && wh.cmd == mld_cmd::sessionProtection) ||
                           (wh.groupId == mld_cmd::grpDataPath && wh.cmd == mld_cmd::secKey))
                              ? 1u
                              : 0u;
            if (failNextScanReq && wh.groupId == scan_cmd::grpLong && wh.cmd == scan_cmd::scanReqUmac) {
                failNextScanReq = false;
                ok = 1u;
                injectRx(wh.groupId, wh.cmd, 0, wh.sequence, reinterpret_cast<const uint8_t *>(&ok), 4);
                cmdReadPtr = (cmdReadPtr + 1u) & 0xffffu;
                continue;
            }
            if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::mccUpdate) {
                MccUpdateCmd mcc{};
                assert(wh.length == sizeof(mcc));
                memcpy(&mcc, buf + sizeof(wh), sizeof(mcc));
                if (!mccUpdateSeen) {
                    assert(mcc.mcc == 0x5a5au && mcc.sourceId == mcc_source::getCurrent);
                }
                mccUpdates.push_back({mcc.mcc, mcc.sourceId, !txAntSeen});
                mccUpdateSeen = true;
                if (mccReplyAsV8) {
                    MccUpdateRespV8Header rsp{};
                    rsp.status = mccReplyStatus;
                    rsp.mcc = (mcc.mcc == 0x5a5au) ? uint16_t(0x3030u) : mcc.mcc;
                    rsp.sourceId = (mcc.mcc == 0x5a5au) ? mcc_source::getCurrent : mcc.sourceId;
                    injectRx(wh.groupId, wh.cmd, 0, wh.sequence,
                             reinterpret_cast<const uint8_t *>(&rsp), sizeof(rsp));
                } else {
                    injectRx(wh.groupId, wh.cmd, 0, wh.sequence, reinterpret_cast<const uint8_t *>(&ok), 4);
                }
                cmdReadPtr = (cmdReadPtr + 1u) & 0xffffu;
                continue;
            }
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
                    // Populate full 15-dword UMAC & 9-dword LMAC1 SRAM error tables and raise SW_ERR.
                    const uint32_t umac[15] = {
                        1u, 0x20000066u, 0x00c01122u, 0x00c03344u,
                        0x00c05566u, 0x00c07788u, 0x11112222u, 0x33334444u, 0x55556666u,
                        0x0000006eu, 0x00000001u, 0x00c10000u, 0x00c10040u,
                        0x010d0042u, 0x00000081u
                    };
                    const uint32_t lmac[9] = {
                        2u, 0x0000107au, 0x00000ef3u, 0x00000000u,
                        0x002c280au, 0x002bb0d0u, 0x00000000u, 0xaaaa0001u, 0xbbbb0002u
                    };
                    for (uint32_t i = 0; i < 15u; ++i) setSram32(0x00254ae0u + i * 4u, umac[i]);
                    for (uint32_t i = 0; i < 9u; ++i) setSram32(0x002f74a0u + i * 4u, lmac[i]);
                    // Verified on live BE200 (BZ) + Linux iwl-csr.h:637: SW_ERR is BIT(5), not BIT(25).
                    regs[csr::intStatus / 4] |= csr::intBitSwErrBz;
                    cmdReadPtr = (cmdReadPtr + 1u) & 0xffffu;
                    continue;
                }
                // Firmware delivers INIT_COMPLETE_NOTIF after PHY_CONFIGURATION_CMD!
                injectRx(mld_cmd::grpLegacy, mld_cmd::initCompleteNotif, 0, seqRxNotificationBit, nullptr, 0);
            } else if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::txAntConfig) {
                TxAntCfgCmd ant{};
                assert(wh.length == sizeof(ant));
                memcpy(&ant, buf + sizeof(wh), sizeof(ant));
                assert(ant.valid == 3u);
                txAntSeen = true;
            } else if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::btConfig) {
                BtCoexCmd bt{};
                assert(wh.length == sizeof(bt));
                memcpy(&bt, buf + sizeof(wh), sizeof(bt));
                assert(txAntSeen && !socCfgSeen &&
                       "BT_CONFIG must follow TX_ANT_CONFIGURATION_CMD and precede SOC_CONFIGURATION_CMD (mld/fw.c:506)");
                assert(bt.mode == bt_coex::modeNw &&
                       bt.enabledModules == (bt_coex::mplutEnabled | bt_coex::highBandRet));
                btCfgSeen = true;
            } else if (wh.groupId == mld_cmd::grpSystem && wh.cmd == mld_cmd::socConfig) {
                SocConfigCmd soc{};
                assert(wh.length == sizeof(soc));
                memcpy(&soc, buf + sizeof(wh), sizeof(soc));
                assert(btCfgSeen && "SOC_CONFIGURATION_CMD must follow BT_CONFIG");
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
            } else if (wh.groupId == mld_cmd::grpLong && wh.cmd == mld_cmd::macPmPowerTable) {
                MacPowerCmd pm{};
                assert(wh.length == sizeof(pm));
                memcpy(&pm, buf + sizeof(wh), sizeof(pm));
                assert(link0Exists && "MAC_PM_POWER_TABLE must follow default LINK 0 creation (mld/mac80211.c:722)");
                assert(pm.idAndColor == 0u && pm.flags == 0u && pm.keepAliveSeconds >= 25u &&
                       pm.rxDataTimeout == 100000u && pm.txDataTimeout == 100000u);
                lastMacPower = pm;
                ++macPowerCount;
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
                if (rm.staId == 0u) {
                    assert(!staMacAssoc &&
                           "MAC_CONFIG(MODIFY, is_assoc=0) must precede STA_REMOVE(0) (UMAC 0x20103311)");
                    assert(sta0Flushed &&
                           "TXPATH_FLUSH(0) must precede STA_REMOVE(0) (Linux mld/sta.c:921)");
                    assert(activeRxBaMask == 0u &&
                           "All Station RX BAIDs must be removed BEFORE STA_REMOVE(0)");
                }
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
                    assert(!link0Exists && "LINK 0 must be removed BEFORE MAC 0 removal (mld/mac80211.c:767)");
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
                    assert(!link0Exists && "Duplicate LINK_CONFIG_CMD ADD for LINK 0");
                    assert(lc.phyId == 0xffffffffu && lc.active == 0 && lc.modifyMask == 0);
                    link0Exists = true;
                    link0BoundPhy = 0xffffffffu;
                    link0Active = false;
                } else if (lc.action == uint32_t(CtxtAction::Modify)) {
                    assert(link0Exists && "LINK_CONFIG_CMD MODIFY requires existing LINK 0");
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
                    if (injectBurstBeforeNextLinkModify > 0) {
                        const unsigned cnt = injectBurstBeforeNextLinkModify;
                        injectBurstBeforeNextLinkModify = 0;
                        for (unsigned k = 0; k < cnt; ++k) {
                            std::vector<uint8_t> qos(26 + 8 + 46, 0);
                            qos[0] = 0x88; qos[1] = 0x42;
                            memcpy(qos.data() + 4, staMac, 6);
                            memcpy(qos.data() + 10, apBssid, 6);
                            memcpy(qos.data() + 16, burstPeerEth, 6);
                            const uint16_t sn = uint16_t((burstStartSn + k) & 4095u);
                            const uint16_t sc = uint16_t(sn << 4);
                            qos[22] = uint8_t(sc & 0xffu); qos[23] = uint8_t(sc >> 8);
                            qos[24] = 0;
                            const uint8_t snapHdr[8] = {0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00};
                            memcpy(qos.data() + 26, snapHdr, 8);
                            char tag[9];
                            snprintf(tag, sizeof(tag), "SYNCB_%02u", k);
                            memcpy(qos.data() + 34, tag, 8);
                            const auto ccmp = wrapCcmpExtIv(qos, burstStartPn + k, 0, true);
                            const uint32_t rdata = (5u << 24) | (uint32_t(sn) << 12) | ((sn + 1u) & 0xfffu);
                            injectAirFrame(36, ccmp.data(), uint16_t(ccmp.size()), 250000u + k * 50u,
                                           rx_status::secCcm | rx_status::decrypted | rx_status::micOk | rx_status::icvOk,
                                           true, true, burstRate, uint16_t(1u << 5), rdata);
                        }
                    }
                } else if (lc.action == uint32_t(CtxtAction::Remove)) {
                    assert(link0Exists && !link0Active && lc.phyId == 0xffffffffu);
                    link0Exists = false;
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
                assert(link0Exists &&
                       "Default LINK 0 referenced by scanStartMacOrLinkId=0 must exist for every UMAC scan");
                assert((req.scanParams.generalParams.flags & scan_flags_v2::ntfyIterComplete) == 0 &&
                       "Regular UMAC scan must not set NTFY_ITER_COMPLETE");
                assert(req.scanParams.generalParams.activeDwell[0] == 10u &&
                       req.scanParams.generalParams.passiveDwell[0] == 110u);
                ++scanReqCount;
                lastScanReq = req;
                const auto bcn = buildBeacon(36, secureAp ? "BE200WPA2" : "BE200Lab");
                injectAirFrame(36, bcn.data(), uint16_t(bcn.size()), 100000u);
                if (deferScanComplete) {
                    pendingScanUid = req.uid;
                    hasPendingScan = true;
                } else {
                    ScanCompleteUmac comp{};
                    comp.uid = req.uid;
                    comp.status = 1; // IWL_SCAN_OFFLOAD_COMPLETED (fw/api/scan.h:184)
                    injectRx(scan_cmd::grpLegacy, scan_cmd::scanCompleteUmac, 0, seqRxNotificationBit,
                             reinterpret_cast<const uint8_t *>(&comp), sizeof(comp));
                }
            } else if (wh.groupId == scan_cmd::grpLong && wh.cmd == scan_cmd::scanAbortUmac) {
                ++scanAbortCount;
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
            if (withholdQosTxResp && dot11[0] == 0x88) {
                q->readPtr = nextRead;
                continue;
            }
            if (useBaNotifForQos && dot11[0] == 0x88) {
                struct __attribute__((packed)) SingleBaNotif {
                    CompressedBaNotif hdr;
                    CompressedBaTfd tfd;
                } ba{};
                ba.hdr.staId = 0;
                ba.hdr.txed = 1;
                ba.hdr.done = 1;
                ba.hdr.txRate = lastTxRateForBa;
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
                if (he80Ap) appendHe80Ies(resp, 36, 42);
                injectAirFrame(36, resp.data(), uint16_t(resp.size()), 130000u);
                if (secureAp && !externalEapol) injectEapolFromAp(1, 145000u);
            } else if ((fc0 == 0x08 || fc0 == 0x88) && dot11.size() >= mhBytes + 8) {
                const bool isEapol = dot11[mhBytes + 6] == 0x88 && dot11[mhBytes + 7] == 0x8e;
                if (isEapol && secureAp && !externalEapol && dot11.size() >= mhBytes + 13) {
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
    uint32_t rxReadyLimit = UINT32_MAX;
    std::vector<std::vector<uint8_t>> rxEth;
    std::vector<TxMeasurement> txSamples;

    void found(uint64_t, const Profile &, const uint8_t *, unsigned) override { ++foundCount; }
    void scanned(uint64_t, Result r) override { scanDone = true; scanResult = r; }
    bool stopping() const override { return false; }
    bool receiveReady() override { return rxEth.size() < rxReadyLimit; }
    void joined(uint64_t, const Profile &, uint16_t aid, const LinkPhy &) override {
        joinedFlag = true;
        joinedAid = aid;
    }
    void ended(uint64_t, Cause, uint16_t) override { endedFlag = true; }
    void txMeasurement(uint64_t, const TxMeasurement &sample) override {
        txSamples.push_back(sample);
    }
    bool ethernet(uint64_t, const uint8_t *pkt, unsigned n, Ac) override {
        rxEth.emplace_back(pkt, pkt + n);
        return true;
    }
};

Region makeTestRegion() {
    Region r{};
    memcpy(r.code, "US", 3);
    r.indoors = true;
    r.count = 9;
    r.rules[0] = {1, 40, true, false, false};
    r.rules[1] = {6, 40, true, false, false};
    r.rules[2] = {11, 40, true, false, false};
    r.rules[3] = {36, 80, true, false, false};
    r.rules[4] = {40, 80, true, false, false};
    r.rules[5] = {44, 80, true, false, false};
    r.rules[6] = {48, 80, true, false, false};
    r.rules[7] = {52, 80, true, false, true};
    r.rules[8] = {56, 80, true, false, true};
    r.wide[0] = ChannelSpec(5, 36, 38, 40);
    r.wide[1] = ChannelSpec(5, 36, 42, 80);
    r.wideCount = 2;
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
    assert(pci.mccUpdateSeen && pci.txAntSeen && pci.btCfgSeen && pci.socCfgSeen && !pci.rfhQueueSeen &&
           pci.scanCfgSeen && pci.powerTableSeen && pci.macPowerCount == 1 && machine.isReady());
    assert(machine.mldState().hasMac() && machine.mldState().hasLink() &&
           !machine.mldState().hasActiveConnection() && pci.link0Exists &&
           pci.macAddCount == 1 && pci.macRemoveCount == 0);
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

    // 4. Leave AP: wait for Deauth TX + clear(); MAC 0 and default inactive LINK 0 MUST remain resident!
    assert(machine.session.leave(Cause::Requested));
    assert(host.endedFlag);
    for (int i = 0; i < 6 && !machine.session.idle(); ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(machine.session.idle() && !machine.session.online());
    assert(machine.mldState().hasMac() && machine.mldState().hasLink() &&
           !machine.mldState().hasActiveConnection() && pci.link0Exists);
    assert(pci.scdAddCount == 2 && pci.scdRemoveCount == 2 && pci.mgmtTxCount >= 3);
    assert(pci.macRemoveCount == 0 && "MAC 0 must remain resident after disconnect");

    // 4b. Unassociated post-disconnect scan runs cleanly with persistent default LINK 0!
    host.scanDone = false;
    host.scanResult = Result::Failed;
    scan.deadlineUs = now + 2000000ULL;
    assert(machine.session.scan(3, scan, now));
    for (int i = 0; i < 6; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(host.scanDone && host.scanResult == Result::Complete && pci.link0Exists);

    // 5. Private Wi-Fi Address rotation removes LINK 0 -> MAC 0, then re-adds MAC 0 -> LINK 0 -> MAC_PM_POWER_TABLE.
    const unsigned pmBeforeRotate = pci.macPowerCount;
    const MacAddress rotated{{0x02, 0xbe, 0x20, 0x00, 0x00, 0x88}};
    assert(machine.session.localAddress(rotated));
    assert(pci.macRemoveCount == 1 && pci.macAddCount == 2 && pci.link0Exists &&
           pci.macPowerCount == pmBeforeRotate + 1);
    assert(machine.mldState().stationMac() == rotated);
    assert(machine.cmdState().pending() == 0);

    // 6. Full shutdown removes LINK 0 -> MAC 0, drains PCIe BEFORE closing PCI, issues BZ SW reset, frees DMA!
    assert(machine.shutdown(Cause::Requested));
    assert(xfer.drainedWhileOpen && "io->drained() must run while IOPCIDevice is still open");
    assert(!machine.mldState().hasMac() && !machine.mldState().hasLink() && !pci.link0Exists &&
           pci.macRemoveCount == 2);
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
    assert(machine.faultTag() && strcmp(machine.faultTag(), "fw-sw-err") == 0 &&
           "SW_ERR_BZ must report specific fw-sw-err fault tag");
    assert(machine.bootStage() == BootPhase::WaitPhyCfgRsp);
    assert((machine.lastCsrIntValue() & csr::intBitSwErrBz) != 0);
    assert((machine.lastCsrIntValue() & csr::intBitSwErr) != 0 &&
           "Boot CSR_INT trace must OR-accumulate all observed interrupt bits");
    const auto &fw = machine.fwError();
    assert(fw.umacErrValid == 1u && fw.umacErrId == 0x20000066u &&
           fw.umacBlink1 == 0x00c01122u && fw.umacBlink2 == 0x00c03344u &&
           fw.umacIlink2 == 0x00c07788u &&
           fw.umacData1 == 0x11112222u && fw.umacData2 == 0x33334444u &&
           fw.umacData3 == 0x55556666u &&
           fw.umacCmdHeader == 0x010d0042u && fw.umacNicIsrPref == 0x00000081u);
    assert(fw.lmacErrValid == 2u && fw.lmacErrId == 0x0000107au &&
           fw.lmacHwStatus0 == 0x00000ef3u && fw.lmacBlink2 == 0x002c280au &&
           fw.lmacData1 == 0xaaaa0001u && fw.lmacData2 == 0xbbbb0002u);

    assert(machine.shutdown(Cause::Hardware));
    assert(dma.liveCount() == 0);
}

void testMccChubLarUpdate() {
    SimDma dma;
    SimBe200Air pci(dma);
    pci.deferScanComplete = true;
    RadioState radio(makeTestRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    NullAuth auth;
    Machine machine(pci, dma, radio, core, counters, host, auth);

    uint64_t now = 8000000ULL;
    bootMachine(machine, pci, now);
    assert(pci.mccUpdates.size() == 1 && pci.mccUpdates[0].mcc == 0x5a5au &&
           pci.mccUpdates[0].sourceId == mcc_source::getCurrent);

    // 1. Start unassociated scan and deliver MCC_CHUB_UPDATE_CMD ('CN', MCC_SOURCE_WIFI) mid-scan:
    //    Machine MUST latch it without sending MCC_UPDATE_CMD during the active scan!
    ScanPlan scan{};
    scan.method = ScanMethod::Active;
    scan.specified = 1;
    scan.channels[36] = 2;
    scan.deadlineUs = now + 2000000ULL;
    assert(machine.session.scan(50, scan, now));
    now += 5000;
    assert(machine.session.update(now));
    assert(pci.hasPendingScan && machine.scanState().isRunning());

    MccChubNotif cnNotif{uint16_t((uint16_t('C') << 8) | uint16_t('N')), mcc_source::wifi, 0};
    pci.injectRx(mld_cmd::grpLegacy, mld_cmd::mccChubUpdateNotif, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&cnNotif), sizeof(cnNotif));
    now += 5000;
    assert(machine.session.update(now));
    assert(pci.mccUpdates.size() == 1 &&
           "MCC_UPDATE_CMD must be deferred while a UMAC scan is actively running");

    // 2. Complete scan -> Machine sends deferred MCC_UPDATE_CMD('CN', MCC_SOURCE_WIFI) cleanly!
    pci.completeDeferredScan(scan_complete_status::completed);
    for (int i = 0; i < 4 && pci.mccUpdates.size() < 2; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(host.scanDone && host.scanResult == Result::Complete);
    assert(pci.mccUpdates.size() == 2 && pci.mccUpdates[1].mcc == 0x434eu &&
           pci.mccUpdates[1].sourceId == mcc_source::wifi);

    // 3. Join Open AP -> while associated, MCC_SOURCE_WIFI update MUST be ignored (linux_mcc.c:267),
    //    while non-Wi-Fi source (e.g. MCC_SOURCE_ME = 1) is still applied!
    pci.deferScanComplete = false;
    Join join{};
    memcpy(join.name, "BE200Lab", 8);
    join.length = 8;
    join.protection = Protection::Open;
    assert(machine.session.join(51, join, now));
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
    assert(host.joinedFlag && machine.mldState().isAssociated());

    MccChubNotif jpWifi{uint16_t((uint16_t('J') << 8) | uint16_t('P')), mcc_source::wifi, 0};
    pci.injectRx(mld_cmd::grpLegacy, mld_cmd::mccChubUpdateNotif, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&jpWifi), sizeof(jpWifi));
    for (int i = 0; i < 4; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(pci.mccUpdates.size() == 2 &&
           "Associated STA must ignore MCC_SOURCE_WIFI MCC_CHUB_UPDATE_CMD (mld/mcc.c:267)");

    MccChubNotif jpMe{uint16_t((uint16_t('J') << 8) | uint16_t('P')), 1u, 0};
    pci.injectRx(mld_cmd::grpLegacy, mld_cmd::mccChubUpdateNotif, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&jpMe), sizeof(jpMe));
    for (int i = 0; i < 4 && pci.mccUpdates.size() < 3; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(pci.mccUpdates.size() == 3 && pci.mccUpdates[2].mcc == 0x4a50u &&
           pci.mccUpdates[2].sourceId == 1u);
    assert(machine.confirmedMccValue() == 0x4a50u && machine.confirmedMccSourceValue() == 1u);

    // 4. Invalid MCC response status must NOT overwrite confirmed MCC state.
    pci.mccReplyStatus = mcc_status::invalid;
    MccChubNotif badUs{uint16_t((uint16_t('U') << 8) | uint16_t('S')), 1u, 0};
    pci.injectRx(mld_cmd::grpLegacy, mld_cmd::mccChubUpdateNotif, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&badUs), sizeof(badUs));
    for (int i = 0; i < 4 && pci.mccUpdates.size() < 4; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(pci.mccUpdates.size() == 4 && machine.confirmedMccValue() == 0x4a50u &&
           machine.confirmedMccSourceValue() == 1u);

    const uint16_t savedMcc = machine.confirmedMccValue();
    const uint8_t savedSrc = machine.confirmedMccSourceValue();
    assert(machine.shutdown(Cause::Sleep));
    assert(dma.liveCount() == 0);

    // 5. Sleep/wake resume: replay saved MCC after initial ZZ/GET_CURRENT and BEFORE TX_ANT
    //    (matching Linux mld/mcc.c:175-199 iwl_mld_apply_last_mcc).
    SimBe200Air resumePci(dma);
    assert(core.apply(Step::Resume, 0));
    Machine resumed(resumePci, dma, radio, core, counters, host, auth);
    resumed.setResumeMcc(savedMcc, savedSrc);
    now += 100000;
    bootMachine(resumed, resumePci, now);
    assert(resumePci.mccUpdates.size() == 2 &&
           resumePci.mccUpdates[0].mcc == 0x5a5au &&
           resumePci.mccUpdates[0].sourceId == mcc_source::getCurrent &&
           resumePci.mccUpdates[1].mcc == savedMcc &&
           resumePci.mccUpdates[1].sourceId == savedSrc &&
           resumePci.mccUpdates[1].beforeTxAnt &&
           "Resume boot must replay confirmed LAR MCC immediately after ZZ/GET_CURRENT");
    assert(resumed.confirmedMccValue() == savedMcc &&
           resumed.confirmedMccSourceValue() == savedSrc);
    assert(resumed.shutdown(Cause::Requested));
    assert(dma.liveCount() == 0);
}

void testLinkedSlicedScanAndCancel() {
    SimDma dma;
    SimBe200Air pci(dma);
    RadioState radio(makeTestRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    NullAuth auth;
    Machine machine(pci, dma, radio, core, counters, host, auth);
    machine.session.background = stationScans();

    uint64_t now = 4000000ULL;
    bootMachine(machine, pci, now);

    // Join Open AP on ch 36.
    ScanPlan initScan{};
    initScan.method = ScanMethod::Active;
    initScan.specified = 1;
    initScan.channels[36] = 2;
    initScan.deadlineUs = now + 2000000ULL;
    assert(machine.session.scan(20, initScan, now));
    for (int i = 0; i < 6; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(host.scanDone && host.scanResult == Result::Complete);

    Join join{};
    memcpy(join.name, "BE200Lab", 8);
    join.length = 8;
    join.protection = Protection::Open;
    assert(machine.session.join(21, join, now));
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
    assert(host.joinedFlag && machine.session.online());

    // 1. Multi-channel linked background scan (4 active + 2 passive DFS = 6 channels).
    // With WA_SCAN_SLICES (sliceUs=400ms), each slice takes 120ms (< 400ms), whereas an unsliced
    // scan across 6 channels would exceed 400ms and fail with Result::TimedOut!
    pci.deferScanComplete = true;
    pci.scanReqCount = 0;
    host.scanDone = false;
    host.scanResult = Result::Failed;
    ScanPlan bg{};
    bg.method = ScanMethod::Active;
    bg.specified = 1;
    bg.channels[1] = 2;
    bg.channels[6] = 2;
    bg.channels[11] = 2;
    bg.channels[36] = 2;
    bg.channels[52] = 1;
    bg.channels[56] = 1;
    bg.deadlineUs = now + 10000000ULL;
    assert(machine.session.scan(22, bg, now));

    // Wait initialHomeUs (200ms) so first slice submits.
    for (int i = 0; i < 10 && !pci.hasPendingScan; ++i) {
        now += 30000;
        assert(machine.session.update(now));
    }
    assert(pci.hasPendingScan && pci.scanReqCount == 1);
    assert(pci.lastScanReq.scanParams.generalParams.maxOutOfTime[0] > 0 &&
           pci.lastScanReq.scanParams.generalParams.suspendTime[0] > 0 &&
           "Linked UMAC scan must program maxOutOfTime and suspendTime");
    assert((pci.lastScanReq.scanParams.generalParams.flags & scan_flags_v2::adaptiveDwell) != 0 &&
           "UMAC scan must enable adaptive dwell");
    assert(pci.lastScanReq.scanParams.channelParams.count <= 2 &&
           pci.lastScanReq.scanParams.generalParams.adwellMaxBudget <= 80u &&
           "Sliced linked scan must cap channels and adaptive dwell budget within sliceUs");

    // Simulate realistic per-slice duration (120 ms per slice, > 400 ms total across all slices).
    unsigned slicesCompleted = 0;
    for (int guard = 0; guard < 40 && !host.scanDone; ++guard) {
        if (pci.hasPendingScan) {
            now += 120000; // 120 ms on-air slice duration (< 400 ms slice limit)
            pci.completeDeferredScan(scan_complete_status::completed);
            ++slicesCompleted;
        } else {
            now += 35000; // home rest (>= minHomeUs 30 ms)
        }
        assert(machine.session.update(now));
    }
    assert(host.scanDone && host.scanResult == Result::Complete &&
           "Linked sliced scan must complete without 400 ms slice timeout");
    assert(slicesCompleted >= 3 && "6 channels (4 active + 2 passive) must span >= 3 slices");
    assert(machine.session.online() && !machine.isFaulted());

    // Wait minHomeUs (30 ms) home rest after final scan return before issuing next scan.
    now += 35000;
    assert(machine.session.update(now));

    // 2. Rejected SCAN_REQ_UMAC (non-zero HCMD status) must finish Failed without sticking running=true.
    pci.failNextScanReq = true;
    host.scanDone = false;
    host.scanResult = Result::Complete;
    ScanPlan rej{};
    rej.method = ScanMethod::Active;
    rej.specified = 1;
    rej.channels[36] = 2;
    rej.deadlineUs = now + 5000000ULL;
    assert(machine.session.scan(23, rej, now));
    for (int i = 0; i < 12 && !host.scanDone; ++i) {
        now += 30000;
        assert(machine.session.update(now));
    }
    assert(host.scanDone && host.scanResult == Result::Failed &&
           !machine.scanState().isRunning() && !machine.isFaulted());

    now += 35000;
    assert(machine.session.update(now));

    // 3. Double cancel (cancel followed by leave while SCAN_COMPLETE_UMAC is still in flight)
    //    must be idempotent, emit only ONE SCAN_ABORT_UMAC, and never fault the machine!
    pci.scanAbortCount = 0;
    host.scanDone = false;
    ScanPlan cscan{};
    cscan.method = ScanMethod::Active;
    cscan.specified = 1;
    cscan.channels[36] = 2;
    cscan.deadlineUs = now + 5000000ULL;
    assert(machine.session.scan(24, cscan, now));
    for (int i = 0; i < 10 && !pci.hasPendingScan; ++i) {
        now += 30000;
        assert(machine.session.update(now));
    }
    assert(pci.hasPendingScan);
    // First cancel via timeout (advance past 400 ms slice deadline).
    now += 450000;
    assert(machine.session.update(now));
    assert(host.scanDone && host.scanResult == Result::TimedOut && pci.scanAbortCount == 1);
    assert(!machine.isFaulted());
    // Second cancel via session.leave() while SCAN_COMPLETE_UMAC still hasn't arrived!
    assert(machine.session.leave(Cause::Requested));
    assert(!machine.isFaulted() && pci.scanAbortCount == 1);
    // Complete the aborted scan and finish leaving cleanly.
    pci.completeDeferredScan(scan_complete_status::aborted);
    for (int i = 0; i < 10 && !machine.session.idle(); ++i) {
        now += 10000;
        assert(machine.session.update(now));
    }
    assert(machine.session.idle() && !machine.isFaulted());
    assert(machine.shutdown(Cause::Requested));
    assert(dma.liveCount() == 0);
}

void testInterruptModesMsixAndMsi() {
    class SimIrqTransfer final : public Transfer {
        SimBe200Air &dev;
        InterruptGate gate{};
    public:
        explicit SimIrqTransfer(SimBe200Air &p) : dev(p) {}
        bool reserve(unsigned) override { return true; }
        DmaPage page(unsigned) const override { return {}; }
        bool release() override { return true; }
        void master(bool) override {}
        bool drained() override { return dev.openState(); }
        bool bind(int) override {
            dev.irqGate = &gate;
            dev.irqEnabledInHost = true;
            return true;
        }
        uint32_t interrupts() const override { return dev.irqEdgeCount; }
        InterruptGate &interruptGate() override { return gate; }
        bool unbind() override {
            dev.irqEnabledInHost = false;
            dev.irqGate = nullptr;
            return true;
        }
        void delayUs(unsigned) override {}
    };

    auto runMode = [](bool useMsix) {
        SimDma dma;
        SimBe200Air pci(dma);
        pci.msixMode = useMsix;
        SimIrqTransfer xfer(pci);
        RadioState radio(makeTestRegion());
        Control core{};
        assert(core.apply(Step::Init, 1));
        Counters counters{};
        SimHost host;
        NullAuth auth;
        Machine machine(pci, dma, radio, core, counters, host, auth, &xfer, useMsix);

        static uint8_t iml[64]{0x11}, lmac0[64]{0x22}, umac0[64]{0x33};
        static uint8_t p0[16]{0xaa}, p1[32]{0xbb};
        FirmwareChunk lmac[1] = {{0x00200000, lmac0, sizeof(lmac0)}};
        FirmwareChunk umac[1] = {{0x00c00000, umac0, sizeof(umac0)}};
        BootImages imgs{iml, sizeof(iml), lmac, 1, umac, 1, nullptr, 0};
        PnvmChunks pnvm{p0, sizeof(p0), p1, sizeof(p1)};

        uint64_t now = 5000000ULL;
        pci.observer = &machine;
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

        unsigned wakeCount = 0;
        Signal sig{&wakeCount, [](void *c) { ++(*static_cast<unsigned *>(c)); }};
        assert(machine.session.notifications(sig));
        assert(machine.isIrqActive() && machine.isMsix() == useMsix);

        // Two separate RX deliveries MUST generate two distinct IRQ edges (proving MSI-X
        // CSR_MSIX_AUTOMASK_ST_AD is cleared and MSI clears FH before INT + unmasks).
        pci.pollClearOrderErrors = 0;
        const auto bcn = pci.buildBeacon(36, "BE200Lab");
        pci.injectAirFrame(36, bcn.data(), uint16_t(bcn.size()), 300000u);
        assert(machine.irqEdges() == 1u && wakeCount == 1u);
        now += 1000;
        assert(machine.session.update(now));

        pci.injectAirFrame(36, bcn.data(), uint16_t(bcn.size()), 301000u);
        assert(machine.irqEdges() == 2u && wakeCount == 2u &&
               "Second RX delivery must fire a second IRQ edge after poll re-arms interrupts");
        now += 1000;
        assert(machine.session.update(now));

        if (!useMsix) {
            assert(pci.intMaskedOnPoll && pci.fhClearedBeforeInt &&
                   pci.intClearedWithUnmasked && pci.pollClearOrderErrors == 0 &&
                   "MSI poll must mask CSR_INT_MASK, clear FH before INT, and ack unmasked bits");
        }
        assert(machine.shutdown(Cause::Requested));
        assert(dma.liveCount() == 0);
    };

    runMode(true);  // MSI-X mode
    runMode(false); // MSI fallback mode
}

void testStationBlockAckRxRingAndRates() {
    // Verify StationBuild uses Device-autonomous TX BA and Host RX BA on BE200.
    assert(StationBuild::owners.tx == BlockAckPolicy::Device &&
           "BE200 TX A-MPDU setup is firmware-autonomous (IEEE80211_HW_TX_AMPDU_SETUP_IN_HW)");
    assert(StationBuild::owners.rx == BlockAckPolicy::Host);

    SimDma dma;
    SimBe200Air pci(dma);
    pci.secureAp = true;
    pci.wmmAp = true;
    pci.he80Ap = true;
    pci.useBaNotifForQos = true;
    // HE SU 80 MHz 2-SS MCS 11 0.8us GI (rate_n_flags v3: modHe=4<<8, bw80=2<<11, nss2=0x20, mcs=11).
    const uint32_t he80Mcs11Rate =
        rate_v2::modHe | (2u << rate_v2::chanWidthPos) | rate_v2::nssMskV3 | 11u | rate_v2::antAb;
    pci.lastTxRateForBa = he80Mcs11Rate;
    pci.setRxRingSize(512);

    RadioState radio(makeTestRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    SimRsnAuth auth;
    HostReorder reorderStorage{};
    Machine machine(pci, dma, radio, core, counters, host, auth);
    machine.session.mode = StationMode::He80;
    machine.session.reorder = &reorderStorage;

    static uint8_t iml[64]{0x11}, lmac0[64]{0x22}, umac0[64]{0x33};
    static uint8_t p0[16]{0xaa}, p1[32]{0xbb};
    FirmwareChunk lmac[1] = {{0x00200000, lmac0, sizeof(lmac0)}};
    FirmwareChunk umac[1] = {{0x00c00000, umac0, sizeof(umac0)}};
    BootImages imgs{iml, sizeof(iml), lmac, 1, umac, 1, nullptr, 0};
    PnvmChunks pnvm{p0, sizeof(p0), p1, sizeof(p1)};

    uint64_t now = 6000000ULL;
    pci.observer = &machine;
    assert(machine.start(imgs, pnvm, 512, StationBuild::owners, StationBuild::directOwners));
    assert(machine.rxState().size() == 512u);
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

    // Scan & join 5 GHz HE80 + WMM + WPA2 AP on ch 36 (center 42).
    ScanPlan scan{};
    scan.method = ScanMethod::Active;
    scan.specified = 1;
    scan.channels[36] = 2;
    scan.deadlineUs = now + 2000000ULL;
    assert(machine.session.scan(30, scan, now));
    for (int i = 0; i < 6; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(host.scanDone && host.foundCount >= 1);

    Join join{};
    memcpy(join.name, "BE200WPA2", 9);
    join.length = 9;
    join.protection = Protection::Personal;
    join.secret.form = Secret::Passphrase;
    join.secret.size = 12;
    memcpy(join.secret.data, "be200testpsk", 12);
    assert(machine.session.join(31, join, now));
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
    SessionTrace snap{};
    machine.session.snapshot(snap);
    assert(snap.link.phyMode == uint32_t(PhyMode::He) && snap.link.widthMHz == 80 &&
           snap.link.streams == 2 && snap.link.bssColor == 27);

    // 1. TX BA = Device: QoS frames go straight to dataTxQueue[0] with ZERO host ADDBA Requests,
    //    and BA_NOTIF reports TxMeasurement (HE80 2-SS MCS11)!
    uint8_t eth[60]{};
    const uint8_t peerEth[6] = {0x02, 0x33, 0x44, 0x55, 0x66, 0x77};
    memcpy(eth, peerEth, 6);
    memcpy(eth + 6, pci.staMac, 6);
    eth[12] = 0x08; eth[13] = 0x00;
    memcpy(eth + 14, "HE80_RATE!", 10);
    const Flow staFlow{machine.session.station().id(), {}};
    assert(machine.session.send(staFlow, now, eth, sizeof(eth)) == Offer::Queued);
    for (int i = 0; i < 6 && host.rxEth.empty(); ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    machine.session.snapshot(snap);
    assert(snap.link.txRequest == 0 && snap.link.txExpired == 0 && snap.link.txQos >= 1);
    assert(!host.txSamples.empty() && host.txSamples.back().rate.mode == PhyMode::He &&
           host.txSamples.back().rate.mcs == 11 && host.txSamples.back().rate.streams == 2 &&
           host.txSamples.back().rate.widthMHz == 80 && host.txSamples.back().rate.giNs == 800);

    // 2. RX BA: AP sends ADDBA Request (TID 0, SSN=10, win=64) -> Machine calls hostAgreement ->
    //    RX_BAID_ALLOCATION_CONFIG_CMD (add) returns baid=5 -> rxBa bit 0 set, rxGranted==1!
    auto buildAddbaReq = [&](uint8_t dialog, uint8_t tid, uint16_t ssn, uint16_t win) {
        std::vector<uint8_t> f(33, 0);
        f[0] = 0xd0; // Action
        memcpy(f.data() + 4, pci.staMac, 6);
        memcpy(f.data() + 10, pci.apBssid, 6);
        memcpy(f.data() + 16, pci.apBssid, 6);
        f[24] = 3;      // Category: Block Ack
        f[25] = 0;      // Action: ADDBA Request
        f[26] = dialog;
        const uint16_t param = uint16_t(0x0002u | (uint16_t(tid) << 2) | (win << 6));
        f[27] = uint8_t(param & 0xffu); f[28] = uint8_t(param >> 8);
        f[29] = 0; f[30] = 0; // timeout=0
        const uint16_t sc = uint16_t(ssn << 4);
        f[31] = uint8_t(sc & 0xffu); f[32] = uint8_t(sc >> 8);
        return f;
    };
    const auto addba0 = buildAddbaReq(1, 0, 10, 64);
    pci.injectAirFrame(36, addba0.data(), uint16_t(addba0.size()), 200000u);
    for (int i = 0; i < 6; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    machine.session.snapshot(snap);
    assert(pci.rxBaidAddCount == 1 && snap.link.rxBa == 1u &&
           snap.link.rxGranted == 1u && snap.link.rxRefused == 0u &&
           "RX ADDBA Request must allocate FW RX BAID and activate host reorder window");

    // 3. Out-of-order RX A-MPDU (phyInfo BIT 5 = IWL_RX_MPDU_PHY_AMPDU) + BAR_FRAME_RELEASE (0xc2)
    //    and FRAME_RELEASE (0xc3) advance HostReorder immediately and count rxAmpdu!
    auto injectQosData = [&](uint16_t sn, uint64_t pn, const char *tag,
                             uint32_t extraFlags = 0u, uint32_t reorderData = 0x7f000000u) {
        std::vector<uint8_t> qos(26 + 8 + 46, 0);
        qos[0] = 0x88; qos[1] = 0x42; // QoS Data FromDS + Protected
        memcpy(qos.data() + 4, pci.staMac, 6);
        memcpy(qos.data() + 10, pci.apBssid, 6);
        memcpy(qos.data() + 16, peerEth, 6);
        const uint16_t seqCtl = uint16_t(sn << 4);
        qos[22] = uint8_t(seqCtl & 0xffu); qos[23] = uint8_t(seqCtl >> 8);
        qos[24] = 0; // TID 0
        const uint8_t snapHdr[8] = {0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00};
        memcpy(qos.data() + 26, snapHdr, 8);
        memcpy(qos.data() + 34, tag, strlen(tag));
        const auto ccmp = SimBe200Air::wrapCcmpExtIv(qos, pn, 0, true);
        pci.injectAirFrame(36, ccmp.data(), uint16_t(ccmp.size()), 210000u + sn * 100u,
                           rx_status::secCcm | rx_status::decrypted | rx_status::micOk | rx_status::icvOk | extraFlags,
                           true, true, he80Mcs11Rate, uint16_t(1u << 5), reorderData);
    };

    host.rxEth.clear();
    // Deliver SN=11 (hole at SN=10) -> MUST be buffered, not delivered yet.
    injectQosData(11, 200, "OOO_SN11");
    now += 2000;
    assert(machine.session.update(now));
    assert(host.rxEth.empty() && "Out-of-order SN=11 must stay buffered while SN=10 is missing");

    // FW emits BAR_FRAME_RELEASE (0x00/0xc2: sta=0, tid=0, baid=5, nssn=11) -> SN=11 releases!
    struct __attribute__((packed)) BarRelWire { uint32_t staTid; uint32_t baInfo; } barRel{};
    barRel.staTid = (0u << 4) | 0u;
    barRel.baInfo = (5u << 24) | 11u;
    pci.injectRx(cmdGroupLegacy, 0xc2u, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&barRel), sizeof(barRel));
    now += 2000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 1 && memcmp(host.rxEth[0].data() + 14, "OOO_SN11", 8) == 0 &&
           "BAR_FRAME_RELEASE must advance host reorder window and release SN=11");

    // Deliver SN=13 (hole at SN=12) -> buffered; FW emits FRAME_RELEASE (0x00/0xc3: baid=5, nssn=13).
    injectQosData(13, 201, "OOO_SN13");
    now += 2000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 1);
    struct __attribute__((packed)) FrameRelWire { uint8_t baid; uint8_t rsv; uint16_t nssn; } fRel{5, 0, 13};
    pci.injectRx(cmdGroupLegacy, 0xc3u, 0, seqRxNotificationBit,
                 reinterpret_cast<const uint8_t *>(&fRel), sizeof(fRel));
    now += 2000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 2 && memcmp(host.rxEth[1].data() + 14, "OOO_SN13", 8) == 0 &&
           "FRAME_RELEASE must advance host reorder window and release SN=13");

    machine.session.snapshot(snap);
    assert(snap.link.rxAmpdu >= 2u && snap.link.rxHe >= 2u && snap.link.rxWide80 >= 2u &&
           "A-MPDU RX frames must report RxFormat::Aggregate + HE + 80 MHz");

    // 3b. In-order 10-MPDU A-MPDU burst arriving in a SINGLE RxRing::poll() batch MUST flush
    //     HostReorder between MPDUs via session.receiveReady() -> ZERO rxDiscarded drops!
    host.rxEth.clear();
    const uint32_t discBefore = snap.link.rxDiscarded;
    for (uint16_t k = 0; k < 10u; ++k) {
        char tag[9];
        snprintf(tag, sizeof(tag), "BURST_%02u", unsigned(k));
        injectQosData(uint16_t(14u + k), 210u + k, tag);
    }
    now += 2000;
    assert(machine.session.update(now));
    machine.session.snapshot(snap);
    assert(snap.link.rxDiscarded == discBefore &&
           "In-order A-MPDU burst in one poll must never discard frames due to unflushed HostReorder");
    assert(host.rxEth.size() == 10u);
    for (uint16_t k = 0; k < 10u; ++k) {
        char tag[9];
        snprintf(tag, sizeof(tag), "BURST_%02u", unsigned(k));
        assert(memcmp(host.rxEth[k].data() + 14, tag, 8) == 0);
    }

    // 3c. Backpressure: when host.receiveReady() returns false mid-burst, RxRing::poll() pauses
    //     cleanly, schedules a 1ms recheck (no 0ms busy-spin, no 4/32ms stall), preserves unread
    //     frames across blocked polls, and resumes with ZERO drops!
    host.rxEth.clear();
    host.rxReadyLimit = 2;
    for (uint16_t k = 0; k < 6u; ++k) {
        char tag[9];
        snprintf(tag, sizeof(tag), "BACKP_%02u", unsigned(k));
        injectQosData(uint16_t(24u + k), 220u + k, tag);
    }
    now += 2000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 2u && machine.rxState().hasPending() &&
           machine.session.waitMs() == 1u &&
           "Backpressure must pause RxRing::poll and request 1ms recheck");
    // A second poll while still blocked must NOT consume or drop frame #3.
    now += 1000;
    assert(machine.session.update(now));
    machine.session.snapshot(snap);
    assert(snap.link.rxDiscarded == discBefore && host.rxEth.size() == 2u &&
           machine.rxState().hasPending() && machine.session.waitMs() == 1u);
    host.rxReadyLimit = UINT32_MAX;
    now += 1000;
    assert(machine.session.update(now));
    machine.session.snapshot(snap);
    assert(snap.link.rxDiscarded == discBefore && host.rxEth.size() == 6u &&
           !machine.rxState().hasPending() && machine.session.waitMs() >= 4u);
    for (uint16_t k = 0; k < 6u; ++k) {
        char tag[9];
        snprintf(tag, sizeof(tag), "BACKP_%02u", unsigned(k));
        assert(memcmp(host.rxEth[k].data() + 14, tag, 8) == 0);
    }

    // 3d. Sync-command RX flush: A-MPDU burst arriving WHILE syncCmdWaiting == true (e.g. during
    //     contention() / AWDL ROC sync HCMD) MUST still flush HostReorder between MPDUs -> 0 drops!
    host.rxEth.clear();
    pci.injectBurstBeforeNextLinkModify = 4;
    pci.burstStartSn = 30;
    pci.burstStartPn = 230;
    pci.burstRate = he80Mcs11Rate;
    memcpy(pci.burstPeerEth, peerEth, 6);
    pci.wmmCount = 1;
    const auto syncBcn = pci.buildBeacon(36, "BE200WPA2", 4);
    pci.injectAirFrame(36, syncBcn.data(), uint16_t(syncBcn.size()), 249000u);
    now += 2000;
    assert(machine.session.update(now));
    machine.session.snapshot(snap);
    assert(snap.link.rxDiscarded == discBefore && host.rxEth.size() == 4u &&
           "A-MPDU burst during syncCmdWaiting must flush HostReorder with zero rxDiscarded");
    for (uint16_t k = 0; k < 4u; ++k) {
        char tag[9];
        snprintf(tag, sizeof(tag), "SYNCB_%02u", unsigned(k));
        assert(memcmp(host.rxEth[k].data() + 14, tag, 8) == 0);
    }

    // 3e. Inline reorder_data NSSN release & HW duplicate/OLD_SN drop (Linux mld/agg.c:286-327):
    //     - HW duplicate & OLD_SN frames are dropped BEFORE HostReorder (zero rxDiscarded).
    //     - Hole at SN=34: SN=35 arrives with nssn=34 -> buffered; then SN=36 arrives with
    //       nssn=37 -> inline NSSN immediately releases SN=35 & SN=36 without BAR_FRAME_RELEASE!
    host.rxEth.clear();
    injectQosData(33, 240, "DUP_DROP", rx_status::duplicate, (5u << 24) | (33u << 12) | 34u);
    injectQosData(32, 241, "OLD_DROP", 0u, 0x80000000u | (5u << 24) | (32u << 12) | 34u);
    injectQosData(35, 242, "NSSN_S35", 0u, (5u << 24) | (35u << 12) | 34u);
    now += 2000;
    assert(machine.session.update(now));
    machine.session.snapshot(snap);
    assert(snap.link.rxDiscarded == discBefore && host.rxEth.empty() &&
           "HW duplicate/old_sn must not increment rxDiscarded, and SN=35 must wait for SN=34");
    injectQosData(36, 243, "NSSN_S36", 0u, (5u << 24) | (36u << 12) | 37u);
    now += 2000;
    assert(machine.session.update(now));
    machine.session.snapshot(snap);
    assert(snap.link.rxDiscarded == discBefore && host.rxEth.size() == 2u &&
           memcmp(host.rxEth[0].data() + 14, "NSSN_S35", 8) == 0 &&
           memcmp(host.rxEth[1].data() + 14, "NSSN_S36", 8) == 0 &&
           "Inline reorder_data NSSN advancement must release buffered frames immediately");

    // 3f. TX queue backpressure: Machine::canAcceptData() must return false (Pull::Priority)
    //     when dataTxQueue nears capacity (capacity - 4), then return Pull::All once reclaimed!
    pci.withholdQosTxResp = true;
    const Flow beFlow{machine.session.station().id(), {Interface::Station, 0, 0}};
    assert(machine.session.pull(beFlow, false) == Pull::All);
    unsigned queuedForBp = 0;
    while (machine.session.pull(beFlow, false) == Pull::All && queuedForBp < TxQueue::capacity) {
        assert(machine.session.send(beFlow, now, eth, sizeof(eth)) == Offer::Queued);
        ++queuedForBp;
    }
    assert(queuedForBp == TxQueue::capacity - 4u &&
           machine.session.pull(beFlow, false) == Pull::Priority &&
           "canAcceptData() must throttle Pull::All when dataTxQueue has <= 4 slots left");
    pci.withholdQosTxResp = false;
    pci.reclaimWithheldQosQueue(0u, uint16_t(queuedForBp), he80Mcs11Rate);
    now += 2000;
    assert(machine.session.update(now));
    assert(machine.totalTxPending() == 0 && machine.session.pull(beFlow, false) == Pull::All);

    // 4. Invalid BAID (>= 32) from FW -> Refused cleanly without faulting.
    pci.failNextRxBaid = true;
    const auto addba5 = buildAddbaReq(2, 5, 0, 64);
    pci.injectAirFrame(36, addba5.data(), uint16_t(addba5.size()), 220000u);
    for (int i = 0; i < 6; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    machine.session.snapshot(snap);
    assert(snap.link.rxRefused == 1u && (snap.link.rxBa & (1u << 5)) == 0 && !machine.isFaulted());

    // 5. Leave AP -> removes active RX BAID BEFORE STA_REMOVE(0).
    assert(machine.session.leave(Cause::Requested));
    for (int i = 0; i < 8 && !machine.session.idle(); ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(machine.session.idle() && pci.rxBaidRemoveCount == 1 && pci.activeRxBaMask == 0);
    assert(machine.shutdown(Cause::Requested));
    assert(dma.liveCount() == 0);
}

// Independent AP-side RFC 3394 AES-128 Key Wrap & IEEE 802.11i TKIP seal for testing real Personal
// (security.rs + rsn.rs + tkip.rs) through BE200 decodeRxMpdu -> Machine -> Client -> SimHost.
namespace tkip_ref {

std::vector<uint8_t> aesWrap128(const uint8_t kek[16], const uint8_t *plain, size_t nBytes) {
    assert(nBytes >= 16 && (nBytes % 8) == 0);
    const size_t n = nBytes / 8;
    uint32_t rk[61]{};
    const int rounds = wa_schedule(rk, kek, 128);
    assert(rounds == 10);
    rk[60] = uint32_t(rounds);

    std::vector<uint8_t> out(nBytes + 8, 0);
    uint8_t a[8] = {0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6};
    memcpy(out.data() + 8, plain, nBytes);
    for (size_t j = 0; j < 6; ++j) {
        for (size_t i = 1; i <= n; ++i) {
            uint8_t block[16], enc[16];
            memcpy(block, a, 8);
            memcpy(block + 8, out.data() + 8 * i, 8);
            assert(wa_aes_encrypt(rk, block, enc) == 0);
            memcpy(a, enc, 8);
            const uint64_t t = uint64_t(n * j + i);
            for (int k = 0; k < 8; ++k) a[7 - k] ^= uint8_t((t >> (8 * k)) & 0xffu);
            memcpy(out.data() + 8 * i, enc + 8, 8);
        }
    }
    memcpy(out.data(), a, 8);
    return out;
}

uint16_t tkipSbox(uint8_t x) {
    // Derive IEEE 802.11-2020 Table 12-4 Sbox[x] directly in GF(2^8) from AES S-box formula
    // (independent of the lookup table in wifi/protocols/wifi/tkip.rs).
    auto gfMul = [](uint8_t a, uint8_t b) {
        uint8_t p = 0;
        for (int i = 0; i < 8; ++i) {
            if (b & 1) p ^= a;
            const bool hi = (a & 0x80) != 0;
            a = uint8_t(a << 1);
            if (hi) a ^= 0x1b;
            b >>= 1;
        }
        return p;
    };
    uint8_t inv = 0;
    if (x) {
        uint8_t cur = 1;
        for (int e = 0; e < 254; ++e) cur = gfMul(cur, x);
        inv = cur;
    }
    auto rot8 = [](uint8_t v, unsigned n) -> uint8_t { return uint8_t((v << n) | (v >> (8 - n))); };
    const uint8_t s = uint8_t(inv ^ rot8(inv, 1) ^ rot8(inv, 2) ^ rot8(inv, 3) ^ rot8(inv, 4) ^ 0x63u);
    const uint8_t s2 = gfMul(s, 2);
    return uint16_t((uint16_t(s2) << 8) | uint8_t(s2 ^ s));
}

uint16_t tkipS(uint16_t v) {
    const uint16_t hi = tkipSbox(uint8_t(v >> 8));
    return uint16_t(tkipSbox(uint8_t(v & 0xff)) ^ uint16_t((hi << 8) | (hi >> 8)));
}

void michaelMic(const uint8_t key[8], const uint8_t da[6], const uint8_t sa[6], uint8_t prio,
                const uint8_t *data, size_t len, uint8_t out[8]) {
    auto le32 = [](const uint8_t *p) {
        return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
    };
    auto rotl = [](uint32_t v, unsigned n) { return (v << n) | (v >> (32 - n)); };
    auto rotr = [](uint32_t v, unsigned n) { return (v >> n) | (v << (32 - n)); };
    auto block = [&](uint32_t &l, uint32_t &r) {
        r ^= rotl(l, 17); l += r;
        r ^= ((l & 0x00ff00ffu) << 8) | ((l & 0xff00ff00u) >> 8); l += r;
        r ^= rotl(l, 3); l += r;
        r ^= rotr(l, 2); l += r;
    };
    uint32_t l = le32(key), r = le32(key + 4);
    std::vector<uint8_t> msg;
    msg.insert(msg.end(), da, da + 6);
    msg.insert(msg.end(), sa, sa + 6);
    msg.push_back(prio);
    msg.insert(msg.end(), 3, 0);
    msg.insert(msg.end(), data, data + len);
    msg.push_back(0x5a);
    while (msg.size() % 4 != 0) msg.push_back(0);
    msg.insert(msg.end(), 4, 0);
    for (size_t i = 0; i < msg.size(); i += 4) {
        l ^= le32(msg.data() + i);
        block(l, r);
    }
    for (int i = 0; i < 4; ++i) {
        out[i] = uint8_t(l >> (8 * i));
        out[4 + i] = uint8_t(r >> (8 * i));
    }
}

uint32_t crc32(const uint8_t *p, size_t n) {
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int b = 0; b < 8; ++b) c = (c & 1u) ? ((c >> 1) ^ 0xedb88320u) : (c >> 1);
    }
    return ~c;
}

std::vector<uint8_t> sealFrame(const uint8_t gtk32[32], const std::vector<uint8_t> &plain,
                               size_t hdrLen, uint64_t tsc, uint8_t keyId,
                               bool corruptMicBeforeIcv = false, bool wrongMicOffset = false) {
    assert(plain.size() >= hdrLen + 8 && (plain[1] & 0x47u) == 0x42u);
    const uint8_t prio = (plain[0] == 0x88u) ? uint8_t(plain[24] & 0x0fu) : 0u;
    const uint8_t *da = plain.data() + 4;
    const uint8_t *ta = plain.data() + 10;
    const uint8_t *sa = plain.data() + 16;
    const uint8_t *msdu = plain.data() + hdrLen;
    const size_t msduLen = plain.size() - hdrLen;

    uint8_t mic[8]{};
    michaelMic(gtk32 + (wrongMicOffset ? 24 : 16), da, sa, prio, msdu, msduLen, mic);
    if (corruptMicBeforeIcv) mic[7] ^= 0x01u;

    // Phase 1
    auto le16 = [](const uint8_t *p) { return uint16_t(p[0] | (uint16_t(p[1]) << 8)); };
    const uint16_t iv16 = uint16_t(tsc & 0xffffu);
    const uint32_t iv32 = uint32_t((tsc >> 16) & 0xffffffffu);
    uint16_t ttak[5] = {
        uint16_t(iv32 & 0xffffu), uint16_t(iv32 >> 16),
        le16(ta), le16(ta + 2), le16(ta + 4)
    };
    for (uint16_t i = 0; i < 8; ++i) {
        const size_t j = 2 * (i & 1u);
        ttak[0] = uint16_t(ttak[0] + tkipS(uint16_t(ttak[4] ^ le16(gtk32 + j))));
        ttak[1] = uint16_t(ttak[1] + tkipS(uint16_t(ttak[0] ^ le16(gtk32 + 4 + j))));
        ttak[2] = uint16_t(ttak[2] + tkipS(uint16_t(ttak[1] ^ le16(gtk32 + 8 + j))));
        ttak[3] = uint16_t(ttak[3] + tkipS(uint16_t(ttak[2] ^ le16(gtk32 + 12 + j))));
        ttak[4] = uint16_t(ttak[4] + tkipS(uint16_t(ttak[3] ^ le16(gtk32 + j))) + i);
    }
    // Phase 2
    auto ror16 = [](uint16_t v) -> uint16_t { return uint16_t((v >> 1) | (v << 15)); };
    uint16_t ppk[6] = {ttak[0], ttak[1], ttak[2], ttak[3], ttak[4], uint16_t(ttak[4] + iv16)};
    ppk[0] = uint16_t(ppk[0] + tkipS(uint16_t(ppk[5] ^ le16(gtk32 + 0))));
    ppk[1] = uint16_t(ppk[1] + tkipS(uint16_t(ppk[0] ^ le16(gtk32 + 2))));
    ppk[2] = uint16_t(ppk[2] + tkipS(uint16_t(ppk[1] ^ le16(gtk32 + 4))));
    ppk[3] = uint16_t(ppk[3] + tkipS(uint16_t(ppk[2] ^ le16(gtk32 + 6))));
    ppk[4] = uint16_t(ppk[4] + tkipS(uint16_t(ppk[3] ^ le16(gtk32 + 8))));
    ppk[5] = uint16_t(ppk[5] + tkipS(uint16_t(ppk[4] ^ le16(gtk32 + 10))));
    ppk[0] = uint16_t(ppk[0] + ror16(uint16_t(ppk[5] ^ le16(gtk32 + 12))));
    ppk[1] = uint16_t(ppk[1] + ror16(uint16_t(ppk[0] ^ le16(gtk32 + 14))));
    ppk[2] = uint16_t(ppk[2] + ror16(ppk[1]));
    ppk[3] = uint16_t(ppk[3] + ror16(ppk[2]));
    ppk[4] = uint16_t(ppk[4] + ror16(ppk[3]));
    ppk[5] = uint16_t(ppk[5] + ror16(ppk[4]));

    uint8_t rc4key[16]{};
    rc4key[0] = uint8_t(iv16 >> 8);
    rc4key[1] = uint8_t((rc4key[0] | 0x20u) & 0x7fu);
    rc4key[2] = uint8_t(iv16 & 0xffu);
    rc4key[3] = uint8_t(((ppk[5] ^ le16(gtk32)) >> 1) & 0xffu);
    for (int i = 0; i < 6; ++i) {
        rc4key[4 + 2 * i] = uint8_t(ppk[i] & 0xffu);
        rc4key[5 + 2 * i] = uint8_t(ppk[i] >> 8);
    }

    std::vector<uint8_t> body;
    body.insert(body.end(), msdu, msdu + msduLen);
    body.insert(body.end(), mic, mic + 8);
    const uint32_t icv = crc32(body.data(), body.size());
    for (int i = 0; i < 4; ++i) body.push_back(uint8_t(icv >> (8 * i)));

    // RC4 encrypt body
    uint8_t S[256];
    for (int i = 0; i < 256; ++i) S[i] = uint8_t(i);
    uint8_t j = 0;
    for (int i = 0; i < 256; ++i) {
        j = uint8_t(j + S[i] + rc4key[i & 15]);
        uint8_t t = S[i]; S[i] = S[j]; S[j] = t;
    }
    uint8_t ii = 0; j = 0;
    for (auto &b : body) {
        ii = uint8_t(ii + 1);
        j = uint8_t(j + S[ii]);
        uint8_t t = S[ii]; S[ii] = S[j]; S[j] = t;
        b ^= S[uint8_t(S[ii] + S[j])];
    }

    std::vector<uint8_t> out;
    out.insert(out.end(), plain.begin(), plain.begin() + hdrLen);
    out.push_back(rc4key[0]);
    out.push_back(rc4key[1]);
    out.push_back(rc4key[2]);
    out.push_back(uint8_t(((keyId & 3u) << 6) | 0x20u));
    out.push_back(uint8_t(iv32 & 0xffu));
    out.push_back(uint8_t((iv32 >> 8) & 0xffu));
    out.push_back(uint8_t((iv32 >> 16) & 0xffu));
    out.push_back(uint8_t((iv32 >> 24) & 0xffu));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

} // namespace tkip_ref

void testPersonalTkipGroupAndCryptoVectors() {
    // 1. Cross-check IEEE 802.11-2012 M.6.3 Michael MIC verbatim from hostap/wlantest/test_vectors.c.
    {
        const uint8_t tk32[32] = {
            0x12,0x34,0x56,0x78,0x90,0x12,0x34,0x56, 0x78,0x90,0x12,0x34,0x56,0x78,0x90,0x12,
            0x34,0x56,0x78,0x90,0x12,0x34,0x56,0x78, 0x90,0x12,0x34,0x56,0x78,0x90,0x12,0x34
        };
        const uint8_t da[6] = {0x02,0x03,0x04,0x05,0x06,0x08};
        const uint8_t sa[6] = {0x02,0x03,0x04,0x05,0x06,0x07};
        const uint8_t msdu[] = {
            0xaa,0xaa,0x03,0x00,0x00,0x00,0x08,0x00,
            0x45,0x00,0x00,0x54,0x00,0x00,0x40,0x00, 0x40,0x01,0xa5,0x55,0xc0,0xa8,0x0a,0x02,
            0xc0,0xa8,0x0a,0x01,0x08,0x00,0x3a,0xb0, 0x00,0x00,0x00,0x00,0xcd,0x4c,0x05,0x00,
            0x00,0x00,0x00,0x00,0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,
            0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b, 0x1c,0x1d,0x1e,0x1f,0x20,0x21,0x22,0x23,
            0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b, 0x2c,0x2d,0x2e,0x2f,0x30,0x31,0x32,0x33,
            0x34,0x35,0x36,0x37
        };
        const uint8_t expectedMic[8] = {0x68,0x81,0xa3,0xf3,0xd6,0x48,0xd0,0x3c};
        uint8_t gotMic[8]{};
        tkip_ref::michaelMic(tk32 + 16, da, sa, 0, msdu, sizeof(msdu), gotMic);
        assert(memcmp(gotMic, expectedMic, 8) == 0);
    }

    // 2. End-to-end BE200 Station with REAL Personal (security.rs + rsn.rs + tkip.rs) joining a
    //    WPA/WPA2 mixed-mode AP (Group TKIP + Pairwise [TKIP, CCMP] + WPA1 IE + WMM + HE80).
    SimDma dma;
    SimBe200Air pci(dma);
    pci.secureAp = true;
    pci.tkipGroupAp = true;
    pci.externalEapol = true;
    pci.wmmAp = true;
    pci.he80Ap = true;
    pci.useBaNotifForQos = true;
    RadioState radio(makeTestRegion());
    Control core{};
    assert(core.apply(Step::Init, 1));
    Counters counters{};
    SimHost host;
    Personal auth;
    Machine machine(pci, dma, radio, core, counters, host, auth);
    machine.session.mode = StationMode::He80;

    uint64_t now = 7000000ULL;
    bootMachine(machine, pci, now);

    // Scan & discover the mixed-mode AP.
    ScanPlan scan{};
    scan.method = ScanMethod::Active;
    scan.specified = 1;
    scan.channels[36] = 2;
    scan.deadlineUs = now + 2000000ULL;
    assert(machine.session.scan(40, scan, now));
    for (int i = 0; i < 6; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(host.foundCount >= 1 && host.scanDone);

    const char *pass = "HomeRouterMixedPass!";
    const char *ssid = "BE200WPA2";
    uint8_t pmk[32]{};
    assert(wa_pmk(reinterpret_cast<const uint8_t *>(pass), strlen(pass),
                  reinterpret_cast<const uint8_t *>(ssid), strlen(ssid), pmk) == 0);

    Join join{};
    memcpy(join.name, ssid, strlen(ssid));
    join.length = uint8_t(strlen(ssid));
    join.protection = Protection::Personal;
    join.secret.form = Secret::Passphrase;
    join.secret.size = uint8_t(strlen(pass));
    memcpy(join.secret.data, pass, strlen(pass));
    assert(machine.session.join(41, join, now));

    // Advance until AssocReq is transmitted and AssocResp binds the station.
    for (int i = 0; i < 12 && !machine.mldState().isAssociated(); ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(machine.mldState().isAssociated());

    // Verify AssocReq carries CLIENT_RSN_TKIP_GROUP (group cipher = TKIP 0x02, pairwise = CCMP 0x04).
    const uint8_t expectedClientRsn[22] = {
        48,20, 1,0, 0,15,172,2, 1,0, 0,15,172,4, 1,0, 0,15,172,2, 0,0
    };
    bool sawTkipAssocRsn = false;
    for (const auto &tx : pci.txFrames) {
        if (!tx.dot11.empty() && tx.dot11[0] == 0x00) {
            for (size_t off = 28; off + 22 <= tx.dot11.size(); ++off) {
                if (memcmp(tx.dot11.data() + off, expectedClientRsn, 22) == 0) sawTkipAssocRsn = true;
            }
        }
    }
    assert(sawTkipAssocRsn && "AssocReq must echo Group TKIP + Pairwise CCMP RSN IE");

    // Post-association beacon satisfies Beacon confirmation.
    const auto bcn = pci.buildBeacon(36, ssid);
    pci.injectAirFrame(36, bcn.data(), uint16_t(bcn.size()), 140000u);

    auto injectApEapol = [&](const std::vector<uint8_t> &eapol, bool encrypted, uint64_t pn, uint32_t gp2) {
        std::vector<uint8_t> f(32 + eapol.size(), 0);
        f[0] = 0x08;
        f[1] = encrypted ? 0x42 : 0x02;
        memcpy(f.data() + 4, pci.staMac, 6);
        memcpy(f.data() + 10, pci.apBssid, 6);
        memcpy(f.data() + 16, pci.apBssid, 6);
        const uint8_t snap[8] = {0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e};
        memcpy(f.data() + 24, snap, 8);
        memcpy(f.data() + 32, eapol.data(), eapol.size());
        if (encrypted) {
            const auto ccmp = SimBe200Air::wrapCcmpExtIv(f, pn, 0, true);
            pci.injectAirFrame(36, ccmp.data(), uint16_t(ccmp.size()), gp2,
                               rx_status::secCcm | rx_status::decrypted | rx_status::micOk | rx_status::icvOk);
        } else {
            pci.injectAirFrame(36, f.data(), uint16_t(f.size()), gp2, rx_status::secNone);
        }
    };

    auto findLastEapolTx = [&]() -> std::vector<uint8_t> {
        for (size_t i = pci.txFrames.size(); i > 0; --i) {
            const auto &f = pci.txFrames[i - 1].dot11;
            const size_t mh = (f[0] == 0x88) ? 26u : 24u;
            if (f.size() > mh + 8 && f[mh + 6] == 0x88 && f[mh + 7] == 0x8e) {
                return std::vector<uint8_t>(f.begin() + mh + 8, f.end());
            }
        }
        return {};
    };

    // EAPOL M1 (replay=1, key_length=16, ANonce).
    uint8_t anonce[32];
    for (int i = 0; i < 32; ++i) anonce[i] = uint8_t(0xa0 + i);
    std::vector<uint8_t> m1(99, 0);
    m1[0] = 2; m1[1] = 3; m1[3] = 95; m1[4] = 2;
    m1[5] = 0x00; m1[6] = 0x8a; // FIRST
    m1[8] = 16;                 // Pairwise CCMP key length
    m1[16] = 1;                 // Replay counter 1
    memcpy(m1.data() + 17, anonce, 32);
    const size_t txBeforeM1 = pci.txFrames.size();
    injectApEapol(m1, false, 0, 150000u);
    for (int i = 0; i < 6 && pci.txFrames.size() == txBeforeM1; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    const auto m2 = findLastEapolTx();
    assert(m2.size() == 121 && m2[98] == 22 &&
           memcmp(m2.data() + 99, expectedClientRsn, 22) == 0 &&
           "EAPOL M2 must echo Group TKIP + Pairwise CCMP RSN IE");

    // Derive AP-side PTK from M2 SNonce and verify M2 MIC!
    uint8_t snonce[32];
    memcpy(snonce, m2.data() + 17, 32);
    uint8_t ctx[76]{};
    const bool staFirst = memcmp(pci.staMac, pci.apBssid, 6) < 0;
    memcpy(ctx + 0, staFirst ? pci.staMac : pci.apBssid, 6);
    memcpy(ctx + 6, staFirst ? pci.apBssid : pci.staMac, 6);
    const bool snFirst = memcmp(snonce, anonce, 32) < 0;
    memcpy(ctx + 12, snFirst ? snonce : anonce, 32);
    memcpy(ctx + 44, snFirst ? anonce : snonce, 32);
    uint8_t ptk[48]{};
    assert(wa_ptk(pmk, ctx, ptk) == 0);
    uint8_t m2Mic[16]{};
    assert(wa_mic(ptk, m2.data(), m2.size(), m2Mic) == 0);
    assert(memcmp(m2Mic, m2.data() + 81, 16) == 0 && "EAPOL M2 HMAC-SHA1-128 MIC mismatch");

    // Build EAPOL M3 with AP RSN IE + WPA1 Vendor IE + 40-byte TKIP GTK KDE (slot 1, floor=5).
    const uint8_t apRsn[26] = {
        48,24, 1,0, 0,15,172,2, 2,0, 0,15,172,2, 0,15,172,4, 1,0, 0,15,172,2, 0,0
    };
    const uint8_t apWpa1[24] = {
        221,22, 0,80,242,1, 1,0, 0,80,242,2, 1,0, 0,80,242,2, 1,0, 0,80,242,2
    };
    uint8_t gtk1[32];
    for (int i = 0; i < 32; ++i) gtk1[i] = uint8_t(0x31 + i);
    std::vector<uint8_t> m3KeyData;
    m3KeyData.insert(m3KeyData.end(), apRsn, apRsn + sizeof(apRsn));
    m3KeyData.insert(m3KeyData.end(), apWpa1, apWpa1 + sizeof(apWpa1));
    const uint8_t gtkKdeHdr[8] = {221, 38, 0, 15, 172, 1, 1, 0}; // slot 1, 32-byte TKIP GTK
    m3KeyData.insert(m3KeyData.end(), gtkKdeHdr, gtkKdeHdr + 8);
    m3KeyData.insert(m3KeyData.end(), gtk1, gtk1 + 32);
    if (m3KeyData.size() % 8 != 0) {
        m3KeyData.push_back(0xdd);
        while (m3KeyData.size() % 8 != 0) m3KeyData.push_back(0x00);
    }
    const auto wrappedM3 = tkip_ref::aesWrap128(ptk + 16, m3KeyData.data(), m3KeyData.size());
    std::vector<uint8_t> m3(99 + wrappedM3.size(), 0);
    m3[0] = 2; m3[1] = 3;
    const uint16_t m3Len = uint16_t(m3.size() - 4);
    m3[2] = uint8_t(m3Len >> 8); m3[3] = uint8_t(m3Len & 0xff);
    m3[4] = 2; m3[5] = 0x13; m3[6] = 0xca; // THIRD
    m3[8] = 16;
    m3[16] = 2; // Replay counter 2
    memcpy(m3.data() + 17, anonce, 32);
    m3[65] = 5; // Key RSC floor = 5
    m3[97] = uint8_t(wrappedM3.size() >> 8); m3[98] = uint8_t(wrappedM3.size() & 0xff);
    memcpy(m3.data() + 99, wrappedM3.data(), wrappedM3.size());
    uint8_t m3Mic[16]{};
    assert(wa_mic(ptk, m3.data(), m3.size(), m3Mic) == 0);
    memcpy(m3.data() + 81, m3Mic, 16);

    injectApEapol(m3, false, 0, 155000u);
    for (int i = 0; i < 12 && !host.joinedFlag; ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(host.joinedFlag && machine.session.online());
    const auto m4 = findLastEapolTx();
    assert(m4.size() == 99);
    uint8_t m4Mic[16]{};
    assert(wa_mic(ptk, m4.data(), m4.size(), m4Mic) == 0);
    assert(memcmp(m4Mic, m4.data() + 81, 16) == 0 && "EAPOL M4 MIC mismatch");

    // CRITICAL: BE200 hardware MUST receive ONLY the 16-byte CCMP PTK (slot 0), NEVER a TKIP GTK!
    assert(pci.secKeys.size() == 1 &&
           pci.secKeys[0].action == uint32_t(CtxtAction::Add) &&
           pci.secKeys[0].keyId == 0 &&
           pci.secKeys[0].keyFlags == sec_key_flags::cipherCcmp &&
           memcmp(pci.secKeys[0].key, ptk + 32, 16) == 0 &&
           "TKIP GTK must stay software-only; only CCMP PTK may be sent to BE200 SEC_KEY_CMD");

    // 3. Unicast HE80 QoS TX/RX still uses hardware CCMP-128 cleanly!
    const uint8_t peerEth[6] = {0x02, 0x33, 0x44, 0x55, 0x66, 0x77};
    uint8_t uniEth[60]{};
    memcpy(uniEth, peerEth, 6);
    memcpy(uniEth + 6, pci.staMac, 6);
    uniEth[12] = 0x08; uniEth[13] = 0x00;
    memcpy(uniEth + 14, "UNI_CCMP!!", 10);
    assert(machine.session.send({machine.session.station().id(), {}}, now, uniEth, sizeof(uniEth)) == Offer::Queued);
    for (int i = 0; i < 6 && host.rxEth.empty(); ++i) {
        now += 5000;
        assert(machine.session.update(now));
    }
    assert(host.rxEth.size() == 1 && memcmp(host.rxEth[0].data() + 14, "UNI_CCMP!!", 10) == 0);

    // Helper to build a FromDS multicast 802.11 plaintext frame.
    auto makeMcastPlain = [&](const uint8_t da[6], uint16_t etherType, const std::vector<uint8_t> &payload,
                              bool qos, uint8_t tid, bool htc) {
        const size_t hdrLen = qos ? (htc ? 30u : 26u) : 24u;
        std::vector<uint8_t> p(hdrLen + 8 + payload.size(), 0);
        p[0] = qos ? 0x88u : 0x08u;
        p[1] = uint8_t(0x42u | (htc ? 0x80u : 0x00u));
        memcpy(p.data() + 4, da, 6);
        memcpy(p.data() + 10, pci.apBssid, 6);
        memcpy(p.data() + 16, peerEth, 6);
        if (qos) p[24] = tid;
        if (htc) { p[26] = 1; p[27] = 2; p[28] = 3; p[29] = 4; }
        const uint8_t snap[8] = {0xaa, 0xaa, 0x03, 0, 0, 0, uint8_t(etherType >> 8), uint8_t(etherType & 0xff)};
        memcpy(p.data() + hdrLen, snap, 8);
        memcpy(p.data() + hdrLen + 8, payload.data(), payload.size());
        return p;
    };
    const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const uint8_t mcast[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb};
    const std::vector<uint8_t> arpBody(28, 0x42);

    // 4a. Non-QoS broadcast ARP encrypted with TKIP GTK slot 1, tsc=6 (> floor=5), SEC_NONE -> DELIVERED!
    host.rxEth.clear();
    const auto arpPlain = makeMcastPlain(bcast, 0x0806, arpBody, false, 0, false);
    const auto arpTkip6 = tkip_ref::sealFrame(gtk1, arpPlain, 24, 6, 1);
    pci.injectAirFrame(36, arpTkip6.data(), uint16_t(arpTkip6.size()), 170000u, rx_status::secNone, true, false);
    now += 5000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 1 && host.rxEth[0].size() == 14 + arpBody.size() &&
           memcmp(host.rxEth[0].data(), bcast, 6) == 0 &&
           memcmp(host.rxEth[0].data() + 6, peerEth, 6) == 0 &&
           host.rxEth[0][12] == 0x08 && host.rxEth[0][13] == 0x06 &&
           memcmp(host.rxEth[0].data() + 14, arpBody.data(), arpBody.size()) == 0);

    // 4b. QoS (TID=3) multicast IPv4 with SEC_UNKNOWN + MFLG2_PAD (2-byte pad after 26B hdr) -> DELIVERED!
    const std::vector<uint8_t> mdnsBody = {'M','D','N','S','_','T','K','I','P','!'};
    const auto qosPlain = makeMcastPlain(mcast, 0x0800, mdnsBody, true, 3, false);
    const auto qosTkip7 = tkip_ref::sealFrame(gtk1, qosPlain, 26, 7, 1);
    pci.injectAirFrame(36, qosTkip7.data(), uint16_t(qosTkip7.size()), 171000u, rx_status::secUnknown, true, true);
    now += 5000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 2 &&
           memcmp(host.rxEth[1].data() + 14, mdnsBody.data(), mdnsBody.size()) == 0);

    // 4c. QoS+HTC (30-byte MAC hdr, TID=5) + maximum 1504-byte payload (1512 MSDU -> 1562-byte TKIP MPDU)!
    std::vector<uint8_t> maxBody(1504);
    for (size_t i = 0; i < maxBody.size(); ++i) maxBody[i] = uint8_t((i * 13 + 7) & 0xffu);
    const auto maxPlain = makeMcastPlain(bcast, 0x0800, maxBody, true, 5, true);
    const auto maxTkip8 = tkip_ref::sealFrame(gtk1, maxPlain, 30, 8, 1);
    assert(maxTkip8.size() == 1562u);
    pci.injectAirFrame(36, maxTkip8.data(), uint16_t(maxTkip8.size()), 172000u, rx_status::secNone, true, true);
    now += 5000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 3 && host.rxEth[2].size() == 14 + maxBody.size() &&
           memcmp(host.rxEth[2].data() + 14, maxBody.data(), maxBody.size()) == 0);

    // 5. Negative security checks: every single invalid/replayed/tampered TKIP frame MUST be dropped!
    // 5a. tsc == 0, tsc == 5 (<= floor), replayed tsc == 6.
    for (uint64_t badTsc : {uint64_t(0), uint64_t(5), uint64_t(6)}) {
        const auto bad = tkip_ref::sealFrame(gtk1, arpPlain, 24, badTsc, 1);
        pci.injectAirFrame(36, bad.data(), uint16_t(bad.size()), 173000u, rx_status::secNone);
    }
    // 5b. Flipped ciphertext byte (fails CRC-32 ICV).
    {
        auto badIcv = tkip_ref::sealFrame(gtk1, arpPlain, 24, 20, 1);
        badIcv[40] ^= 0x80u;
        pci.injectAirFrame(36, badIcv.data(), uint16_t(badIcv.size()), 173100u, rx_status::secNone);
    }
    // 5c. Valid CRC-32 ICV over corrupted Michael MIC -> MUST fail Michael MIC AND wipe output buffer!
    {
        const auto badMic = tkip_ref::sealFrame(gtk1, arpPlain, 24, 21, 1, true, false);
        pci.injectAirFrame(36, badMic.data(), uint16_t(badMic.size()), 173200u, rx_status::secNone);
        uint8_t probeOut[256];
        memset(probeOut, 0xaa, sizeof(probeOut));
        Security dummySec{};
        assert(auth.openGroup(badMic.data(), unsigned(badMic.size()), probeOut, sizeof(probeOut), dummySec) == 0);
        for (size_t i = 24; i < arpPlain.size(); ++i) {
            assert(probeOut[i] == 0 && "Failed TKIP Michael MIC must wipe decrypted plaintext buffer");
        }
    }
    // 5d. Wrong MIC key offset (gtk[24..32] instead of gtk[16..24]) -> MUST fail!
    {
        const auto wrongKey = tkip_ref::sealFrame(gtk1, arpPlain, 24, 22, 1, false, true);
        pci.injectAirFrame(36, wrongKey.data(), uint16_t(wrongKey.size()), 173300u, rx_status::secNone);
    }
    // 5e. Tampered QoS priority/TID (ICV still valid, Michael MIC fails!).
    {
        auto badTid = tkip_ref::sealFrame(gtk1, qosPlain, 26, 23, 1);
        badTid[24] ^= 0x01u;
        pci.injectAirFrame(36, badTid.data(), uint16_t(badTid.size()), 173400u, rx_status::secNone);
    }
    // 5f. Missing ExtIV bit and wrong GTK slot (slot 2 while slot 1 is active).
    {
        auto noExtIv = tkip_ref::sealFrame(gtk1, arpPlain, 24, 24, 1);
        noExtIv[27] &= uint8_t(~0x20u);
        pci.injectAirFrame(36, noExtIv.data(), uint16_t(noExtIv.size()), 173500u, rx_status::secNone);

        const auto wrongSlot = tkip_ref::sealFrame(gtk1, arpPlain, 24, 25, 2);
        pci.injectAirFrame(36, wrongSlot.data(), uint16_t(wrongSlot.size()), 173600u, rx_status::secNone);
    }
    now += 5000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 3 && "All invalid/replayed/tampered TKIP frames must be dropped");

    // 6. Group Key Handshake Rekey #1 (key_length=0, slot 2, floor=10) & Rekey #2 (key_length=32, slot 1, floor=0).
    uint64_t apUcastPn = 100;
    auto runRekey = [&](uint8_t nextSlot, const uint8_t nextGtk[32], uint8_t keyLenField,
                        uint64_t floor, uint8_t replayCtr) {
        std::vector<uint8_t> kd;
        const uint8_t kde[8] = {221, 38, 0, 15, 172, 1, nextSlot, 0};
        kd.insert(kd.end(), kde, kde + 8);
        kd.insert(kd.end(), nextGtk, nextGtk + 32);
        const auto wrapped = tkip_ref::aesWrap128(ptk + 16, kd.data(), kd.size());
        std::vector<uint8_t> g1(99 + wrapped.size(), 0);
        g1[0] = 2; g1[1] = 3;
        const uint16_t gl = uint16_t(g1.size() - 4);
        g1[2] = uint8_t(gl >> 8); g1[3] = uint8_t(gl & 0xff);
        g1[4] = 2; g1[5] = 0x13; g1[6] = 0x82; // RENEW
        g1[8] = keyLenField;
        g1[16] = replayCtr;
        g1[65] = uint8_t(floor & 0xffu);
        g1[97] = uint8_t(wrapped.size() >> 8); g1[98] = uint8_t(wrapped.size() & 0xff);
        memcpy(g1.data() + 99, wrapped.data(), wrapped.size());
        uint8_t g1Mic[16]{};
        assert(wa_mic(ptk, g1.data(), g1.size(), g1Mic) == 0);
        memcpy(g1.data() + 81, g1Mic, 16);

        const size_t txBefore = pci.txFrames.size();
        injectApEapol(g1, true, apUcastPn++, 180000u + replayCtr * 1000u);
        for (int i = 0; i < 8 && pci.txFrames.size() == txBefore; ++i) {
            now += 5000;
            assert(machine.session.update(now));
        }
        now += 5000;
        assert(machine.session.update(now));
        const auto g2 = findLastEapolTx();
        assert(g2.size() == 99);
        uint8_t g2Mic[16]{};
        assert(wa_mic(ptk, g2.data(), g2.size(), g2Mic) == 0);
        assert(memcmp(g2Mic, g2.data() + 81, 16) == 0 && "Group rekey G2 MIC mismatch");
        assert(pci.secKeys.size() == 1 && "TKIP GTK rekey must never send SEC_KEY_CMD to BE200 FW");
    };

    uint8_t gtk2[32];
    for (int i = 0; i < 32; ++i) gtk2[i] = uint8_t(0x61 + i);
    runRekey(2, gtk2, 0, 10, 3);
    // Old slot 1 must be rejected even with high TSC; new slot 2 rejects tsc=10 (<= floor) and accepts tsc=11!
    const auto oldSlotHigh = tkip_ref::sealFrame(gtk1, arpPlain, 24, 999, 1);
    const auto newFloor = tkip_ref::sealFrame(gtk2, arpPlain, 24, 10, 2);
    const auto newGood = tkip_ref::sealFrame(gtk2, arpPlain, 24, 11, 2);
    pci.injectAirFrame(36, oldSlotHigh.data(), uint16_t(oldSlotHigh.size()), 185000u, rx_status::secNone);
    pci.injectAirFrame(36, newFloor.data(), uint16_t(newFloor.size()), 185100u, rx_status::secNone);
    pci.injectAirFrame(36, newGood.data(), uint16_t(newGood.size()), 185200u, rx_status::secNone);
    now += 5000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 4);

    // Rekey #2 with key_length=32 (commercial router style) switching back to slot 1.
    uint8_t gtk3[32];
    for (int i = 0; i < 32; ++i) gtk3[i] = uint8_t(0x91 + i);
    runRekey(1, gtk3, 32, 0, 4);
    const auto oldSlot2 = tkip_ref::sealFrame(gtk2, arpPlain, 24, 50, 2);
    const auto freshSlot1 = tkip_ref::sealFrame(gtk3, arpPlain, 24, 1, 1);
    pci.injectAirFrame(36, oldSlot2.data(), uint16_t(oldSlot2.size()), 186000u, rx_status::secNone);
    pci.injectAirFrame(36, freshSlot1.data(), uint16_t(freshSlot1.size()), 186100u, rx_status::secNone);
    now += 5000;
    assert(machine.session.update(now));
    assert(host.rxEth.size() == 5);

    // 7. Reject 24-byte CCMP GTK KDE sent in RENEW on a TKIP-group AP -> KeyFailure teardown!
    {
        std::vector<uint8_t> badKd = {221, 22, 0, 15, 172, 1, 2, 0};
        for (int i = 0; i < 16; ++i) badKd.push_back(uint8_t(0xc1 + i));
        const auto wrappedBad = tkip_ref::aesWrap128(ptk + 16, badKd.data(), badKd.size());
        std::vector<uint8_t> badG1(99 + wrappedBad.size(), 0);
        badG1[0] = 2; badG1[1] = 3;
        const uint16_t gl = uint16_t(badG1.size() - 4);
        badG1[2] = uint8_t(gl >> 8); badG1[3] = uint8_t(gl & 0xff);
        badG1[4] = 2; badG1[5] = 0x13; badG1[6] = 0x82;
        badG1[16] = 5;
        badG1[97] = uint8_t(wrappedBad.size() >> 8); badG1[98] = uint8_t(wrappedBad.size() & 0xff);
        memcpy(badG1.data() + 99, wrappedBad.data(), wrappedBad.size());
        uint8_t badMic[16]{};
        assert(wa_mic(ptk, badG1.data(), badG1.size(), badMic) == 0);
        memcpy(badG1.data() + 81, badMic, 16);
        injectApEapol(badG1, true, apUcastPn++, 187000u);
        for (int i = 0; i < 10 && !machine.session.idle(); ++i) {
            now += 5000;
            assert(machine.session.update(now));
        }
        assert(host.endedFlag && machine.session.idle());
    }

    assert(machine.shutdown(Cause::Requested));
    assert(dma.liveCount() == 0);
}

} // namespace

int main() {
    testOpenStationLifecycle();
    testPersonalCcmpAndWmm();
    testPersonalTkipGroupAndCryptoVectors();
    testFwAssertCapture();
    testMccChubLarUpdate();
    testLinkedSlicedScanAndCancel();
    testInterruptModesMsixAndMsi();
    testStationBlockAckRxRingAndRates();
    printf("BE200 end-to-end Open + WPA2-Personal CCMP/TKIP-Group + WMM + FW assert simulation PASSED\n");
    return 0;
}

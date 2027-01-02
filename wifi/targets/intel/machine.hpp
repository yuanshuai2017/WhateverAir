#pragma once

#include "bridge/coordinator.hpp"
#include "description.hpp"
#include "platform/transfer.hpp"
#include "vendors/intel/bz/boot.hpp"
#include "vendors/intel/bz/datapath.hpp"
#include "vendors/intel/bz/mld.hpp"
#include "vendors/intel/bz/scan.hpp"
#include "vendors/intel/bz/transport.hpp"
#ifdef WA_AWDL
#include "vendors/intel/bz/awdl.hpp"
#endif

namespace wa::intel::be200 {

inline constexpr ScanSchedule stationScans() {
    ScanSchedule scans{};
#ifdef WA_SCAN_SLICES
    scans.initialHomeUs = 200000;
    scans.sliceUs = 400000;
    scans.minHomeUs = 30000;
#endif
    return scans;
}

struct PnvmChunks {
    const uint8_t *chunk0 = nullptr;
    uint32_t len0 = 0;
    const uint8_t *chunk1 = nullptr;
    uint32_t len1 = 0;
    const uint8_t *embeddedBlob = nullptr;
    uint32_t embeddedBlobLen = 0;
    bool (*resolve)(const uint32_t (&skuId)[3], uint16_t macType, uint16_t rfId,
                    PnvmChunks &out) = nullptr;
};

struct FwErrorSnapshot {
    uint32_t umacErrValid = 0;
    uint32_t umacErrId = 0;
    uint32_t umacBlink1 = 0;
    uint32_t umacBlink2 = 0;
    uint32_t umacIlink2 = 0;
    uint32_t umacData1 = 0;
    uint32_t umacData2 = 0;
    uint32_t umacData3 = 0;
    uint32_t umacCmdHeader = 0;
    uint32_t umacNicIsrPref = 0;
    uint32_t lmacErrValid = 0;
    uint32_t lmacErrId = 0;
    uint32_t lmacHwStatus0 = 0;
    uint32_t lmacBlink2 = 0;
    uint32_t lmacData1 = 0;
    uint32_t lmacData2 = 0;
};

enum class BootPhase : uint8_t {
    Idle = 0,
    WaitAliveIrq,
    WaitAliveNtfy,
    WaitPnvm,
    WaitInitExtRsp,
    WaitPhyCfgRsp,
    WaitInitComplete,
    WaitMccRsp,
    WaitMccReplayRsp,
    WaitTxAntRsp,
    WaitBtCfgRsp,
    WaitSocCfgRsp,
    WaitScanCfgRsp,
    WaitPowerRsp,
    WaitMacOpenRsp,
    WaitLinkOpenRsp,
    WaitMacPowerRsp,
    Ready,
};

// Connects Intel BE200 c110 hardware components to WhateverAir's shared Coordinator/Client state machines.
class Machine final : private RadioBackend
#ifdef WA_AWDL
    , private DiscoveryPort
#endif
{
    Pci &pci;
    Transfer *io = nullptr;
    bool useMsix = false;
    bool irqActive = false;
    bool masterEnabled = false;
    uint32_t irqBase = 0;
    uint32_t irqObserved = 0;
    RadioState &card;
    const DeviceClock &watch;

    bz::CommandRing cmdRing;
    bz::RxRing rxRing;
    bz::TxQueue txQueue;          // Station STA 0, TID 15 (Mgmt / EAPOL / non-QoS)
    bz::TxQueue dataTxQueue[4];   // Station STA 0, WMM QoS Data queues (admitted BE/BK/VI/VO TIDs)
    uint8_t dataTxTid[4]{0, 1, 5, 6};
    uint8_t rxBaMask = 0;         // Active Station STA 0 RX BA TIDs allocated in firmware
    uint8_t rxBaBaid[8]{};        // Firmware BAID per active Station RX TID (< 32)
    uint16_t rxBaNssn[8]{};       // Last firmware NSSN tracked per active Station RX TID
    bz::Boot boot;
    bz::PnvmLoader pnvm;
    bz::MldController mld;
    bz::UmacScanner scanner;
    bz::Gp2RxClock rxClock{};
#ifdef WA_AWDL
    bz::TxQueue directAuxQueue;   // AWDL AUX STA 11, TID 8 (resumed via ROC_CMD)
    bz::AwdlController awdl;
    bool auxStaInstalled = false;
    bool rocPending = false;
    bool rocActive = false;
    bool rocNeedsRemove = false;
    ChannelSpec rocChannel{};
    VisitRequest directVisit{};
    uint64_t stopUs = 0;
    ChannelSpec visitTuned{};
    bool visitReturning = false;
    bool visitRestored = false;
#endif

    PnvmChunks pnvmChunks{};
    ChannelSpec scanHome{};
    uint64_t polledUs = 0;
    uint32_t phyConfig = 0x00330018u;
    uint32_t calibFlowTrigger = 0x3d353fffu;
    uint32_t calibEventTrigger = 0x382252afu;
    uint32_t lastCsrInt = 0;
    uint32_t lastGpCntrl = 0;
    uint32_t lastRxCmd = 0;
    uint32_t lastCmdStatus = 0;
    uint32_t lastFhInt = 0;
    uint32_t lastFuncScratch = 0;
    uint32_t umacErrAddr = 0;
    uint32_t lmac1ErrAddr = 0;
    uint32_t lmac2ErrAddr = 0;
    FwErrorSnapshot fwErr{};
    bool fwErrCaptured = false;
    BootPhase bootPhase = BootPhase::Idle;
    uint16_t bootCmdSeq = 0;
    bool fragmentedPnvm = true;
    bool rxRestocked = false;
    bool rxBlocked = false;
    bool aliveIrqSeen = false;
    bool initCompleteSeen = false;
    bool fwConfigSent = false;
    bool ready = false;
    bool faulted = false;
    const char *faultReason = nullptr;
    bool pendingMccUpdate = false;
    uint16_t pendingMcc = 0;
    uint8_t pendingMccSource = 0;
    uint16_t confirmedMcc = 0;
    uint8_t confirmedMccSource = 0;
    uint16_t replayMcc = 0;
    uint8_t replayMccSource = 0;
    bool syncCmdWaiting = false;
    bool syncCmdDone = false;
    uint16_t syncCmdSeq = 0;
    uint32_t syncRspLen = 0;
    uint8_t syncRspBuf[256]{};
    uint8_t rxPlainBuf[bz::RxRing::rxBufferBytes]{};

    static void rxEntry(void *ctx, const bz::RxMessage &msg);
    static bool rxContinueEntry(void *ctx);
    static void txReclaimEntry(void *ctx, Ticket ticket, TxResult result);
    void markFault(const char *tag) {
        if (!faultReason) faultReason = tag;
        faulted = true;
    }
    void handleRx(const bz::RxMessage &msg);
    bz::TxQueue *findTxQueueById(uint32_t fwQueueId);
    bool sendSyncCmd(uint8_t grp, uint8_t op, const void *req, uint16_t reqLen,
                     void *rspOut, uint32_t rspCap, uint32_t &rspLenOut,
                     unsigned timeoutMs = 200);
    bool waitCmdAck(uint16_t seq, unsigned timeoutMs = 200);
    bool allocFwTxQueue(bz::TxQueue &q, uint32_t staMask, uint8_t tid);
    bool freeFwTxQueue(bz::TxQueue &q, uint32_t staMask, uint8_t tid);
    bool flushStaTxqs(uint32_t staId);
    bool clearStationRxBa();
    bool teardownStation(bool reclaimPending);
    void deliverSyntheticBar(uint8_t tid, uint16_t nssn);
    bool isStationTxQueue(const bz::TxQueue *q) const;
    bool awaitingBootRsp() const;
    bool submitBootStep(BootPhase nextPhase);
    void recordMccResponse(const uint8_t *payload, uint32_t len);
#ifdef WA_AWDL
    bool installAuxSta(const MacAddress &local);
    bool removeAuxSta();
    bool startAwdlRoc(ChannelSpec target, uint32_t durationMs);
    bool stopAwdlRoc();
#endif

    // RadioBackend / StationRadio overrides.
    bool prepare(Flow flow, const Profile &ap, ChannelSpec target) override;
    bool bind(uint16_t aid, const Wmm &params, const LinkPhy &phy) override;
    bool contention(const Wmm &params) override;
    bool install(bool group, uint8_t slot, const uint8_t *key) override;
    Setting hostAgreement(const Agreement &agreement, bool enable) override;
    bool canAcceptData(Flow f) const override {
        if (!ready || faulted || !mld.isAssociated()) return false;
        if (f.path.interface != Interface::Station) return true;
        for (unsigned i = 0; i < 4; ++i) {
            if (dataTxQueue[i].isActive() && dataTxTid[i] == f.path.tid) {
                return dataTxQueue[i].pending() + 4u < bz::TxQueue::capacity;
            }
        }
        return txQueue.isActive() && txQueue.pending() + 4u < bz::TxQueue::capacity;
    }
    Offer send(Ticket t, uint64_t now, ChannelSpec ch, const uint8_t *bytes, unsigned n) override;
    bool empty() const override {
        if (!txQueue.empty()) return false;
        for (const auto &q : dataTxQueue) {
            if (!q.empty()) return false;
        }
#ifdef WA_AWDL
        if (!directAuxQueue.empty()) return false;
#endif
        return true;
    }
    bool clear() override;
    bool changeAddress(const MacAddress &previous, const MacAddress &next) override;
    bool subscribe(Signal signal) override;
    uint64_t nextPollUs() const override {
        if (rxRestocked && rxRing.hasPending()) {
            if (!rxBlocked) return 0;
            return polledUs < UINT64_MAX - 1000u ? polledUs + 1000u : UINT64_MAX;
        }
        if (ready && !faulted && pendingMccUpdate && !scanner.isRunning()) {
            return 0;
        }
#ifdef WA_AWDL
        if (directVisit.id && !visitRestored &&
            ((!rocPending && !rocActive && !visitTuned.primary) ||
             (rocActive && !visitTuned.primary) || visitReturning)) {
            return 0;
        }
#endif
        return irqActive ? UINT64_MAX
                         : (polledUs < UINT64_MAX - 4000u ? polledUs + 4000u : UINT64_MAX);
    }
    bool poll(uint64_t now) override;
    bool progress(uint64_t now) override;
    Submission startScan(const ScanWork &work) override;
    bool cancelScan(uint64_t id) override;
#ifdef WA_AWDL
    uint64_t latestScanResumeUs(const ScanPlan &plan, const ScanSchedule &schedule,
                                uint32_t cursor) const override;
#endif

#ifdef WA_AWDL
    // DiscoveryPort / VisitPort / DirectPort overrides (BE200 Linux iwlmld ROC_CMD + AUX_STA 11).
    bool permits(ChannelSpec ch, bool shared = false) const override {
        return card.region.permits(ch) && ch.widthMHz == 20 && !shared;
    }
    bool stillListening(uint64_t id, ChannelSpec ch) const override {
        return id && directVisit.id == id && !visitRestored && !scanner.isRunning() &&
               rocActive && visitTuned == ch;
    }
    bool acceptsVisit(ChannelSpec home, const VisitPlan &plan, bool consecutive) const override;
    SettingResult identity(const MacAddress &local, bool on) override;
    Submission begin(const VisitRequest &request) override;
    bool recall(uint64_t id) override;
    void closed(uint64_t id) override;
    PeerReply bindPeer(const PeerIdentity &peer) override;
    PeerReply releasePeer(const PeerIdentity &peer) override;
    bool peerReady(const PeerIdentity &peer, ChannelSpec window, const LinkPhy &phy) const override;
    PeerReply preparePeer(const PeerIdentity &peer, ChannelSpec window, const LinkPhy &phy) override;
    Setting directAgreement(const Agreement &, bool enable) override {
        return enable ? Setting::Refused : Setting::Applied;
    }
    Offer transmitDirect(Ticket task, uint64_t deadline, ChannelSpec where,
                         const uint8_t *bytes, unsigned n) override;
    bool progressVisit(uint64_t now);
    bool finishVisit();
#endif

public:
    Coordinator session;

    Machine(Pci &device, bz::DmaAllocator &allocator, RadioState &radio, Control &core,
            Counters &counters, Host &host, Authenticator &auth,
            Transfer *transfer = nullptr, bool msix = false)
        : pci(device),
          io(transfer),
          useMsix(msix),
          card(radio),
          watch(host.clock),
          cmdRing(allocator, 0),
          rxRing(allocator, 0),
          txQueue(allocator),
          dataTxQueue{bz::TxQueue(allocator), bz::TxQueue(allocator),
                      bz::TxQueue(allocator), bz::TxQueue(allocator)},
          boot(device, allocator),
          pnvm(allocator),
          mld(device, cmdRing),
          scanner(device, cmdRing),
#ifdef WA_AWDL
          directAuxQueue(allocator),
          awdl(device, cmdRing),
#endif
          session(*this, core, counters, radio, host, auth
#ifdef WA_AWDL
                  , *this
#endif
          ) {}

    Machine(const Machine &) = delete;
    Machine &operator=(const Machine &) = delete;

    bool start(const bz::BootImages &images, const PnvmChunks &pnvmData, uint32_t rxEntries = 64,
               BlockAckPolicy owners = {}, BlockAckPolicy directOwners = {});
    void setResumeMcc(uint16_t mcc, uint8_t source);
    uint16_t confirmedMccValue() const { return confirmedMcc; }
    uint8_t confirmedMccSourceValue() const { return confirmedMccSource; }
    bool waitBootReady(unsigned timeoutMs = 2000);
    bool updateRegion(const Region &next);
    unsigned stationDepth(Ac) const { return bz::TxQueue::capacity; }
    bool shutdown(Cause reason);

    bool isReady() const { return ready && !faulted; }
    bool isFaulted() const { return faulted; }
    const char *faultTag() const { return faultReason; }
    bool isMsix() const { return useMsix; }
    bool isIrqActive() const { return irqActive; }
    BootPhase bootStage() const { return bootPhase; }
    bool aliveIrqObserved() const { return aliveIrqSeen; }
    bool initCompleteObserved() const { return initCompleteSeen; }
    bool fwConfigSentObserved() const { return fwConfigSent; }
    uint32_t lastCsrIntValue() const { return lastCsrInt; }
    uint32_t lastGpCntrlValue() const { return lastGpCntrl; }
    uint32_t lastRxCmdValue() const { return lastRxCmd; }
    uint32_t lastCmdStatusValue() const { return lastCmdStatus; }
    uint32_t lastFhIntValue() const { return lastFhInt; }
    uint32_t lastFuncScratchValue() const { return lastFuncScratch; }
    const FwErrorSnapshot &fwError() const { return fwErr; }
    void captureFwError();
    uint32_t irqEdges() const { return io ? (io->interrupts() - irqBase) : 0u; }
    uint64_t txQueueDma() const { return txQueue.dmaAddr(); }
    uint32_t totalTxPending() const {
        uint32_t total = txQueue.pending();
        for (const auto &q : dataTxQueue) total += q.pending();
#ifdef WA_AWDL
        total += directAuxQueue.pending();
#endif
        return total;
    }
    const bz::Boot &bootState() const { return boot; }
    const bz::PnvmLoader &pnvmState() const { return pnvm; }
    const bz::MldController &mldState() const { return mld; }
    const bz::UmacScanner &scanState() const { return scanner; }
    const bz::CommandRing &cmdState() const { return cmdRing; }
    const bz::RxRing &rxState() const { return rxRing; }
    const bz::TxQueue &txState() const { return txQueue; }
#ifdef WA_AWDL
    bool isAwdlActive() const { return rocActive; }
    const bz::AwdlController &awdlState() const { return awdl; }
#endif
};

} // namespace wa::intel::be200

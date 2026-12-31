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
    bool (*resolve)(const uint32_t (&skuId)[3], uint16_t macType, uint16_t rfId,
                    PnvmChunks &out) = nullptr;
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
    bz::TxQueue txQueue;
    bz::Boot boot;
    bz::PnvmLoader pnvm;
    bz::MldController mld;
    bz::UmacScanner scanner;
    bz::Gp2RxClock rxClock{};
#ifdef WA_AWDL
    bz::TxQueue directTxQueue;
    bz::AwdlController awdl;
    VisitRequest directVisit{};
    uint64_t stopUs = 0;
    ChannelSpec visitTuned{};
    bool visitReturning = false;
    bool visitRestored = false;
#endif

    PnvmChunks pnvmChunks{};
    ChannelSpec scanHome{};
    uint64_t polledUs = 0;
    bool ready = false;
    bool faulted = false;
    uint8_t rxPlainBuf[bz::RxRing::rxBufferBytes]{};

    static void rxEntry(void *ctx, const bz::RxMessage &msg);
    void handleRx(const bz::RxMessage &msg);

    // RadioBackend / StationRadio overrides.
    bool prepare(Flow flow, const Profile &ap, ChannelSpec target) override;
    bool bind(uint16_t aid, const Wmm &params, const LinkPhy &phy) override;
    bool contention(const Wmm &params) override;
    bool install(bool group, uint8_t slot, const uint8_t *key) override;
    Offer send(Ticket t, uint64_t now, ChannelSpec ch, const uint8_t *bytes, unsigned n) override;
    bool empty() const override {
#ifdef WA_AWDL
        return txQueue.empty() && directTxQueue.empty();
#else
        return txQueue.empty();
#endif
    }
    bool clear() override;
    bool changeAddress(const MacAddress &previous, const MacAddress &next) override;
    bool subscribe(Signal signal) override;
    uint64_t nextPollUs() const override {
#ifdef WA_AWDL
        if (directVisit.id && !visitRestored && directTxQueue.empty() &&
            (!visitTuned.primary || visitReturning)) {
            return 0;
        }
#endif
        return irqActive ? UINT64_MAX : 4000u;
    }
    bool poll(uint64_t now) override;
    bool progress(uint64_t now) override;
    Submission startScan(const ScanWork &work) override;
    bool cancelScan(uint64_t id) override;

#ifdef WA_AWDL
    // DiscoveryPort / VisitPort / DirectPort overrides (BE200 virtual BSS_STA AWDL).
    bool permits(ChannelSpec ch, bool shared = false) const override {
        return card.region.permits(ch) && ch.widthMHz <= 80 &&
               (!shared || ch == session.station().home());
    }
    bool stillListening(uint64_t id, ChannelSpec ch) const override {
        return id && directVisit.id == id && !visitRestored && !scanner.isRunning() &&
               visitTuned == ch;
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
    Setting directAgreement(const Agreement &a, bool enable) override {
        return awdl.agreement(a, enable);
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
          txQueue(allocator, 1),
          boot(device, allocator),
          pnvm(allocator),
          mld(device, cmdRing),
          scanner(device, cmdRing),
#ifdef WA_AWDL
          directTxQueue(allocator, bz::awdl_id::txQueueId),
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
    bool waitBootReady(unsigned timeoutMs = 2000);
    bool updateRegion(const Region &next);
    unsigned stationDepth(Ac) const { return bz::TxQueue::capacity; }
    bool shutdown(Cause reason);

    bool isReady() const { return ready && !faulted; }
    bool isFaulted() const { return faulted; }
    bool isIrqActive() const { return irqActive; }
    uint32_t irqEdges() const { return io ? (io->interrupts() - irqBase) : 0u; }
    uint64_t txQueueDma() const { return txQueue.dmaAddr(); }
    const bz::Boot &bootState() const { return boot; }
    const bz::PnvmLoader &pnvmState() const { return pnvm; }
    const bz::MldController &mldState() const { return mld; }
    const bz::UmacScanner &scanState() const { return scanner; }
    const bz::CommandRing &cmdState() const { return cmdRing; }
    const bz::RxRing &rxState() const { return rxRing; }
    const bz::TxQueue &txState() const { return txQueue; }
#ifdef WA_AWDL
    uint64_t directTxQueueDma() const { return directTxQueue.dmaAddr(); }
    const bz::AwdlController &awdlState() const { return awdl; }
#endif
};

} // namespace wa::intel::be200

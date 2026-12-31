#pragma once

#include "bridge/coordinator.hpp"
#include "description.hpp"
#include "vendors/intel/bz/boot.hpp"
#include "vendors/intel/bz/datapath.hpp"
#include "vendors/intel/bz/mld.hpp"
#include "vendors/intel/bz/scan.hpp"
#include "vendors/intel/bz/transport.hpp"

namespace wa::intel::be200 {

struct PnvmChunks {
    const uint8_t *chunk0 = nullptr;
    uint32_t len0 = 0;
    const uint8_t *chunk1 = nullptr;
    uint32_t len1 = 0;
};

// Connects Intel BE200 c110 hardware components to WhateverAir's shared Coordinator/Client state machines.
class Machine final : private RadioBackend {
    Pci &pci;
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
    bool empty() const override { return txQueue.empty(); }
    bool clear() override;
    bool changeAddress(const MacAddress &previous, const MacAddress &next) override;
    bool poll(uint64_t now) override;
    Submission startScan(const ScanWork &work) override;
    bool cancelScan(uint64_t id) override;

public:
    Coordinator session;

    Machine(Pci &device, bz::DmaAllocator &allocator, RadioState &radio, Control &core,
            Counters &counters, Host &host, Authenticator &auth)
        : pci(device),
          card(radio),
          watch(host.clock),
          cmdRing(allocator, 0),
          rxRing(allocator, 0),
          txQueue(allocator, 1),
          boot(device, allocator),
          pnvm(allocator),
          mld(device, cmdRing),
          scanner(device, cmdRing),
          session(*this, core, counters, radio, host, auth) {}

    Machine(const Machine &) = delete;
    Machine &operator=(const Machine &) = delete;

    bool start(const bz::BootImages &images, const PnvmChunks &pnvmData, uint32_t rxEntries = 64,
               BlockAckPolicy owners = {}, BlockAckPolicy directOwners = {});
    bool shutdown(Cause reason);

    bool isReady() const { return ready && !faulted; }
    bool isFaulted() const { return faulted; }
    uint64_t txQueueDma() const { return txQueue.dmaAddr(); }
    const bz::Boot &bootState() const { return boot; }
    const bz::PnvmLoader &pnvmState() const { return pnvm; }
    const bz::MldController &mldState() const { return mld; }
    const bz::UmacScanner &scanState() const { return scanner; }
};

} // namespace wa::intel::be200

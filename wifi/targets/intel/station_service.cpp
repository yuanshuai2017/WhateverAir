#include "board.hpp"
#include "bridge/regdb.hpp"
#include "bridge/rsn.hpp"
#include "dma.hpp"
#include "environment.hpp"
#include "platform/darwin/pci.hpp"
#include "platform/darwin/transfer.hpp"
#include "station_build.hpp"

namespace {
constexpr wa::Region world() {
    wa::Region initial{};
    const char code[2] = {'0', '0'};
    wa::lookupRegion(code, initial);
    return initial;
}
constexpr auto region = world();
static_assert(region.count > 0);

bool detectMsix(IOPCIDevice &dev) {
    for (int index = 0; index < 32; ++index) {
        int type = 0;
        if (dev.getInterruptType(index, &type) != kIOReturnSuccess) break;
        if (type & kIOInterruptTypePCIMessagedX) return true;
        if (type & kIOInterruptTypePCIMessaged) return false;
    }
    return false;
}

struct Card final : wa::Radio {
    IOService &service;
    wa::darwin::TransferState storage{};
    wa::darwin::PciDevice pci;
    wa::darwin::DmaTransfer transfer;
    wa::intel::be200::DarwinDma dma;
    wa::Personal keys;
    wa::intel::be200::StationBuild setup;
    wa::intel::be200::Board board;

    Card(IOPCIDevice &dev, IOService &owner, const wa::Region &map)
        : Radio(map),
          service(owner),
          pci(dev, owner),
          transfer(dev, owner, storage),
          dma(dev, owner),
          board(pci, transfer, dma, keys, detectMsix(dev)) {}

    wa::Runtime *boot(wa::Host &front) override {
        return setup.apply(board.start(*this, front, setup.owners, setup.directOwners),
                           wa::intel::be200::stationScans());
    }
    bool updateRegion(const wa::Region &next) override {
        if (!board.updateRegion(next)) return false;
        commitRegion(next);
        service.setProperty("WACountry", next.code);
        return true;
    }
    bool stop(wa::Cause why) override { return board.stop(*this, why); }
    void observe() override {
        board.refresh(*this);
        service.setProperty("WADeviceStep", board.where);
        service.setProperty("WADeviceResult", board.detail);
        service.setProperty("WAFaultStep", board.faultStep);
        service.setProperty("WAFaultResult", board.faultResult);
        service.setProperty("WABE200", &board.hardware, sizeof(board.hardware));
        wa::intel::be200::BoardSnapshot snapshot(metrics);
        service.setProperty("WABoard", &snapshot, sizeof(snapshot));
    }
};
} // namespace

class WhateverAirBE200 final : public IOService {
    OSDeclareDefaultStructors(WhateverAirBE200)
    wa::tahoe::Native native{};
    bool attempted = false;
    Card *card = nullptr;

public:
    bool start(IOService *provider) override;
    IOWorkLoop *getWorkLoop() const override {
        auto *loop = native.workLoop();
        return loop ? loop : IOService::getWorkLoop();
    }
};
OSDefineMetaClassAndStructors(WhateverAirBE200, IOService)

bool WhateverAirBE200::start(IOService *provider) {
    if (__atomic_exchange_n(&attempted, true, __ATOMIC_ACQ_REL)) return false;
    auto *dev = OSDynamicCast(IOPCIDevice, provider);
    auto *category = OSDynamicCast(OSString, getProperty(kIOMatchCategoryKey));
    if (!dev || !category || !category->isEqualTo(kIODefaultMatchCategoryKey) ||
        !supportedBuild() || dev->isInactive() || dev->isOpen() ||
        dev->configRead32(static_cast<UInt8>(0)) != wa::intel::bz::pci_id::be200Combined ||
        (dev->configRead32(static_cast<UInt8>(8)) >> 8) != 0x028000) {
        return false;
    }
    if (!IOService::start(provider)) return false;
    // Prefer 1-vector MSI-X on BE200 (matching Linux iwlmld) with automatic MSI fallback if declined.
    (void)dev->configureInterrupts(kIOInterruptTypePCIMessagedX, 1, 1, 0);
    auto *space = IOMallocZero(sizeof(Card));
    if (!space) {
        IOService::stop(provider);
        return false;
    }

    retain();
    dev->retain();
    card = new (wa::Placement{space}) Card(*dev, *this, region);
    setProperty("WAInput", WA_INPUT);
    setProperty("WAStage", "station");
#ifdef WA_SCHEDULE
    setProperty("WASchedule", WA_SCHEDULE);
#endif
    setProperty("WACountry", region.code);
    setProperty("WAIndoor", region.indoors, 8);
    native.launch(*this, *card);
    publishNative(*this, native.trace);
    registerService();
    IOLog("WhateverAir: BE200 station " WA_INPUT " native=%s pair=%x held=%u\n", native.trace.step,
          native.trace.pair, native.trace.held);
    return true;
}

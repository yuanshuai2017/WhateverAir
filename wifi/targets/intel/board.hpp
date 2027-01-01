#pragma once

#include "bridge/radio.hpp"
#include "images.hpp"
#include "platform/placement.hpp"

namespace wa::intel::be200 {

// Fixed-width BE200 hardware diagnostic snapshot published as WABE200.
struct HardwareTrace {
    uint32_t version = 3;
    uint32_t error = 0;
    uint32_t hwRev = 0;
    uint32_t hwRfId = 0;
    uint32_t aliveIrq = 0;
    uint32_t alive = 0;
    uint32_t pnvmReady = 0;
    uint32_t pnvmStatus = 0;
    uint32_t initComplete = 0;
    uint32_t ready = 0;
    uint32_t faulted = 0;
    uint32_t irqActive = 0;
    uint32_t irqEdges = 0;
    uint32_t cmdPending = 0;
    uint32_t txPending = 0;
    uint32_t rxReadIdx = 0;
    uint32_t associated = 0;
    uint32_t scanning = 0;
    uint32_t awdlActive = 0;
    uint32_t csrInt = 0;
    uint32_t gpCntrl = 0;
    uint32_t useMsix = 0;
    uint32_t bootPhase = 0;
    uint32_t lastRxCmd = 0;
    uint32_t lastCmdStatus = 0;
    uint32_t fhInt = 0;
    uint32_t funcScratch = 0;
    uint32_t generation = 0;
};
static_assert(sizeof(HardwareTrace) == 28 * 4);

class Board {
    Pci &pci;
    Transfer &io;
    bz::DmaAllocator &dma;
    Authenticator &auth;
    bool useMsix = false;
    Control control{};
    Counters ids{};
    ParsedUcodeStorage ucode{};
    alignas(Machine) uint8_t memory[sizeof(Machine)]{};
    Machine *current = nullptr;
    void snapshot(const Machine &);

public:
    HardwareTrace hardware{};
    const char *where = "idle";
    const char *detail = "none";
    const char *faultStep = "none";
    const char *faultResult = "none";

    Board(Pci &p, Transfer &t, bz::DmaAllocator &d, Authenticator &a, bool msix)
        : pci(p), io(t), dma(d), auth(a), useMsix(msix) {}
    Board(const Board &) = delete;

    Runtime *start(Radio &radio, Host &host, BlockAckPolicy owners = {},
                   BlockAckPolicy directOwners = {});
    bool updateRegion(const Region &next) { return current && current->updateRegion(next); }
    bool stop(Radio &radio, Cause why);
    void refresh(Radio &radio) {
        if (current) {
            current->session.snapshot(radio.metrics);
            radio.metrics.link.txBudget = current->stationDepth(Ac::BestEffort);
            snapshot(*current);
        }
        hardware.generation = radio.metrics.generation = radio.publication;
    }
};

} // namespace wa::intel::be200

#pragma once

#include "context_info.hpp"
#include "platform/pci.hpp"
#include "registers.hpp"
#include <stdint.h>

namespace wa::intel::bz {

struct DmaBlock {
    uint8_t *cpu = nullptr;
    uint64_t io = 0;
    uint32_t size = 0;
    explicit operator bool() const { return cpu != nullptr && io != 0 && size != 0; }
};

// Contiguous cache-coherent DMA allocator for BE200 Context Info v2 blocks (up to 32 KiB each).
class DmaAllocator {
public:
    virtual DmaBlock allocate(uint32_t bytes, uint32_t align) = 0;
    virtual void free(DmaBlock &block) = 0;

protected:
    ~DmaAllocator() = default;
};

struct FirmwareChunk {
    uint32_t offset = 0;
    const uint8_t *data = nullptr;
    uint32_t len = 0;
};

struct BootImages {
    const uint8_t *iml = nullptr;
    uint32_t imlLen = 0;
    const FirmwareChunk *lmac = nullptr;
    unsigned lmacCount = 0;
    const FirmwareChunk *umac = nullptr;
    unsigned umacCount = 0;
    const FirmwareChunk *paging = nullptr;
    unsigned pagingCount = 0;
    uint32_t phyConfig = 0x00330018u;
    uint32_t calibFlowTrigger = 0x3d353fffu;
    uint32_t calibEventTrigger = 0x382252afu;
    const uint8_t *embeddedPnvm = nullptr;
    uint32_t embeddedPnvmLen = 0;
    bool fragmentedPnvm = true;
    uint32_t umacErrAddr = 0;
    uint32_t lmacErrAddr = 0;
};

struct RingAddrs {
    uint64_t cmdQueueDma = 0;
    uint32_t cmdQueueEntries = 128;
    uint64_t freeRbdDma = 0;
    uint64_t usedRbdDma = 0;
    uint64_t rbStatusDma = 0;
    uint32_t rxRingEntries = 512;
};

enum class BootStatus : uint8_t {
    Ok,
    InvalidInput,
    PciUnavailable,
    WrongDevice,
    BarMapFailed,
    OwnershipTimeout,
    WrongHardwareId,
    RfKill,
    ActivateTimeout,
    DmaAllocFailed,
    IoFailed,
    AliveInvalid,
    AliveFailed,
};

struct BootState {
    uint32_t hwRev = 0;
    uint32_t hwRfId = 0;
    uint8_t macAddress[6]{};
    bool macValid = false;
    bool kicked = false;
    bool alive = false;
    AliveInfo aliveInfo{};
    BootStatus lastError = BootStatus::Ok;
};

// Manages BE200 PCIe claim, BZ activation, Context Info v2 staging, firmware kick, Alive completion,
// and full resource cleanup without heap allocation.
class Boot {
    Pci &pci;
    DmaAllocator &dma;
    BootState state{};
    bool opened = false;
    bool mapped = false;
    bool msixMode = false;

    DmaBlock ctxtInfo{};
    DmaBlock prphScratch{};
    DmaBlock prphInfo{};
    DmaBlock imlBlock{};
    DmaBlock umacBlocks[maxDramEntry]{};
    unsigned umacAllocated = 0;
    DmaBlock lmacBlocks[maxDramEntry]{};
    unsigned lmacAllocated = 0;
    DmaBlock pagingBlocks[maxDramEntry]{};
    unsigned pagingAllocated = 0;

    bool setBits(uint32_t reg, uint32_t mask);
    bool clearBits(uint32_t reg, uint32_t mask);
    bool pollBits(uint32_t reg, uint32_t mask, unsigned tries);
    bool write64(uint32_t reg, uint64_t value);
    bool prepareCardHw();
    bool activateNic();
    void readPermanentMac(bool allowStrapFallback, uint32_t strapLow = 0, uint32_t strapHigh = 0);
    void freeTransientImages();
    void freeAllDma();
    BootStatus fail(BootStatus err);

public:
    Boot(Pci &device, DmaAllocator &allocator) : pci(device), dma(allocator) {}
    Boot(const Boot &) = delete;
    Boot &operator=(const Boot &) = delete;

    BootStatus start(const BootImages &images, const RingAddrs &rings, bool useMsix = false);
    BootStatus completeAlive(const uint8_t *payload, unsigned len);
    bool quiesce();
    bool release();
    bool stop();

    const BootState &info() const { return state; }
    uint64_t prphScratchDma() const { return prphScratch.io; }
    uint8_t *prphScratchCpu() const { return prphScratch.cpu; }
};

} // namespace wa::intel::bz

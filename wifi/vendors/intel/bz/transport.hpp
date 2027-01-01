#pragma once

#include "boot.hpp"
#include "registers.hpp"
#include <stdint.h>

namespace wa::intel::bz {

// Wire structures verified against Linux drivers/net/wireless/intel/iwlwifi/{iwl-fh.h,iwl-trans.h,pcie/internal.h,fw/api/{cmdhdr.h,commands.h,nvm-reg.h}}.
constexpr unsigned tfhNumTbs = 25;
constexpr uint16_t firstTbSize = 20;   // IWL_FIRST_TB_SIZE (pcie/internal.h:264)
constexpr uint32_t firstTbAlign = 64;  // IWL_FIRST_TB_SIZE_ALIGN (pcie/internal.h:265)
constexpr uint8_t cmdGroupLegacy = 0x00;
constexpr uint8_t cmdGroupLong = 0x01; // IWL_ALWAYS_LONG_GROUP (fw/api/cmdhdr.h:57)
constexpr uint8_t cmdGroupRegNvm = 0x0c;
constexpr uint8_t cmdAliveNtfy = 0x01;
constexpr uint8_t cmdPnvmInitCompleteNtfy = 0xfe;
constexpr uint16_t seqRxNotificationBit = 0x8000u;
constexpr uint32_t rxFrameSizeMask = 0x3fffu;
constexpr uint32_t rxFrameInvalid = 0x55550000u; // FH_RSCSR_FRAME_INVALID
constexpr uint8_t rxCdFlagFragmented = 1u << 0;

struct __attribute__((packed)) TfhTb {
    uint16_t len;
    uint64_t addr;
};
static_assert(sizeof(TfhTb) == 10, "TfhTb size mismatch");

struct __attribute__((packed)) TfhTfd {
    uint16_t numTbs;
    TfhTb tbs[tfhNumTbs];
    uint32_t pad;
};
static_assert(sizeof(TfhTfd) == 256, "TfhTfd size mismatch");

struct __attribute__((packed)) RxTransferDesc {
    uint16_t rbid;
    uint16_t reserved[3];
    uint64_t addr;
};
static_assert(sizeof(RxTransferDesc) == 16, "RxTransferDesc size mismatch");

// BZ-family completion descriptor (4 bytes, NOT the 32-byte AX210 descriptor).
struct __attribute__((packed)) RxCompletionDescBz {
    uint16_t rbid;
    uint8_t flags;
    uint8_t reserved;
};
static_assert(sizeof(RxCompletionDescBz) == 4, "RxCompletionDescBz size mismatch");

struct __attribute__((packed)) CmdHeader {
    uint8_t cmd;
    uint8_t groupId;
    uint16_t sequence;
};
static_assert(sizeof(CmdHeader) == 4, "CmdHeader size mismatch");

struct __attribute__((packed)) CmdHeaderWide {
    uint8_t cmd;
    uint8_t groupId;
    uint16_t sequence;
    uint16_t length;
    uint8_t reserved;
    uint8_t version;
};
static_assert(sizeof(CmdHeaderWide) == 8, "CmdHeaderWide size mismatch");

struct __attribute__((packed)) RxPacketHeader {
    uint32_t lenAndFlags;
    CmdHeader hdr;
};
static_assert(sizeof(RxPacketHeader) == 8, "RxPacketHeader size mismatch");

struct __attribute__((packed)) PnvmInitCompleteNtfy {
    uint32_t status;
};
static_assert(sizeof(PnvmInitCompleteNtfy) == 4, "PnvmInitCompleteNtfy size mismatch");

struct RxMessage {
    uint8_t groupId = 0;
    uint8_t cmd = 0;
    uint8_t version = 0;
    uint16_t sequence = 0;
    bool notification = false;
    bool wide = false;
    const uint8_t *payload = nullptr;
    uint32_t payloadLen = 0;
};

// Direct UMAC PRPH access using BZ 24-bit PRPH address mask + umac_prph_offset (0x300000).
bool writeUmacPrph(Pci &pci, uint32_t offset, uint32_t value);
bool readUmacPrph(Pci &pci, uint32_t offset, uint32_t &value);
// Auto-incrementing SRAM dword readout matching Linux iwl_trans_pcie_read_mem (pcie/trans.c:2500).
bool readSram32(Pci &pci, uint32_t addr, uint32_t *out, unsigned dwords);

// 2-chunk PNVM loader supporting both fragmented (PERIPH_SCRATCH_MEM_DESC_ADDR_ARRAY, c110+)
// and unfragmented contiguous staging verified against Linux pcie/ctxt-info-v2.c:474-671.
class PnvmLoader {
    DmaAllocator &dma;
    DmaBlock descBlock{};
    DmaBlock chunkBlocks[2]{};
    uint32_t totalSize = 0;
    bool kicked = false;
    bool ready = false;
    uint32_t lastStatus = 0;

public:
    explicit PnvmLoader(DmaAllocator &allocator) : dma(allocator) {}
    PnvmLoader(const PnvmLoader &) = delete;
    PnvmLoader &operator=(const PnvmLoader &) = delete;

    bool stageAndKick(Pci &pci, Boot &boot, const uint8_t *chunk0, uint32_t len0,
                      const uint8_t *chunk1, uint32_t len1, bool fragmented = true);
    bool completeNotification(const RxMessage &msg);
    void reset();

    bool isKicked() const { return kicked; }
    bool isReady() const { return ready; }
    uint32_t status() const { return lastStatus; }
    uint64_t dmaAddr() const { return descBlock ? descBlock.io : chunkBlocks[0].io; }
    uint32_t dmaSize() const { return totalSize; }
};

// Gen3 TFH Host Command TX ring (queue 0, 128 x 256 B TFDs, 16-bit HW write pointer per cfg/bz.c:23).
class CommandRing {
public:
    static constexpr uint32_t capacity = 128;
    static constexpr uint32_t ptrMask = 0xffffu; // max_tfd_queue_size - 1 (65536 - 1)
    static constexpr uint32_t maxPayloadBytes = 4096 - firstTbAlign - sizeof(CmdHeaderWide);

private:
    DmaAllocator &dma;
    uint32_t queueId = 0;
    DmaBlock tfdRing{};
    DmaBlock payloads[capacity]{};
    bool inFlight[capacity]{};
    uint16_t inFlightSeq[capacity]{};
    uint32_t writePtr = 0;
    uint32_t pendingCount = 0;
    bool allocated = false;

public:
    explicit CommandRing(DmaAllocator &allocator, uint32_t qid = 0) : dma(allocator), queueId(qid) {}
    CommandRing(const CommandRing &) = delete;
    CommandRing &operator=(const CommandRing &) = delete;

    bool init();
    void reset();
    bool submit(Pci &pci, uint8_t groupId, uint8_t cmd, uint8_t version,
                const uint8_t *payload, uint16_t payloadLen, uint16_t &outSeq);
    bool acknowledge(uint16_t sequence);

    uint64_t dmaAddr() const { return tfdRing.io; }
    uint32_t pending() const { return pendingCount; }
    uint32_t writeIndex() const { return writePtr; }
};

// BZ Multi-Queue RX ring (queue 0, power-of-2 entries, 1-based VIDs, 4-byte BZ completion descriptors).
class RxRing {
public:
    static constexpr uint32_t maxEntries = 512;
    static constexpr uint32_t rxBufferBytes = 4096;

    using DeliveryFn = void (*)(void *ctx, const RxMessage &msg);
    using CanContinueFn = bool (*)(void *ctx);

private:
    DmaAllocator &dma;
    uint32_t queueId = 0;
    uint32_t ringSize = 0;
    DmaBlock freeBd{};
    DmaBlock usedBd{};
    DmaBlock rbStatus{};
    DmaBlock buffers[maxEntries]{};
    bool ownedByHw[maxEntries]{};
    uint32_t readIdx = 0;
    uint32_t writeIdx = 0;
    uint32_t writeActual = 0;
    bool allocated = false;

    bool pushDoorbell(Pci &pci);

public:
    explicit RxRing(DmaAllocator &allocator, uint32_t qid = 0) : dma(allocator), queueId(qid) {}
    RxRing(const RxRing &) = delete;
    RxRing &operator=(const RxRing &) = delete;

    bool init(uint32_t entries);
    bool restockAll(Pci &pci);
    bool hasPending() const;
    // Returns number of valid packets delivered, or -1 on hardware/descriptor fault.
    int poll(Pci &pci, DeliveryFn callback, void *ctx, CanContinueFn canContinue = nullptr);
    void reset();

    uint64_t freeBdDma() const { return freeBd.io; }
    uint64_t usedBdDma() const { return usedBd.io; }
    uint64_t rbStatusDma() const { return rbStatus.io; }
    uint32_t size() const { return ringSize; }
    uint32_t readIndex() const { return readIdx; }
};

// Decode an iwl_rx_packet buffer into a structured RxMessage.
bool parseRxPacket(const uint8_t *buf, uint32_t maxBytes, RxMessage &out);

} // namespace wa::intel::bz

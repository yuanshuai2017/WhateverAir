#pragma once

#include "vendors/intel/bz/boot.hpp"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMapper.h>
#include <IOKit/pci/IOPCIDevice.h>

namespace wa::intel::be200 {

// 36-bit physically contiguous cache-coherent DMA allocator for BE200 Context Info v2 and TFH/MQ rings
// (matching Linux IWL_TX_DMA_MASK = DMA_BIT_MASK(36)). Peak WMM 4-AC + 512-entry RX + AWDL budget is ~2300 blocks.
class DarwinDma final : public bz::DmaAllocator {
    static constexpr uint32_t maxBlocks = 4096;
    static constexpr uint64_t dmaMask36 = 0x0000000fffffffffULL;

    struct Entry {
        IOBufferMemoryDescriptor *buffer;
        IODMACommand *dma;
        uint8_t *cpu;
        uint64_t io;
        uint32_t size;
        bool attached;
        bool prepared;
    };

    IOPCIDevice &dev;
    IOService &client;
    Entry *entries = nullptr;
    uint32_t activeCount = 0;
    uint32_t peakCount = 0;

    bool ensureTable() {
        if (entries) return true;
        entries = static_cast<Entry *>(IOMallocZero(sizeof(Entry) * maxBlocks));
        return entries != nullptr;
    }

    static uint32_t roundUp(uint32_t value, uint32_t align) {
        return (value + (align - 1u)) & ~(align - 1u);
    }

    void releaseEntry(Entry &e) {
        if (e.prepared) {
            if (e.dma->complete() != kIOReturnSuccess) return;
            e.prepared = false;
        }
        if (e.attached) {
            if (e.dma->clearMemoryDescriptor(false) != kIOReturnSuccess) return;
            e.attached = false;
        }
        if (e.dma) e.dma->release();
        if (e.buffer) e.buffer->release();
        e = {};
        if (activeCount) --activeCount;
    }

public:
    DarwinDma(IOPCIDevice &device, IOService &owner) : dev(device), client(owner) {}
    DarwinDma(const DarwinDma &) = delete;
    DarwinDma &operator=(const DarwinDma &) = delete;

    ~DarwinDma() {
        if (!entries) return;
        for (uint32_t i = maxBlocks; i; --i) {
            if (entries[i - 1].buffer || entries[i - 1].dma) releaseEntry(entries[i - 1]);
        }
        if (activeCount == 0) {
            IOFree(entries, sizeof(Entry) * maxBlocks);
            entries = nullptr;
        }
    }

    bz::DmaBlock allocate(uint32_t bytes, uint32_t align) override {
        if (!bytes || bytes > 131072u || !align || (align & (align - 1u)) != 0 || align > 4096u) {
            return {};
        }
        if (dev.isInactive() || client.isInactive() || !ensureTable()) return {};
        uint32_t slot = maxBlocks;
        for (uint32_t i = 0; i < maxBlocks; ++i) {
            if (!entries[i].buffer && !entries[i].dma) {
                slot = i;
                break;
            }
        }
        if (slot == maxBlocks) return {};

        const uint32_t effAlign = align < 4096u ? 4096u : align;
        const uint32_t allocBytes = roundUp(bytes, effAlign);
        const uint64_t physMask = dmaMask36 & ~(uint64_t(effAlign) - 1u);

        auto &e = entries[slot];
        e = {};
        e.buffer = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
            kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous, allocBytes, physMask);
        if (!e.buffer) return {};

        auto *cpu = static_cast<uint8_t *>(e.buffer->getBytesNoCopy());
        if (!cpu || (reinterpret_cast<uintptr_t>(cpu) & (effAlign - 1u))) {
            releaseEntry(e);
            return {};
        }
        bzero(cpu, allocBytes);

        auto *mapper = IOMapper::copyMapperForDevice(&dev);
        e.dma = IODMACommand::withSpecification(kIODMACommandOutputHost64, 36, allocBytes,
                                                IODMACommand::kMapped, allocBytes, effAlign, mapper);
        if (mapper) mapper->release();
        if (!e.dma || e.dma->setMemoryDescriptor(e.buffer, false) != kIOReturnSuccess) {
            releaseEntry(e);
            return {};
        }
        e.attached = true;
        if (e.dma->prepare() != kIOReturnSuccess) {
            releaseEntry(e);
            return {};
        }
        e.prepared = true;

        IODMACommand::Segment64 seg{};
        UInt64 offset = 0;
        UInt32 count = 1;
        if (e.dma->gen64IOVMSegments(&offset, &seg, &count) != kIOReturnSuccess ||
            count != 1 || offset != allocBytes || seg.fLength != allocBytes ||
            !seg.fIOVMAddr || (seg.fIOVMAddr & (effAlign - 1u)) ||
            seg.fIOVMAddr > dmaMask36 - (allocBytes - 1u)) {
            releaseEntry(e);
            return {};
        }

        // Verify direct cache-coherent sharing (reject bounce buffers before publishing DMA addrs).
        cpu[0] = 0x5a;
        cpu[allocBytes - 1u] = 0xa5;
        const auto sync = e.dma->synchronize(kIODirectionIn);
        const bool shared = (cpu[0] == 0x5a && cpu[allocBytes - 1u] == 0xa5);
        cpu[0] = cpu[allocBytes - 1u] = 0;
        if (sync != kIOReturnSuccess || !shared) {
            releaseEntry(e);
            return {};
        }

        e.cpu = cpu;
        e.io = seg.fIOVMAddr;
        e.size = bytes;
        ++activeCount;
        if (activeCount > peakCount) peakCount = activeCount;
        return {e.cpu, e.io, e.size};
    }

    void free(bz::DmaBlock &block) override {
        if (!block.cpu && !block.io) return;
        if (entries) {
            for (uint32_t i = 0; i < maxBlocks; ++i) {
                if (entries[i].cpu == block.cpu && entries[i].io == block.io) {
                    releaseEntry(entries[i]);
                    break;
                }
            }
        }
        block = {};
    }

    uint32_t active() const { return activeCount; }
    uint32_t peak() const { return peakCount; }
};

} // namespace wa::intel::be200

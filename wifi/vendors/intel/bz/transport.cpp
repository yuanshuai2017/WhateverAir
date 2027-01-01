#include "transport.hpp"

namespace wa::intel::bz {

namespace {
// Verified against Linux pcie/trans.c (_iwl_trans_pcie_grab_nic_access / release_nic_access):
// PRPH and HBUS SRAM accesses require MAC awake (CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY).
bool grabNicAccess(Pci &pci, bool &grabbed) {
    grabbed = false;
    uint32_t gp = 0;
    if (!pci.read32(csr::gpCntrl, gp)) return false;
    if ((gp & csr::gpMacStatus) != 0) return true;
    if (!pci.write32(csr::gpCntrl, gp | csr::gpBzMacAccessReq)) return false;
    for (unsigned i = 0; i < 15u; ++i) {
        if (!pci.read32(csr::gpCntrl, gp)) return false;
        if ((gp & csr::gpMacStatus) != 0) {
            grabbed = true;
            return true;
        }
        pci.sleepMs(1);
    }
    pci.write32(csr::gpCntrl, gp & ~csr::gpBzMacAccessReq);
    return false;
}

void releaseNicAccess(Pci &pci, bool grabbed) {
    if (!grabbed) return;
    uint32_t gp = 0;
    if (pci.read32(csr::gpCntrl, gp)) {
        pci.write32(csr::gpCntrl, gp & ~csr::gpBzMacAccessReq);
    }
}
} // namespace

bool writeUmacPrph(Pci &pci, uint32_t offset, uint32_t value) {
    bool grabbed = false;
    if (!grabNicAccess(pci, grabbed)) return false;
    const uint32_t addr = ((offset + csr::umacPrphOffset) & csr::prphMaskBz) | csr::prphAccessSizeDword;
    const bool ok = pci.write32(csr::hbusTargPrphWaddr, addr) && pci.write32(csr::hbusTargPrphWdat, value);
    releaseNicAccess(pci, grabbed);
    return ok;
}

bool readUmacPrph(Pci &pci, uint32_t offset, uint32_t &value) {
    bool grabbed = false;
    if (!grabNicAccess(pci, grabbed)) return false;
    const uint32_t addr = ((offset + csr::umacPrphOffset) & csr::prphMaskBz) | csr::prphAccessSizeDword;
    const bool ok = pci.write32(csr::hbusTargPrphRaddr, addr) && pci.read32(csr::hbusTargPrphRdat, value);
    releaseNicAccess(pci, grabbed);
    return ok;
}

bool readSram32(Pci &pci, uint32_t addr, uint32_t *out, unsigned dwords) {
    if (!addr || (addr & 3u) != 0 || !out || !dwords) return false;
    bool grabbed = false;
    if (!grabNicAccess(pci, grabbed)) return false;

    bool ok = pci.write32(csr::hbusTargMemRaddr, addr);
    for (unsigned i = 0; ok && i < dwords; ++i) {
        ok = pci.read32(csr::hbusTargMemRdat, out[i]);
    }
    releaseNicAccess(pci, grabbed);
    return ok;
}

bool parseRxPacket(const uint8_t *buf, uint32_t maxBytes, RxMessage &out) {
    out = {};
    if (!buf || maxBytes < sizeof(RxPacketHeader)) return false;

    RxPacketHeader pkt{};
    __builtin_memcpy(&pkt, buf, sizeof(pkt));
    if (pkt.lenAndFlags == rxFrameInvalid) return false;
    const uint32_t frameLen = pkt.lenAndFlags & rxFrameSizeMask;
    if (frameLen < sizeof(CmdHeader) || frameLen + 4u > maxBytes) return false;

    // Verified against Linux pcie/rx.c:1508-1545 (iwl_pcie_rx_handle_rb):
    // On AX210+/BZ, every RX packet (legacy or wide group) uses the 4-byte iwl_cmd_header.
    out.cmd = pkt.hdr.cmd;
    out.groupId = pkt.hdr.groupId;
    out.sequence = pkt.hdr.sequence;
    out.notification = (pkt.hdr.sequence & seqRxNotificationBit) != 0;
    out.wide = (pkt.hdr.groupId != cmdGroupLegacy);
    out.version = 0;
    out.payload = buf + 4u + sizeof(CmdHeader);
    out.payloadLen = frameLen - sizeof(CmdHeader);
    return true;
}

bool PnvmLoader::stageAndKick(Pci &pci, Boot &boot, const uint8_t *chunk0, uint32_t len0,
                              const uint8_t *chunk1, uint32_t len1, bool fragmented) {
    if (kicked || !boot.info().alive || !boot.prphScratchCpu() ||
        !chunk0 || !len0 || !chunk1 || !len1 || len1 > UINT32_MAX - len0) {
        return false;
    }
    const uint32_t total = len0 + len1;
    uint64_t baseAddr = 0;

    if (fragmented) {
        // Verified against Linux pcie/ctxt-info-v2.c:474-527,634-646:
        // When IWL_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG (bit 32) is set, pnvm_base_addr points
        // to a 64-entry DMA address array (PrphScratchMemDescAddrArray), each entry pointing
        // to a separate DMA block for one PNVM chunk, while pnvm_size holds total payload bytes.
        descBlock = dma.allocate(sizeof(PrphScratchMemDescAddrArray), 4096);
        chunkBlocks[0] = dma.allocate(len0, 4096);
        chunkBlocks[1] = dma.allocate(len1, 4096);
        if (!descBlock || !chunkBlocks[0] || !chunkBlocks[1]) {
            reset();
            return false;
        }
        __builtin_memcpy(chunkBlocks[0].cpu, chunk0, len0);
        __builtin_memcpy(chunkBlocks[1].cpu, chunk1, len1);

        PrphScratchMemDescAddrArray arr{};
        arr.memDescs[0] = chunkBlocks[0].io;
        arr.memDescs[1] = chunkBlocks[1].io;
        __builtin_memcpy(descBlock.cpu, &arr, sizeof(arr));
        baseAddr = descBlock.io;
    } else {
        chunkBlocks[0] = dma.allocate(total, 4096);
        if (!chunkBlocks[0]) return false;
        __builtin_memcpy(chunkBlocks[0].cpu, chunk0, len0);
        __builtin_memcpy(chunkBlocks[0].cpu + len0, chunk1, len1);
        baseAddr = chunkBlocks[0].io;
    }

    PrphScratchPnvmCfg cfg{};
    cfg.pnvmBaseAddr = baseAddr;
    cfg.pnvmSize = total;
    constexpr size_t pnvmCfgOffset =
        offsetof(PrphScratch, ctrlCfg) + offsetof(PrphScratchCtrlCfg, pnvmCfg);
    __builtin_memcpy(boot.prphScratchCpu() + pnvmCfgOffset, &cfg, sizeof(cfg));

    if (!writeUmacPrph(pci, csr::uregDoorbellToIsr6, csr::doorbellPnvmBit)) {
        PrphScratchPnvmCfg zero{};
        __builtin_memcpy(boot.prphScratchCpu() + pnvmCfgOffset, &zero, sizeof(zero));
        reset();
        return false;
    }

    totalSize = total;
    kicked = true;
    ready = false;
    lastStatus = 0;
    return true;
}

bool PnvmLoader::completeNotification(const RxMessage &msg) {
    if (!kicked || ready || !msg.notification || msg.groupId != cmdGroupRegNvm ||
        msg.cmd != cmdPnvmInitCompleteNtfy || !msg.payload ||
        msg.payloadLen < sizeof(PnvmInitCompleteNtfy)) {
        return false;
    }
    PnvmInitCompleteNtfy ntfy{};
    __builtin_memcpy(&ntfy, msg.payload, sizeof(ntfy));
    // Verified against Linux fw/pnvm.c:23-39 (iwl_pnvm_complete_fn) and OpenBSD if_iwx.c:11343-11347:
    // firmware reports a composite status (e.g. 0x00050001 on BE200 when no UEFI reduce-power
    // table is supplied); record status for diagnostics without aborting boot.
    lastStatus = ntfy.status;
    ready = true;
    return true;
}

void PnvmLoader::reset() {
    dma.free(chunkBlocks[1]);
    dma.free(chunkBlocks[0]);
    dma.free(descBlock);
    totalSize = 0;
    kicked = false;
    ready = false;
    lastStatus = 0;
}

bool CommandRing::init() {
    if (allocated) return false;
    tfdRing = dma.allocate(capacity * sizeof(TfhTfd), 4096);
    if (!tfdRing) return false;
    for (uint32_t i = 0; i < capacity; ++i) {
        payloads[i] = dma.allocate(4096, 4096);
        if (!payloads[i]) {
            reset();
            return false;
        }
        inFlight[i] = false;
        inFlightSeq[i] = 0;
    }
    writePtr = 0;
    pendingCount = 0;
    allocated = true;
    return true;
}

void CommandRing::reset() {
    for (uint32_t i = 0; i < capacity; ++i) {
        dma.free(payloads[i]);
        inFlight[i] = false;
        inFlightSeq[i] = 0;
    }
    dma.free(tfdRing);
    writePtr = 0;
    pendingCount = 0;
    allocated = false;
}

bool CommandRing::submit(Pci &pci, uint8_t groupId, uint8_t cmd, uint8_t version,
                         const uint8_t *payload, uint16_t payloadLen, uint16_t &outSeq) {
    // Verified against Linux cfg/bz.c:23 & pcie/internal.h:744,789 & pcie/tx-gen2.c:714,1230,1336:
    // BZ max_tfd_queue_size is 65536 (16-bit write_ptr written to HBUS_TARG_WRPTR), while TFD ring
    // indexing uses write_ptr & (capacity - 1) and sequence encodes INDEX_TO_SEQ(write_ptr).
    const uint32_t slot = writePtr & (capacity - 1u);
    if (!allocated || pendingCount >= capacity - 1u || payloadLen > maxPayloadBytes ||
        (payloadLen > 0 && !payload) || inFlight[slot]) {
        return false;
    }
    const uint16_t seq = uint16_t(((queueId & 0x1fu) << 8) | (writePtr & 0xffu));

    // Verified against Linux iwl-trans.c:361-364, pcie/internal.h:264-273 & pcie/tx-gen2.c:1165,1223-1299:
    // Gen2/Gen3/BZ HCMD queue ALWAYS transmits 8-byte CmdHeaderWide, rewrites legacy group 0x00 to
    // IWL_ALWAYS_LONG_GROUP (0x01, DEF_ID) on wire (BE200 UMAC asserts 0x20000038 on group 0),
    // and splits TB0 <= IWL_FIRST_TB_SIZE (20 B) into a separate 64-byte aligned buffer.
    const uint8_t wireGroup = (groupId == cmdGroupLegacy && cmd != 0x02u) ? cmdGroupLong : groupId;
    uint8_t *buf = payloads[slot].cpu;
    uint8_t *staging = buf + firstTbAlign;
    CmdHeaderWide wh{};
    wh.cmd = cmd;
    wh.groupId = wireGroup;
    wh.sequence = seq;
    wh.length = payloadLen;
    wh.version = version;
    __builtin_memcpy(staging, &wh, sizeof(wh));
    if (payloadLen > 0) __builtin_memcpy(staging + sizeof(wh), payload, payloadLen);
    const uint32_t totalLen = uint32_t(sizeof(wh)) + payloadLen;
    const uint16_t tb0Len = totalLen <= firstTbSize ? uint16_t(totalLen) : firstTbSize;
    __builtin_memcpy(buf, staging, tb0Len);

    TfhTfd tfd{};
    tfd.tbs[0].len = tb0Len;
    tfd.tbs[0].addr = payloads[slot].io;
    if (totalLen > firstTbSize) {
        tfd.numTbs = 2;
        tfd.tbs[1].len = uint16_t(totalLen - firstTbSize);
        tfd.tbs[1].addr = payloads[slot].io + firstTbAlign + firstTbSize;
    } else {
        tfd.numTbs = 1;
    }
    __builtin_memcpy(tfdRing.cpu + slot * sizeof(TfhTfd), &tfd, sizeof(tfd));

    const uint32_t nextWrite = (writePtr + 1u) & ptrMask;
    if (!pci.write32(csr::hbusTargWrptr, csr::hbusWrptrTx(queueId, nextWrite))) {
        return false;
    }

    inFlight[slot] = true;
    inFlightSeq[slot] = seq;
    writePtr = nextWrite;
    ++pendingCount;
    outSeq = seq;
    return true;
}

bool CommandRing::acknowledge(uint16_t sequence) {
    if (!allocated || (sequence & seqRxNotificationBit)) return false;
    const uint32_t q = (sequence >> 8) & 0x1fu;
    const uint32_t slot = (sequence & 0xffu) & (capacity - 1u);
    if (q != queueId || !inFlight[slot] || inFlightSeq[slot] != sequence) return false;
    inFlight[slot] = false;
    inFlightSeq[slot] = 0;
    --pendingCount;
    return true;
}

bool RxRing::init(uint32_t entries) {
    if (allocated || entries < 16u || entries > maxEntries || (entries & (entries - 1u)) != 0) {
        return false;
    }
    freeBd = dma.allocate(entries * sizeof(RxTransferDesc), 4096);
    usedBd = dma.allocate(entries * sizeof(RxCompletionDescBz), 4096);
    rbStatus = dma.allocate(4096, 4096);
    if (!freeBd || !usedBd || !rbStatus) {
        reset();
        return false;
    }
    for (uint32_t i = 0; i < entries; ++i) {
        buffers[i] = dma.allocate(rxBufferBytes, 4096);
        if (!buffers[i]) {
            ringSize = entries;
            reset();
            return false;
        }
        ownedByHw[i] = false;
    }
    ringSize = entries;
    readIdx = 0;
    writeIdx = 0;
    writeActual = 0;
    allocated = true;
    return true;
}

bool RxRing::pushDoorbell(Pci &pci) {
    const uint32_t rounded = writeIdx & ~7u;
    if (!pci.write32(csr::hbusTargWrptr, csr::hbusWrptrRxBz(queueId, rounded))) {
        return false;
    }
    writeActual = rounded;
    return true;
}

bool RxRing::restockAll(Pci &pci) {
    if (!allocated || ringSize < 16u) return false;
    const uint32_t usable = ringSize - 1u;
    for (uint32_t i = 0; i < usable; ++i) {
        RxTransferDesc bd{};
        bd.rbid = uint16_t(i + 1u); // 1-based VID
        bd.addr = buffers[i].io;
        __builtin_memcpy(freeBd.cpu + i * sizeof(RxTransferDesc), &bd, sizeof(bd));
        ownedByHw[i] = true;
    }
    readIdx = 0;
    writeIdx = usable;
    return pushDoorbell(pci);
}

bool RxRing::hasPending() const {
    if (!allocated || !rbStatus.cpu) return false;
    const uint16_t closedRaw =
        __atomic_load_n(reinterpret_cast<const uint16_t *>(rbStatus.cpu), __ATOMIC_ACQUIRE);
    const uint32_t closed = uint32_t(closedRaw) & (ringSize - 1u);
    return readIdx != closed;
}

int RxRing::poll(Pci &pci, DeliveryFn callback, void *ctx, CanContinueFn canContinue) {
    if (!allocated || !callback) return -1;
    if (canContinue && !canContinue(ctx)) return 0;
    const uint16_t closedRaw =
        __atomic_load_n(reinterpret_cast<const uint16_t *>(rbStatus.cpu), __ATOMIC_ACQUIRE);
    const uint32_t closed = uint32_t(closedRaw) & (ringSize - 1u);
    const uint32_t mask = ringSize - 1u;

    int delivered = 0;
    uint32_t recycled = 0;
    while (readIdx != closed) {
        RxCompletionDescBz cd{};
        __builtin_memcpy(&cd, usedBd.cpu + readIdx * sizeof(RxCompletionDescBz), sizeof(cd));

        // Verified against Linux pcie/rx.c:1564-1591 (iwl_pcie_rx_count_rbs):
        // Multi-RB fragmented completions (e.g. >4 KiB A-MSDU) must wait until the final
        // unfragmented descriptor lands, then recycle every RB cleanly instead of faulting.
        if ((cd.flags & rxCdFlagFragmented) != 0) {
            uint32_t probe = readIdx;
            uint32_t count = 1;
            bool incomplete = false;
            while (true) {
                probe = (probe + 1u) & mask;
                if (probe == closed) {
                    incomplete = true;
                    break;
                }
                RxCompletionDescBz nextCd{};
                __builtin_memcpy(&nextCd, usedBd.cpu + probe * sizeof(RxCompletionDescBz),
                                 sizeof(nextCd));
                ++count;
                if ((nextCd.flags & rxCdFlagFragmented) == 0) break;
                if (count >= ringSize) return -1;
            }
            if (incomplete) break;
            for (uint32_t i = 0; i < count; ++i) {
                RxCompletionDescBz part{};
                __builtin_memcpy(&part, usedBd.cpu + readIdx * sizeof(RxCompletionDescBz),
                                 sizeof(part));
                if (part.rbid == 0 || part.rbid > ringSize) return -1;
                const uint32_t pidx = uint32_t(part.rbid) - 1u;
                if (!ownedByHw[pidx]) return -1;
                RxTransferDesc refill{};
                refill.rbid = part.rbid;
                refill.addr = buffers[pidx].io;
                __builtin_memcpy(freeBd.cpu + writeIdx * sizeof(RxTransferDesc), &refill,
                                 sizeof(refill));
                writeIdx = (writeIdx + 1u) & mask;
                readIdx = (readIdx + 1u) & mask;
                ++recycled;
            }
            if ((recycled & 31u) == 0 && (writeIdx & ~7u) != writeActual && !pushDoorbell(pci)) {
                return -1;
            }
            continue;
        }

        if (cd.rbid == 0 || cd.rbid > ringSize) return -1;
        const uint32_t idx = uint32_t(cd.rbid) - 1u;
        if (!ownedByHw[idx]) return -1;
        ownedByHw[idx] = false;

        RxMessage msg{};
        const bool valid = parseRxPacket(buffers[idx].cpu, rxBufferBytes, msg);
        if (valid) {
            callback(ctx, msg);
            ++delivered;
        }

        // Recycle buffer immediately into the next free BD slot.
        RxTransferDesc refill{};
        refill.rbid = cd.rbid;
        refill.addr = buffers[idx].io;
        __builtin_memcpy(freeBd.cpu + writeIdx * sizeof(RxTransferDesc), &refill, sizeof(refill));
        ownedByHw[idx] = true;
        writeIdx = (writeIdx + 1u) & mask;
        readIdx = (readIdx + 1u) & mask;
        ++recycled;

        if ((recycled & 31u) == 0 && (writeIdx & ~7u) != writeActual && !pushDoorbell(pci)) {
            return -1;
        }
        if (valid && canContinue && !canContinue(ctx)) break;
    }

    if (recycled > 0 && (writeIdx & ~7u) != writeActual) {
        if (!pushDoorbell(pci)) return -1;
    }
    return delivered;
}

void RxRing::reset() {
    for (uint32_t i = 0; i < ringSize; ++i) {
        dma.free(buffers[i]);
        ownedByHw[i] = false;
    }
    dma.free(rbStatus);
    dma.free(usedBd);
    dma.free(freeBd);
    ringSize = 0;
    readIdx = 0;
    writeIdx = 0;
    writeActual = 0;
    allocated = false;
}

} // namespace wa::intel::bz

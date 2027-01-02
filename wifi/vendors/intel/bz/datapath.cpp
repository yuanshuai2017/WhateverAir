#include "datapath.hpp"

namespace wa::intel::bz {

namespace {
int8_t decodeRssi(uint8_t energyA, uint8_t energyB) {
    uint8_t best = 0;
    if (energyA > 0 && energyA < 128) best = energyA;
    if (energyB > 0 && energyB < 128 && (!best || energyB < best)) best = energyB;
    return best ? int8_t(-int(best)) : int8_t(-127);
}
} // namespace

uint16_t dot11HeaderLen(const uint8_t *frame, uint16_t len) {
    if (!frame || len < 10u) return 0;
    const uint8_t type = (frame[0] >> 2) & 0x3u;
    const uint8_t subtype = (frame[0] >> 4) & 0xfu;
    uint16_t hdr = 24u;
    if (type == 0u) {
        // Management frame: 24 B (+4 B HT Control if Order bit set).
        if (frame[1] & 0x80u) hdr += 4u;
    } else if (type == 1u) {
        // Control frame: ACK/CTS = 10 B, RTS/BAR/etc. = 16 B.
        hdr = (subtype == 0x0cu || subtype == 0x0du) ? 10u : 16u;
    } else if (type == 2u) {
        // Data frame: 24 B (+6 B Addr4 if ToDS&FromDS, +2 B QoS if subtype bit 3, +4 B HT Ctrl if Order).
        if ((frame[1] & 0x03u) == 0x03u) hdr += 6u;
        if (subtype & 0x08u) {
            hdr += 2u;
            if (frame[1] & 0x80u) hdr += 4u;
        }
    } else {
        return 0;
    }
    return (hdr <= len) ? hdr : 0u;
}

bool decodeTxRate(uint32_t rateNFlags, TxRate &out) {
    out = {};
    const uint32_t mod = rateNFlags & rate_v2::modTypeMask;
    if (mod == rate_v2::modCck) {
        static constexpr uint8_t cckRates[4] = {2, 4, 11, 22};
        const uint32_t idx = rateNFlags & 0x7u;
        if (idx >= 4u) return false;
        out = {PhyMode::Legacy, 0, 0, 20, 0, cckRates[idx]};
        return out.mbps() != 0;
    }
    if (mod == rate_v2::modOfdm) {
        static constexpr uint8_t ofdmRates[8] = {12, 18, 24, 36, 48, 72, 96, 108};
        const uint32_t idx = rateNFlags & 0x7u;
        out = {PhyMode::Legacy, 0, 0, 20, 0, ofdmRates[idx]};
        return out.mbps() != 0;
    }

    const uint32_t bwCode = (rateNFlags & rate_v2::chanWidthMask) >> rate_v2::chanWidthPos;
    if (bwCode > 3u) return false;
    const uint8_t widthMHz = uint8_t(20u << bwCode);
    const uint8_t streams = (rateNFlags & rate_v2::nssMskV3) ? 2u : 1u;

    if (mod == rate_v2::modHt) {
        const uint8_t mcs = uint8_t(((rateNFlags & rate_v2::nssMskV3) >> 2) | (rateNFlags & 0x7u));
        const uint16_t giNs = (rateNFlags & rate_v2::sgiMask) ? 400u : 800u;
        out = {PhyMode::Ht, mcs, streams, widthMHz, giNs, 0};
        return out.mbps() != 0;
    }
    if (mod == rate_v2::modVht) {
        const uint8_t mcs = uint8_t(rateNFlags & 0x1fu);
        const uint16_t giNs = (rateNFlags & rate_v2::sgiMask) ? 400u : 800u;
        out = {PhyMode::Vht, mcs, streams, widthMHz, giNs, 0};
        return out.mbps() != 0;
    }
    if (mod == rate_v2::modHe) {
        // Compute full-width HE SU rates only (skip EXT_SU/MU/TRIG and 106-tone RU).
        const uint32_t heType = (rateNFlags & rate_v2::heTypeMask) >> rate_v2::heTypePos;
        if (heType != 0u || (rateNFlags & rate_v2::he106TMask) != 0u) return false;
        const uint32_t giLtf = (rateNFlags & rate_v2::heGiLtfMask) >> rate_v2::heGiLtfPos;
        uint16_t giNs = 0;
        if (giLtf == 0u || giLtf == 1u || giLtf == 4u) giNs = 800u;
        else if (giLtf == 2u) giNs = 1600u;
        else if (giLtf == 3u) giNs = 3200u;
        else return false;
        const uint8_t mcs = uint8_t(rateNFlags & 0x1fu);
        out = {PhyMode::He, mcs, streams, widthMHz, giNs, 0};
        return out.mbps() != 0;
    }
    return false;
}

bool decodeRxMpdu(const uint8_t *payload, uint32_t payloadLen, uint64_t nowUs,
                  Gp2RxClock &clock, DecodedRxMpdu &out) {
    out = {};
    if (!payload || payloadLen < sizeof(RxMpduDescV3)) return false;

    RxMpduDescV3 desc{};
    __builtin_memcpy(&desc, payload, sizeof(desc));

    if ((desc.status & (rx_status::crcOk | rx_status::overrunOk)) !=
        (rx_status::crcOk | rx_status::overrunOk)) {
        return false;
    }

    // Verified against Linux mld/rx.c:2229-2271,2741 & fw/api/rx.h:175-189:
    // - 802.11 MAC header ALWAYS begins immediately after RxMpduDescV3.
    // - When MFLG2_PAD is set, hardware inserts 2 pad bytes AFTER hdr + crypto IV (included in mpduLen).
    // - RADA leaves trailing FCS/MIC on management frames; length is in macFlags1[7:4] * 2 bytes.
    const uint32_t rawLen = desc.mpduLen;
    if (rawLen < 10u || rawLen > payloadLen - uint32_t(sizeof(RxMpduDescV3))) {
        return false;
    }
    const uint8_t padLen = (desc.macFlags2 & rx_status::mflg2Pad) ? 2u : 0u;
    const uint8_t micCrcLen = uint8_t((desc.macFlags1 & rx_status::mflg1MicCrcLenMask) >> 3);
    uint32_t effLen = rawLen;
    if (padLen) {
        if (effLen < padLen) return false;
        effLen -= padLen;
    }
    if (effLen > micCrcLen) effLen -= micCrcLen;
    if (effLen < 10u) return false;

    const uint8_t rawBand = (desc.macPhyBand >> 6) & 3u;
    if (rawBand == 0u) out.band = 5;
    else if (rawBand == 1u) out.band = 2;
    else if (rawBand == 2u) out.band = 6;
    else return false;

    out.frame = payload + sizeof(RxMpduDescV3);
    out.frameLen = uint16_t(effLen);
    out.padLen = padLen;
    out.macHdrLen = dot11HeaderLen(out.frame, out.frameLen);
    out.channel = desc.channel;
    out.signalDbm = decodeRssi(desc.energyA, desc.energyB);
    out.staId = uint8_t((desc.status & rx_status::staIdMask) >> 24);
    out.reorderBaid = uint8_t((desc.reorderData & rx_status::reorderBaidMask) >> rx_status::reorderBaidShift);
    out.reorderSn = uint16_t((desc.reorderData & rx_status::reorderSnMask) >> rx_status::reorderSnShift);
    out.reorderNssn = uint16_t(desc.reorderData & rx_status::reorderNssnMask);
    out.duplicate = (desc.status & rx_status::duplicate) != 0;
    out.reorderOldSn = (desc.reorderData & rx_status::reorderOldSn) != 0;
    out.amsdu = (desc.macFlags2 & rx_status::mflg2Amsdu) != 0;
    out.amsduLast = (desc.amsduInfo & rx_status::amsduLastSubframe) != 0;
    out.ampdu = (desc.phyInfo & rx_status::phyInfoAmpdu) != 0;

    const uint32_t secType = desc.status & rx_status::secMask;
    if (secType == rx_status::secCcm) {
        // Verified against Linux iwlmld (mld/rx.c): HW decrypts CCMP, strips 8-byte MIC, and retains
        // the 8-byte CCMP ExtIV header immediately following the 802.11 MAC header.
        const bool hwOk = (desc.status & rx_status::decrypted) != 0 &&
                          (desc.status & rx_status::micOk) != 0 &&
                          (desc.status & rx_status::replayError) == 0;
        if (hwOk && out.macHdrLen >= 24u && uint32_t(out.macHdrLen) + 8u <= out.frameLen) {
            const uint8_t *extiv = out.frame + out.macHdrLen;
            if ((extiv[3] & 0x20u) != 0u && extiv[2] == 0u) {
                out.ccmpIvLen = 8u;
                out.ccmpKeyId = uint8_t(extiv[3] >> 6);
                out.ccmpPn = uint64_t(extiv[0]) |
                             (uint64_t(extiv[1]) << 8) |
                             (uint64_t(extiv[4]) << 16) |
                             (uint64_t(extiv[5]) << 24) |
                             (uint64_t(extiv[6]) << 32) |
                             (uint64_t(extiv[7]) << 40);
                out.ccmpDecrypted = true;
            } else {
                out.cipherRejected = true;
            }
        } else {
            out.cipherRejected = true;
        }
    } else if (secType == rx_status::secNone || secType == rx_status::secUnknown) {
        const bool protectedFrame = out.frameLen >= 24u && (out.frame[1] & 0x40u) != 0u;
        if (protectedFrame) {
            // Verified against Linux mld/rx.c:2595-2633: undecrypted protected multicast/broadcast
            // Data frames (e.g. TKIP GTK with no HW key installed) arrive with SEC_NONE or
            // SEC_UNKNOWN and crypt_len == 0; route them to shared software group decryption.
            const bool validRawGroup =
                out.macHdrLen >= 24u && out.frameLen >= 48u &&
                (out.frame[0] == 0x08u || out.frame[0] == 0x88u) &&
                (out.frame[1] & 0x47u) == 0x42u &&
                (out.frame[4] & 0x01u) != 0u &&
                (out.frame[22] & 0x0fu) == 0u;
            if (validRawGroup) {
                out.rawGroupCiphertext = true;
            } else {
                out.cipherRejected = true;
            }
        }
    } else {
        out.cipherRejected = true;
    }

    if (out.padLen && (out.macHdrLen == 0 ||
                       uint32_t(out.macHdrLen) + uint32_t(out.ccmpIvLen) > out.frameLen)) {
        return false;
    }

    const uint32_t mod = desc.rateNFlags & rate_v2::modTypeMask;
    if (mod == rate_v2::modHe || mod == rate_v2::modEht) out.phyMode = PhyMode::He;
    else if (mod == rate_v2::modVht) out.phyMode = PhyMode::Vht;
    else if (mod == rate_v2::modHt) out.phyMode = PhyMode::Ht;
    else out.phyMode = PhyMode::Legacy;

    const uint32_t bwCode = (desc.rateNFlags & rate_v2::chanWidthMask) >> rate_v2::chanWidthPos;
    out.widthMHz = (bwCode <= 3u) ? uint8_t(20u << bwCode) : 20u;
    out.streams = (mod >= rate_v2::modHt && (desc.rateNFlags & rate_v2::nssMskV3)) ? 2u : 1u;

    out.gp2Tick = desc.gp2OnAirRise;
    out.moment = clock.observe(nowUs, desc.gp2OnAirRise, desc.gp2OnAirRise != 0);
    return true;
}

bool TxQueue::init() {
    if (allocated) return false;
    tfdRing = dma.allocate(capacity * sizeof(TfhTfd), 4096);
    bcTbl = dma.allocate(bcTblBytes, 4096);
    if (!tfdRing || !bcTbl) {
        dma.free(bcTbl);
        dma.free(tfdRing);
        return false;
    }
    __builtin_memset(tfdRing.cpu, 0, capacity * sizeof(TfhTfd));
    __builtin_memset(bcTbl.cpu, 0, bcTblBytes);
    for (uint32_t i = 0; i < capacity; ++i) {
        buffers[i] = dma.allocate(4096, 4096);
        if (!buffers[i]) {
            reset();
            return false;
        }
        slots[i] = {};
    }
    writePtr = 0;
    readPtr = 0;
    pendingCount = 0;
    allocated = true;
    active = false;
    return true;
}

void TxQueue::activate(uint32_t fwQueueId, uint32_t initialWritePtr) {
    if (!allocated || !fwQueueId) return;
    queueId = fwQueueId;
    writePtr = initialWritePtr & ptrMask;
    readPtr = writePtr;
    pendingCount = 0;
    for (auto &s : slots) s = {};
    __builtin_memset(bcTbl.cpu, 0, bcTblBytes);
    active = true;
}

void TxQueue::deactivate() {
    active = false;
    queueId = 0;
    writePtr = 0;
    readPtr = 0;
    pendingCount = 0;
    for (auto &s : slots) s = {};
}

void TxQueue::reset() {
    for (uint32_t i = 0; i < capacity; ++i) {
        dma.free(buffers[i]);
        slots[i] = {};
    }
    dma.free(bcTbl);
    dma.free(tfdRing);
    queueId = 0;
    writePtr = 0;
    readPtr = 0;
    pendingCount = 0;
    allocated = false;
    active = false;
}

Offer TxQueue::submit(Pci &pci, Ticket ticket, const uint8_t *frame, uint16_t frameLen,
                      uint32_t rateNFlags, uint16_t flags, uint32_t gp2Timestamp) {
    if (!allocated || !active || !queueId) return Offer::Fault;
    if (!frame || frameLen < 10u || !ticket.owner) return Offer::Drop;
    const uint16_t hdrLen = dot11HeaderLen(frame, frameLen);
    if (!hdrLen || (hdrLen & 1u) != 0u) return Offer::Drop;
    const uint32_t pad = (hdrLen % 4u) ? 2u : 0u;
    if (uint32_t(frameLen) + pad > maxFrameBytes) return Offer::Drop;
    const uint32_t slot = writePtr & (capacity - 1u);
    // Keep at least 1 ring slot unused so writePtr == readPtr uniquely indicates empty.
    if (pendingCount >= capacity - 1u || slots[slot].active) return Offer::Busy;

    // Verified against Linux pcie/tx-gen2.c:766: TX_CMD header sequence encodes ring slot index.
    const uint16_t seq = uint16_t(((queueId & 0x1fu) << 8) | (slot & 0xffu));

    // Verified against Linux fw/api/tx.h + mld/tx.c + pcie/tx-gen2.c:
    // offload_assist encodes MAC header length in 16-bit words and inserts a 2-byte dword-alignment
    // pad after 26/30-byte headers while TxCmdV12::len holds the unpadded 802.11 frame length.
    CmdHeader hdr{data_cmd::txCmd, cmdGroupLegacy, seq};
    TxCmdV12 cmd{};
    cmd.len = frameLen;
    cmd.flags = flags;
    cmd.offloadAssist = (uint32_t(hdrLen / 2u) << tx_offload::mhSizeShift) |
                        (pad ? tx_offload::padBit : 0u);
    cmd.rateNFlags = rateNFlags;
    cmd.driverTimestamp = gp2Timestamp;

    uint8_t *buf = buffers[slot].cpu;
    uint8_t *staging = buf + firstTbAlign;
    __builtin_memcpy(staging, &hdr, sizeof(hdr));
    __builtin_memcpy(staging + sizeof(hdr), &cmd, sizeof(cmd));
    uint8_t *dst = staging + sizeof(hdr) + sizeof(cmd);
    __builtin_memcpy(dst, frame, hdrLen);
    if (pad) {
        dst[hdrLen] = 0;
        dst[hdrLen + 1] = 0;
    }
    if (frameLen > hdrLen) {
        __builtin_memcpy(dst + hdrLen + pad, frame + hdrLen, frameLen - hdrLen);
    }

    // Verified against Linux pcie/internal.h:264-273 & pcie/tx-gen2.c:403-435:
    // TB0 holds the first 20 B (IWL_FIRST_TB_SIZE) in its own 64-byte aligned buffer for FH
    // writeback; remaining bytes go into TB1.
    const uint32_t totalLen = uint32_t(sizeof(hdr) + sizeof(cmd)) + frameLen + pad;
    __builtin_memcpy(buf, staging, firstTbSize);
    TfhTfd tfd{};
    tfd.numTbs = 2;
    tfd.tbs[0].len = firstTbSize;
    tfd.tbs[0].addr = buffers[slot].io;
    tfd.tbs[1].len = uint16_t(totalLen - firstTbSize);
    tfd.tbs[1].addr = buffers[slot].io + firstTbAlign + firstTbSize;
    __builtin_memcpy(tfdRing.cpu + slot * sizeof(TfhTfd), &tfd, sizeof(tfd));

    // Verified against Linux pcie/tx-gen2.c:572-593 (iwl_pcie_gen2_update_byte_tbl):
    // For AX210+/BZ with num_tbs == 2 (2 + 2*10 = 22 bytes <= 64 B -> num_fetch_chunks == 0):
    // bc_ent = le16(cmd_len & 0x3fff).
    const uint16_t bcEntry = uint16_t(frameLen & 0x3fffu);
    __builtin_memcpy(bcTbl.cpu + slot * sizeof(uint16_t), &bcEntry, sizeof(bcEntry));

    const uint32_t nextWrite = (writePtr + 1u) & ptrMask;
    if (!pci.write32(csr::hbusTargWrptr, csr::hbusWrptrTx(queueId, nextWrite))) {
        return Offer::Fault;
    }

    slots[slot] = {ticket, true, (frame[4] & 1u) != 0};
    writePtr = nextWrite;
    ++pendingCount;
    return Offer::Queued;
}

uint32_t TxQueue::complete(const RxMessage &msg, void (*cb)(void *, Ticket, TxResult), void *ctx) {
    // Verified against Linux mld/tx.c:1271-1340 & mld/notif.c:406 (TX_RSP_API_S_VER_9):
    // Payload is sizeof(TxRespV9) (44 B) + trailing uint32_t ssn (4 B) = 48 B total, with
    // frame_count == 1. Reclaim [readPtr .. ssn) in 16-bit pointer space; do NOT rely on
    // rsp.status.sequence (real BE200 firmware does not echo ((qid<<8)|slot) there).
    if (!allocated || !active || msg.groupId != cmdGroupLegacy ||
        msg.cmd != data_cmd::txCmd || !msg.payload ||
        msg.payloadLen != sizeof(TxRespV9) + sizeof(uint32_t)) {
        return 0u;
    }
    TxRespV9 rsp{};
    uint32_t ssnWord = 0;
    __builtin_memcpy(&rsp, msg.payload, sizeof(rsp));
    __builtin_memcpy(&ssnWord, msg.payload + sizeof(rsp), sizeof(ssnWord));
    if (rsp.txQueue != queueId || rsp.frameCount != 1u) return 0u;

    const uint32_t target = ssnWord & ptrMask;
    const uint32_t distTotal = (writePtr - readPtr) & ptrMask;
    const uint32_t distTarget = (target - readPtr) & ptrMask;
    if (distTotal >= capacity || distTarget == 0u || distTarget > distTotal) return 0u;

    const uint16_t st = rsp.status.status & tx_status::mask;
    const bool ok = (st == tx_status::success || st == tx_status::directDone);

    uint32_t reclaimed = 0u;
    while (readPtr != target) {
        const uint32_t slot = readPtr & (capacity - 1u);
        readPtr = (readPtr + 1u) & ptrMask;
        if (!slots[slot].active) continue;
        const Ticket tkt = slots[slot].ticket;
        const bool mcast = slots[slot].multicast;
        slots[slot] = {};
        --pendingCount;
        ++reclaimed;
        if (cb) {
            // Matching Linux mld/tx.c:1337: any earlier slots reclaimed ahead of this response were
            // already transmitted; the final slot at (target - 1) carries this response's status.
            const bool slotOk = (readPtr != target) ? true : ok;
            const TxResult res = slotOk ? (mcast ? TxResult::Sent : TxResult::Confirmed)
                                        : TxResult::Failed;
            cb(ctx, tkt, res);
        }
    }
    return reclaimed;
}

uint32_t TxQueue::reclaimUpTo(uint32_t nextReadPtr, TxResult defaultResult,
                              void (*cb)(void *, Ticket, TxResult), void *ctx) {
    if (!allocated || !active) return 0u;
    const uint32_t target = nextReadPtr & ptrMask;
    const uint32_t distTotal = (writePtr - readPtr) & ptrMask;
    const uint32_t distTarget = (target - readPtr) & ptrMask;
    if (distTotal >= capacity || distTarget > distTotal) return 0u;

    uint32_t reclaimed = 0u;
    while (readPtr != target) {
        const uint32_t slot = readPtr & (capacity - 1u);
        readPtr = (readPtr + 1u) & ptrMask;
        if (!slots[slot].active) continue;
        const Ticket tkt = slots[slot].ticket;
        const bool mcast = slots[slot].multicast;
        slots[slot] = {};
        --pendingCount;
        ++reclaimed;
        if (cb) {
            const TxResult res = (defaultResult == TxResult::Confirmed && mcast)
                ? TxResult::Sent
                : defaultResult;
            cb(ctx, tkt, res);
        }
    }
    return reclaimed;
}

uint32_t TxQueue::reclaimAll(TxResult result, void (*cb)(void *, Ticket, TxResult), void *ctx) {
    return reclaimUpTo(writePtr, result, cb, ctx);
}

} // namespace wa::intel::bz

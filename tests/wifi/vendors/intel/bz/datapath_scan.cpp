// Independent simulator tests for BE200 c110 UMAC scan (v18), Gen3 TFH TX_CMD (v12),
// TX_RSP (v9), RX_MPDU_DESC (v3/v10) with GP2 clock calibration, and negative guards.
#include "vendors/intel/bz/datapath.hpp"
#include "vendors/intel/bz/scan.hpp"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

using namespace wa::intel::bz;

namespace {

class SimDma final : public DmaAllocator {
    struct Slot { uint8_t *buf; uint64_t io; uint32_t size; bool live; };
    std::vector<Slot> slots;
    uint64_t nextIo = 0x60000000ULL;

public:
    ~SimDma() { for (auto &s : slots) ::free(s.buf); }
    DmaBlock allocate(uint32_t bytes, uint32_t align) override {
        if (!bytes) return {};
        const uint32_t a = align < 4096 ? 4096 : align;
        const uint64_t io = (nextIo + a - 1) & ~uint64_t(a - 1);
        auto *buf = static_cast<uint8_t *>(calloc(1, bytes));
        assert(buf != nullptr);
        nextIo = io + bytes + 4096;
        slots.push_back({buf, io, bytes, true});
        return {buf, io, bytes};
    }
    void free(DmaBlock &block) override {
        if (!block) return;
        for (auto &s : slots) {
            if (s.io == block.io && s.buf == block.cpu) {
                assert(s.live);
                s.live = false;
                block = {};
                return;
            }
        }
        assert(false);
    }
    unsigned liveCount() const {
        unsigned n = 0;
        for (const auto &s : slots) if (s.live) ++n;
        return n;
    }
    const uint8_t *lookup(uint64_t io, uint32_t minSize) const {
        for (const auto &s : slots) {
            if (s.live && io >= s.io && io - s.io <= s.size && minSize <= s.size - (io - s.io)) {
                return s.buf + (io - s.io);
            }
        }
        return nullptr;
    }
};

struct CapturedQueueWrite {
    uint32_t queueId;
    uint32_t writePtr;
    uint16_t bcEntry;
    std::vector<uint8_t> bytes;
};

class SimDataPci final : public wa::Pci {
    SimDma &dma;
    uint64_t rings[64]{};
    uint64_t bcTbls[64]{};
    uint32_t caps[64]{};
    uint32_t lastPtr[64]{};

public:
    std::vector<CapturedQueueWrite> writes;
    explicit SimDataPci(SimDma &d) : dma(d) {}
    void attachQueue(uint32_t qid, uint64_t addr, uint32_t cap, uint64_t bcAddr = 0, uint32_t initPtr = 0) {
        assert(qid < 64);
        rings[qid] = addr;
        bcTbls[qid] = bcAddr;
        caps[qid] = cap;
        lastPtr[qid] = initPtr & 0xffffu;
    }

    bool open() override { return true; }
    bool close() override { return true; }
    uint32_t identity() override { return pci_id::be200Combined; }
    bool active() override { return true; }
    bool powered() override { return true; }
    uint16_t command() override { return 2; }
    void memory(bool) override {}
    uint64_t mapBar0() override { return 0x4000; }
    void unmap() override {}
    void sleepMs(unsigned) override {}
    int messageInterrupt() override { return 0; }
    bool checkDma32() override { return true; }
    bool read32(uint32_t, uint32_t &v) override { v = 0; return true; }

    bool write32(uint32_t offset, uint32_t value) override {
        if (offset == csr::hbusTargWrptr) {
            const uint32_t qid = value >> csr::hbusWrptrQueueShift;
            const uint32_t nextWrite = value & 0xffffu;
            assert(qid < 64 && rings[qid] != 0);
            while (lastPtr[qid] != nextWrite) {
                const uint32_t slot = lastPtr[qid] & (caps[qid] - 1u);
                const auto *tfdRing = dma.lookup(rings[qid], caps[qid] * sizeof(TfhTfd));
                assert(tfdRing != nullptr);
                TfhTfd tfd{};
                memcpy(&tfd, tfdRing + slot * sizeof(TfhTfd), sizeof(tfd));
                assert(tfd.numTbs >= 1 && tfd.numTbs <= 2);
                assert(tfd.tbs[0].len >= 4 && tfd.tbs[0].len <= 20u);
                std::vector<uint8_t> combined;
                for (uint16_t tb = 0; tb < tfd.numTbs; ++tb) {
                    const uint8_t *seg = dma.lookup(tfd.tbs[tb].addr, tfd.tbs[tb].len);
                    assert(seg != nullptr);
                    combined.insert(combined.end(), seg, seg + tfd.tbs[tb].len);
                }
                if (combined.size() > 20u) {
                    assert(tfd.numTbs == 2 && tfd.tbs[0].len == 20u &&
                           tfd.tbs[1].addr >= tfd.tbs[0].addr + 64u);
                } else {
                    assert(tfd.numTbs == 1);
                }
                uint16_t bc = 0;
                if (bcTbls[qid]) {
                    const auto *bcMem = dma.lookup(bcTbls[qid], TxQueue::bcTblBytes);
                    assert(bcMem != nullptr);
                    memcpy(&bc, bcMem + slot * sizeof(uint16_t), sizeof(bc));
                }
                CapturedQueueWrite rec{qid, lastPtr[qid], bc, std::move(combined)};
                writes.push_back(rec);
                lastPtr[qid] = (lastPtr[qid] + 1u) & 0xffffu;
            }
        }
        return true;
    }
};

void testRxMpduAndGp2Clock() {
    Gp2RxClock clk;

    // 1. Valid 5 GHz HE80 2x2 CCMP-decrypted QoS MPDU (26B MAC hdr + 8B CCMP ExtIV + 2B MFLG2_PAD
    //    inserted AFTER hdr+ExtIV per Linux mld/rx.c:2262-2271 + 10B body + 4B FCS in macFlags1).
    uint8_t buf[sizeof(RxMpduDescV3) + 50]{};
    RxMpduDescV3 desc{};
    desc.mpduLen = 50; // 26 + 8 + 2 (pad) + 10 (body) + 4 (FCS)
    desc.macFlags1 = 0x20u; // mic_crc_len = (0x20 >> 3) = 4 bytes FCS
    desc.macFlags2 = rx_status::mflg2Pad;
    desc.macPhyBand = (0u << 6); // 5 GHz (PHY_BAND_5 = 0)
    desc.status = rx_status::crcOk | rx_status::overrunOk | rx_status::srcStaFound |
                  rx_status::keyValid | rx_status::icvOk | rx_status::micOk |
                  rx_status::secCcm | rx_status::decrypted | (3u << 24);
    desc.rateNFlags = rate_v2::modHe | rate_v2::nssMskV3 | (2u << rate_v2::chanWidthPos) | rate_v2::antAb;
    desc.energyA = 55;
    desc.energyB = 49;
    desc.channel = 149;
    desc.gp2OnAirRise = 100000u;
    memcpy(buf, &desc, sizeof(desc));
    uint8_t *mpdu = buf + sizeof(desc);
    mpdu[0] = 0x88; // QoS Data (26-byte MAC header)
    mpdu[1] = 0x42; // FromDS + Protected
    // 8-byte CCMP ExtIV at offset 26: keyId=2, ExtIV=1, PN = 0x001122334455ULL.
    mpdu[26] = 0x55; mpdu[27] = 0x44; mpdu[28] = 0x00; mpdu[29] = uint8_t((2u << 6) | 0x20u);
    mpdu[30] = 0x33; mpdu[31] = 0x22; mpdu[32] = 0x11; mpdu[33] = 0x00;
    // 2-byte DWORD pad at offset 34..35; 10-byte body at 36..45; 4-byte FCS at 46..49.
    mpdu[34] = 0x00; mpdu[35] = 0x00;
    mpdu[45] = 0x5a;
    mpdu[46] = 0xde; mpdu[47] = 0xad; mpdu[48] = 0xbe; mpdu[49] = 0xef;

    DecodedRxMpdu out{};
    // First GP2 sample establishes anchor -> Arrival precision.
    assert(decodeRxMpdu(buf, sizeof(buf), 5000000ULL, clk, out));
    assert(out.frame == mpdu && out.padLen == 2u);
    assert(out.frameLen == 44 && out.macHdrLen == 26 && out.ccmpIvLen == 8);
    assert(out.frame[0] == 0x88 && out.frame[26 + 8 + 2 + 9] == 0x5a);
    assert(out.band == 5 && out.channel == 149 && out.signalDbm == -49);
    assert(out.staId == 3 && out.ccmpDecrypted && !out.cipherRejected);
    assert(out.ccmpKeyId == 2 && out.ccmpPn == 0x001122334455ULL);
    assert(out.phyMode == wa::PhyMode::He && out.widthMHz == 80 && out.streams == 2);
    assert(out.moment.source == wa::RxMoment::Arrival && out.moment.us == 5000000ULL);

    // 1z. Rate v3 NSS bit is BIT(5) (0x20), NOT v2 BIT(4) (0x10, which is MCS bit 4 on c110)!
    {
        desc.rateNFlags = rate_v2::modHe | 0x10u | (2u << rate_v2::chanWidthPos) | rate_v2::antAb;
        memcpy(buf, &desc, sizeof(desc));
        DecodedRxMpdu v3Check{};
        assert(decodeRxMpdu(buf, sizeof(buf), 5000100ULL, clk, v3Check));
        assert(v3Check.streams == 1 && "Rate v3 BIT(4) must not be misread as 2x2 NSS");
        desc.rateNFlags = rate_v2::modHe | rate_v2::nssMskV3 | (2u << rate_v2::chanWidthPos) | rate_v2::antAb;
        memcpy(buf, &desc, sizeof(desc));
    }

    // 1a. Management Beacon with 4-byte trailing FCS (BE200 RADA disabled on mgmt, mld/rx.c:2229-2246).
    {
        uint8_t bcnBuf[sizeof(RxMpduDescV3) + 64]{};
        RxMpduDescV3 bdesc{};
        bdesc.mpduLen = 64; // 60-byte beacon + 4-byte FCS
        bdesc.macFlags1 = 0x20u; // 4-byte FCS
        bdesc.macPhyBand = (1u << 6); // 2.4 GHz
        bdesc.status = rx_status::crcOk | rx_status::overrunOk;
        bdesc.energyA = 42;
        bdesc.channel = 6;
        memcpy(bcnBuf, &bdesc, sizeof(bdesc));
        bcnBuf[sizeof(bdesc)] = 0x80; // Beacon
        DecodedRxMpdu bout{};
        assert(decodeRxMpdu(bcnBuf, sizeof(bcnBuf), 5000500ULL, clk, bout));
        assert(bout.frame == bcnBuf + sizeof(bdesc) && bout.padLen == 0u);
        assert(bout.frameLen == 60u && bout.macHdrLen == 24u && bout.band == 2 && bout.channel == 6);
    }

    // Second GP2 sample 1000 us later on air, dequeued 1200 us later -> Mapped time = 5001000 us!
    desc.gp2OnAirRise = 101000u;
    memcpy(buf, &desc, sizeof(desc));
    assert(decodeRxMpdu(buf, sizeof(buf), 5001200ULL, clk, out));
    assert(out.moment.source == wa::RxMoment::Mapped && out.moment.us == 5001000ULL);

    // 1b. Malformed CCMP ExtIV (ExtIV bit cleared) must be rejected.
    mpdu[29] = uint8_t(2u << 6);
    assert(decodeRxMpdu(buf, sizeof(buf), 5001500ULL, clk, out));
    assert(!out.ccmpDecrypted && out.cipherRejected);
    mpdu[29] = uint8_t((2u << 6) | 0x20u);

    // 2. Replay error must mark cipherRejected and NOT ccmpDecrypted.
    desc.status |= rx_status::replayError;
    memcpy(buf, &desc, sizeof(desc));
    assert(decodeRxMpdu(buf, sizeof(buf), 5002000ULL, clk, out));
    assert(!out.ccmpDecrypted && out.cipherRejected);

    // 3. Bad CRC must fail decode cleanly.
    desc.status &= ~rx_status::crcOk;
    memcpy(buf, &desc, sizeof(desc));
    assert(!decodeRxMpdu(buf, sizeof(buf), 5003000ULL, clk, out));

    // 4. Truncated buffer (mpduLen exceeds available bytes) must fail.
    desc.status |= rx_status::crcOk;
    desc.mpduLen = 51;
    memcpy(buf, &desc, sizeof(desc));
    assert(!decodeRxMpdu(buf, sizeof(buf), 5004000ULL, clk, out));
}

void testTxQueueGen3() {
    SimDma dma;
    SimDataPci pci(dma);
    TxQueue txq(dma);
    assert(txq.init());
    assert(txq.bcTblDma() != 0 && !txq.isActive());

    uint8_t frame[36]{};
    frame[0] = 0x88; // QoS Data (26-byte MAC header -> 2-byte dword alignment pad)
    frame[4] = 0xaa; // Unicast receiver
    frame[26] = 0xde; frame[35] = 0xad;
    wa::Ticket tkt{42, 7, wa::Kind::Network};
    const uint32_t rate = rate_v2::modOfdm | rate_v2::antAb;

    // Must refuse TX before firmware assigns dynamic TVQM queue ID via SCD_QUEUE_CONFIG_CMD.
    assert(txq.submit(pci, tkt, frame, sizeof(frame), rate, tx_flags::cmdRate, 999111u) == wa::Offer::Fault);

    // Activate with TVQM qid=35 (>= 32!) and non-zero initialWritePtr=5.
    constexpr uint32_t fwQid = 35u;
    constexpr uint32_t initPtr = 5u;
    txq.activate(fwQid, initPtr);
    assert(txq.isActive() && txq.id() == fwQid);
    pci.attachQueue(fwQid, txq.dmaAddr(), TxQueue::capacity, txq.bcTblDma(), initPtr);

    assert(txq.submit(pci, tkt, frame, sizeof(frame), rate, tx_flags::cmdRate, 999111u) == wa::Offer::Queued);
    assert(txq.pending() == 1 && !txq.empty());
    assert(pci.writes.size() == 1 && pci.writes[0].queueId == fwQid && pci.writes[0].writePtr == initPtr);
    assert(pci.writes[0].bcEntry == sizeof(frame));

    const auto &raw = pci.writes[0].bytes;
    assert(raw.size() == sizeof(CmdHeader) + sizeof(TxCmdV12) + sizeof(frame) + 2u);
    CmdHeader hdr{};
    TxCmdV12 cmd{};
    memcpy(&hdr, raw.data(), sizeof(hdr));
    memcpy(&cmd, raw.data() + sizeof(hdr), sizeof(cmd));
    assert(hdr.cmd == data_cmd::txCmd && hdr.groupId == cmdGroupLegacy);
    assert(hdr.sequence == uint16_t(((fwQid & 0x1fu) << 8) | initPtr));
    assert(cmd.len == sizeof(frame) && cmd.flags == tx_flags::cmdRate);
    assert(cmd.offloadAssist == ((13u << tx_offload::mhSizeShift) | tx_offload::padBit));
    assert(cmd.rateNFlags == rate && cmd.driverTimestamp == 999111u);
    const uint8_t *txBody = raw.data() + sizeof(hdr) + sizeof(cmd);
    assert(memcmp(txBody, frame, 26) == 0);
    assert(txBody[26] == 0 && txBody[27] == 0);
    assert(memcmp(txBody + 28, frame + 26, sizeof(frame) - 26) == 0);

    // Deliver BE200 TX_RSP v9 (48 B = TxRespV9 + trailing uint32_t ssn, per Linux mld/tx.c:1279-1315).
    // Real BE200 firmware does NOT populate rsp.status.sequence with ((qid<<8)|slot)!
    struct __attribute__((packed)) WireTxRespV9 {
        TxRespV9 body;
        uint32_t ssn;
    };
    static_assert(sizeof(WireTxRespV9) == 48);

    struct Rec { std::vector<std::pair<uint32_t, wa::TxResult>> items; } rec;
    auto cb = [](void *ctx, wa::Ticket t, wa::TxResult r) {
        static_cast<Rec *>(ctx)->items.push_back({t.serial, r});
    };

    WireTxRespV9 wire{};
    wire.body.frameCount = 1;
    wire.body.txQueue = uint16_t(fwQid);
    wire.body.status.status = tx_status::success;
    wire.body.status.sequence = 0; // Real BE200 silicon does not echo queue/slot here!
    wire.ssn = initPtr + 1u;
    RxMessage msg{cmdGroupLegacy, data_cmd::txCmd, 0, hdr.sequence, false, false,
                  reinterpret_cast<const uint8_t *>(&wire), sizeof(wire)};
    assert(txq.complete(msg, cb, &rec) == 1u);
    assert(rec.items.size() == 1 && rec.items[0].first == 7 && rec.items[0].second == wa::TxResult::Confirmed);
    assert(txq.empty());

    // Duplicate completion (ssn == readPtr) must reclaim 0.
    rec.items.clear();
    assert(txq.complete(msg, cb, &rec) == 0u && rec.items.empty());

    // Failure status maps to TxResult::Failed even when firmware sets SEQ_RX_FRAME (notification=true)!
    wa::Ticket tkt2{42, 8, wa::Kind::Auth};
    assert(txq.submit(pci, tkt2, frame, sizeof(frame), rate, tx_flags::cmdRate) == wa::Offer::Queued);
    assert(pci.writes[1].writePtr == initPtr + 1u && pci.writes[1].bcEntry == sizeof(frame));
    CmdHeader hdr2{};
    memcpy(&hdr2, pci.writes[1].bytes.data(), sizeof(hdr2));
    wire.body.status.status = 0x86; // TX_STATUS_FAIL_LONG_LIMIT
    wire.body.status.sequence = 0;
    wire.ssn = initPtr + 2u;
    msg.sequence = uint16_t(hdr2.sequence | seqRxNotificationBit);
    msg.notification = true;
    assert(txq.complete(msg, cb, &rec) == 1u);
    assert(rec.items.size() == 1 && rec.items[0].first == 8 && rec.items[0].second == wa::TxResult::Failed);

    // Verify 16-bit write_ptr progression past capacity=256 (254 -> 255 -> 256 -> 257, NOT 0!)
    // AND across 16-bit wrap (65534 -> 65535 -> 0 -> 1) per Linux cfg/bz.c:23 (max_tfd_queue_size=65536).
    {
        txq.deactivate();
        txq.activate(fwQid, 254u);
        pci.writes.clear();
        pci.attachQueue(fwQid, txq.dmaAddr(), TxQueue::capacity, txq.bcTblDma(), 254u);
        uint8_t mcastFrame[36]{};
        mcastFrame[0] = 0x88;
        mcastFrame[4] = 0xff; // Multicast receiver
        assert(txq.submit(pci, {42, 100, wa::Kind::Network}, frame, sizeof(frame), 0, 0) == wa::Offer::Queued);
        assert(txq.submit(pci, {42, 101, wa::Kind::Network}, mcastFrame, sizeof(mcastFrame), 0, 0) == wa::Offer::Queued);
        assert(txq.submit(pci, {42, 102, wa::Kind::Network}, frame, sizeof(frame), 0, 0) == wa::Offer::Queued);
        assert(txq.submit(pci, {42, 103, wa::Kind::Network}, frame, sizeof(frame), 0, 0) == wa::Offer::Queued);
        assert(txq.pending() == 4);
        assert(pci.writes.size() == 4 && pci.writes[2].writePtr == 256u && pci.writes[3].writePtr == 257u);
        assert(txq.writeIndex() == 258u);

        rec.items.clear();
        // Out-of-range nextReadPtr (260 is ahead of writePtr 258) MUST reclaim 0.
        assert(txq.reclaimUpTo(260u, wa::TxResult::Confirmed, cb, &rec) == 0 && txq.pending() == 4);
        // Reclaim ptrs 254, 255, 256 (up to nextReadPtr=257) with Confirmed (mcast maps to Sent).
        assert(txq.reclaimUpTo(257u, wa::TxResult::Confirmed, cb, &rec) == 3 && txq.pending() == 1);
        assert(rec.items.size() == 3);
        assert(rec.items[0].first == 100 && rec.items[0].second == wa::TxResult::Confirmed);
        assert(rec.items[1].first == 101 && rec.items[1].second == wa::TxResult::Sent);
        assert(rec.items[2].first == 102 && rec.items[2].second == wa::TxResult::Confirmed);

        // Flush remaining ptr 257 via reclaimAll(Failed).
        rec.items.clear();
        assert(txq.reclaimAll(wa::TxResult::Failed, cb, &rec) == 1 && txq.empty());
        assert(rec.items.size() == 1 && rec.items[0].first == 103 && rec.items[0].second == wa::TxResult::Failed);

        // 16-bit counter wraparound across 65534 -> 65535 -> 0 -> 1 via TX_RESP ssn=1.
        txq.deactivate();
        txq.activate(fwQid, 65534u);
        pci.writes.clear();
        pci.attachQueue(fwQid, txq.dmaAddr(), TxQueue::capacity, txq.bcTblDma(), 65534u);
        assert(txq.submit(pci, {42, 200, wa::Kind::Network}, frame, sizeof(frame), 0, 0) == wa::Offer::Queued);
        assert(txq.submit(pci, {42, 201, wa::Kind::Network}, frame, sizeof(frame), 0, 0) == wa::Offer::Queued);
        assert(txq.submit(pci, {42, 202, wa::Kind::Network}, frame, sizeof(frame), 0, 0) == wa::Offer::Queued);
        assert(txq.writeIndex() == 1u);
        assert(pci.writes[0].writePtr == 65534u && pci.writes[1].writePtr == 65535u && pci.writes[2].writePtr == 0u);
        rec.items.clear();
        wire.body.status.status = tx_status::success;
        wire.ssn = 1u;
        assert(txq.complete(msg, cb, &rec) == 3u && txq.empty());
        assert(rec.items.size() == 3 && rec.items[0].first == 200 && rec.items[2].first == 202);
    }

    txq.deactivate();
    assert(!txq.isActive());
    assert(txq.submit(pci, tkt2, frame, sizeof(frame), rate, tx_flags::cmdRate) == wa::Offer::Fault);

    txq.reset();
    assert(dma.liveCount() == 0);
}

void testUmacScannerV18() {
    SimDma dma;
    SimDataPci pci(dma);
    CommandRing ring(dma, 0);
    assert(ring.init());
    pci.attachQueue(0, ring.dmaAddr(), CommandRing::capacity);

    wa::Region region{};
    region.count = 3;
    region.rules[0] = {1, 40, true, false, false};
    region.rules[1] = {36, 40, true, false, false};
    region.rules[2] = {52, 40, true, false, true}; // DFS -> passive

    wa::ScanPlan plan{};
    plan.method = wa::ScanMethod::Active;
    plan.specified = 1;
    plan.channels[1] = 2;
    plan.channels[36] = 2;
    plan.channels[52] = 1;
    plan.count = 1;
    plan.targets[0][0] = 6;
    memcpy(plan.targets[0] + 1, "TestAP", 6);

    const wa::MacAddress mac{{0x02, 0xbe, 0x20, 0x00, 0x00, 0x09}};
    UmacScanner scanner(pci, ring);
    uint16_t seq = 0;
    assert(scanner.start(77, plan, region, mac, seq) == wa::Submission::Accepted);
    assert(scanner.isRunning() && scanner.owner() == 77);
    assert(ring.acknowledge(seq));
    assert(pci.writes.size() == 1);

    const auto &raw = pci.writes[0].bytes;
    CmdHeaderWide wh{};
    memcpy(&wh, raw.data(), sizeof(wh));
    assert(wh.groupId == scan_cmd::grpLong && wh.cmd == scan_cmd::scanReqUmac &&
           wh.version == mld_cmd::wireVersion && wh.length == sizeof(ScanReqUmacV18));

    ScanReqUmacV18 req{};
    memcpy(&req, raw.data() + sizeof(wh), sizeof(req));
    assert(req.uid == 0u && req.uid == scanner.uid());
    assert(req.oocPriority == 6u && req.scanParams.generalParams.scanPriority == 6u);
    assert(req.scanParams.channelParams.flags == (1u << 5)); // IWL_SCAN_CHANNEL_FLAG_ENABLE_CHAN_ORDER
    assert(req.scanParams.probeParams.preq.macHeader.offset == 0 &&
           req.scanParams.probeParams.preq.macHeader.len == 26u &&
           req.scanParams.probeParams.preq.buf[24] == 0u &&
           req.scanParams.probeParams.preq.buf[25] == 0u);
    assert((req.scanParams.generalParams.flags & scan_flags_v2::passAll) != 0);
    assert(req.scanParams.channelParams.count == 3);
    assert(req.scanParams.channelParams.channelConfig[0].channelNum == 1);
    assert((req.scanParams.channelParams.channelConfig[0].flags >> chanCfgFlagsBandPos) == phy_band::ghz24);
    assert(req.scanParams.channelParams.channelConfig[1].channelNum == 36);
    assert((req.scanParams.channelParams.channelConfig[1].flags >> chanCfgFlagsBandPos) == phy_band::ghz5);
    assert(req.scanParams.probeParams.directScan[0].len == 6);
    assert(memcmp(req.scanParams.probeParams.directScan[0].ssid, "TestAP", 6) == 0);

    // Concurrent scan must be refused.
    assert(scanner.start(78, plan, region, mac, seq) == wa::Submission::Refused);

    // Cancel sends SCAN_ABORT_UMAC v1 with matching uid.
    uint16_t abortSeq = 0;
    assert(scanner.cancel(abortSeq));
    assert(ring.acknowledge(abortSeq));
    assert(pci.writes.size() == 2);
    CmdHeaderWide awh{};
    memcpy(&awh, pci.writes[1].bytes.data(), sizeof(awh));
    assert(awh.groupId == scan_cmd::grpLong && awh.cmd == scan_cmd::scanAbortUmac &&
           awh.version == mld_cmd::wireVersion && awh.length == sizeof(ScanAbortUmac));
    ScanAbortUmac ab{};
    memcpy(&ab, pci.writes[1].bytes.data() + sizeof(awh), sizeof(ab));
    assert(ab.uid == scanner.uid());

    // Stale/wrong-UID SCAN_COMPLETE_UMAC must be ignored while scan remains running.
    ScanCompleteUmac wrongComp{};
    wrongComp.uid = scanner.uid() + 99u;
    wrongComp.status = 0;
    RxMessage wrongMsg{scan_cmd::grpLegacy, scan_cmd::scanCompleteUmac, 0, seqRxNotificationBit, true, false,
                       reinterpret_cast<const uint8_t *>(&wrongComp), sizeof(wrongComp)};
    uint64_t doneOwner = 0;
    bool wasAborted = false;
    assert(!scanner.completeNotification(wrongMsg, doneOwner, wasAborted));
    assert(scanner.isRunning());

    // Verify verified opcodes match Linux fw/api/commands.h!
    assert(data_cmd::rxMpduCmd == 0xc1);
    assert(scan_cmd::scanCompleteUmac == 0x0f);

    // Deliver matching SCAN_COMPLETE_UMAC notification (status=2 -> IWL_SCAN_OFFLOAD_ABORTED).
    ScanCompleteUmac comp{};
    comp.uid = scanner.uid();
    comp.status = 2; // IWL_SCAN_OFFLOAD_ABORTED (fw/api/scan.h:185)
    RxMessage compMsg{scan_cmd::grpLegacy, scan_cmd::scanCompleteUmac, 0, seqRxNotificationBit, true, false,
                      reinterpret_cast<const uint8_t *>(&comp), sizeof(comp)};
    assert(scanner.completeNotification(compMsg, doneOwner, wasAborted));
    assert(doneOwner == 77 && wasAborted && !scanner.isRunning());

    // Repeated scans must keep uid < IWL_MAX_UMAC_SCANS (4) and treat status=1 (COMPLETED) as !aborted.
    for (unsigned round = 0; round < 6; ++round) {
        assert(scanner.start(100 + round, plan, region, mac, seq) == wa::Submission::Accepted);
        assert(scanner.uid() < 4u && scanner.uid() == 0u);
        assert(ring.acknowledge(seq));
        ScanCompleteUmac rc{};
        rc.uid = scanner.uid();
        rc.status = 1; // IWL_SCAN_OFFLOAD_COMPLETED (fw/api/scan.h:184)
        RxMessage rmsg{scan_cmd::grpLegacy, scan_cmd::scanCompleteUmac, 0, seqRxNotificationBit, true, false,
                       reinterpret_cast<const uint8_t *>(&rc), sizeof(rc)};
        assert(scanner.completeNotification(rmsg, doneOwner, wasAborted));
        assert(doneOwner == 100 + round && !wasAborted);
    }

    ring.reset();
    assert(dma.liveCount() == 0);
}

} // namespace

int main() {
    testRxMpduAndGp2Clock();
    testTxQueueGen3();
    testUmacScannerV18();
    printf("BE200 c110 RX MPDU + GP2 Clock + Gen3 TX_CMD v12 + UMAC Scan v18 simulation passed\n");
    return 0;
}

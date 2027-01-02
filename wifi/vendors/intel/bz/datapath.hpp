#pragma once

#include "bridge/clock.hpp"
#include "bridge/port.hpp"
#include "bridge/rate.hpp"
#include "bridge/wifi.hpp"
#include "transport.hpp"
#include <stdint.h>

namespace wa::intel::bz {

namespace data_cmd {
constexpr uint8_t txCmd = 0x1c;           // grpLegacy, cmd_ver 12, notif_ver 9
constexpr uint8_t rxMpduCmd = 0xc1;       // grpLegacy RX notification (REPLY_RX_MPDU_CMD)
constexpr uint8_t barFrameRelease = 0xc2; // grpLegacy RX notification (BAR_FRAME_RELEASE)
constexpr uint8_t frameRelease = 0xc3;    // grpLegacy RX notification (FRAME_RELEASE)
constexpr uint8_t baNotifCmd = 0xc5;      // grpLegacy RX notification
} // namespace data_cmd

namespace tx_flags {
constexpr uint16_t cmdRate = 1u << 0;
constexpr uint16_t encryptDis = 1u << 1;
constexpr uint16_t highPri = 1u << 2;
constexpr uint16_t rts = 1u << 3;
constexpr uint16_t cts = 1u << 4;
} // namespace tx_flags

namespace tx_offload {
constexpr uint32_t mhSizeShift = 8u;
constexpr uint32_t padBit = 1u << 13;
} // namespace tx_offload

namespace tx_status {
constexpr uint16_t mask = 0x00ffu;
constexpr uint16_t success = 0x01u;
constexpr uint16_t directDone = 0x02u;
} // namespace tx_status

namespace rx_status {
constexpr uint32_t crcOk = 1u << 0;
constexpr uint32_t overrunOk = 1u << 1;
constexpr uint32_t srcStaFound = 1u << 2;
constexpr uint32_t keyValid = 1u << 3;
constexpr uint32_t icvOk = 1u << 5;
constexpr uint32_t micOk = 1u << 6;
constexpr uint32_t replayError = 1u << 7;
constexpr uint32_t secMask = 0x7u << 8;
constexpr uint32_t secNone = 0x0u << 8;
constexpr uint32_t secCcm = 0x2u << 8;
constexpr uint32_t secUnknown = secMask;
constexpr uint32_t decrypted = 1u << 11;
constexpr uint32_t duplicate = 1u << 22;
constexpr uint32_t staIdMask = 0x1f000000u;
constexpr uint8_t mflg1MicCrcLenMask = 0xf0u; // IWL_RX_MPDU_MFLG1_MIC_CRC_LEN_MASK (2-byte words)
constexpr uint8_t mflg2Pad = 0x20u;
constexpr uint8_t mflg2Amsdu = 0x40u;         // IWL_RX_MPDU_MFLG2_AMSDU (fw/api/rx.h:188)
constexpr uint8_t amsduLastSubframe = 0x80u;  // IWL_RX_MPDU_AMSDU_LAST_SUBFRAME (fw/api/rx.h:193)
constexpr uint32_t reorderNssnMask = 0x00000fffu;
constexpr uint32_t reorderSnMask = 0x00fff000u;
constexpr uint32_t reorderSnShift = 12u;
constexpr uint32_t reorderBaidMask = 0x7f000000u;
constexpr uint32_t reorderBaidShift = 24u;
constexpr uint32_t reorderOldSn = 0x80000000u;
constexpr uint8_t reorderInvalidBaid = 0x7fu;
constexpr uint16_t phyInfoAmpdu = 1u << 5;    // IWL_RX_MPDU_PHY_AMPDU (fw/api/rx.h:269)
} // namespace rx_status

namespace rate_v2 {
constexpr uint32_t modTypePos = 8u;
constexpr uint32_t modTypeMask = 0x7u << modTypePos;
constexpr uint32_t modCck = 0u << modTypePos;
constexpr uint32_t modOfdm = 1u << modTypePos;
constexpr uint32_t modHt = 2u << modTypePos;
constexpr uint32_t modVht = 3u << modTypePos;
constexpr uint32_t modHe = 4u << modTypePos;
constexpr uint32_t modEht = 5u << modTypePos;
constexpr uint32_t nssMskV3 = 0x20u; // RATE_MCS_NSS_MSK in v3 rate_n_flags (fw/api/rs.h:642)
constexpr uint32_t chanWidthPos = 11u;
constexpr uint32_t chanWidthMask = 0x7u << chanWidthPos;
constexpr uint32_t antA = 1u << 14;
constexpr uint32_t antB = 1u << 15;
constexpr uint32_t antAb = antA | antB;
constexpr uint32_t heGiLtfPos = 20u;
constexpr uint32_t heGiLtfMask = 0x7u << heGiLtfPos;
constexpr uint32_t sgiMask = 1u << heGiLtfPos;
constexpr uint32_t heTypePos = 23u;
constexpr uint32_t heTypeMask = 0x3u << heTypePos;
constexpr uint32_t he106TMask = 1u << 26;
} // namespace rate_v2

// Packed wire structs matching Linux fw/api/{tx.h,rx.h} for c110 (TX_CMD v12, TX_RSP v9, RX_MPDU v3..v10).
struct __attribute__((packed)) DramSecInfo {
    uint32_t pnLow;
    uint16_t pnHigh;
    uint16_t auxInfo;
};
static_assert(sizeof(DramSecInfo) == 8);

struct __attribute__((packed)) TxCmdV12 {
    uint16_t len;
    uint16_t flags;
    uint32_t offloadAssist;
    DramSecInfo dramInfo;
    uint32_t rateNFlags;
    uint32_t driverTimestamp;
    uint8_t reserved[4];
};
static_assert(sizeof(TxCmdV12) == 28);

struct __attribute__((packed)) AggTxStatus {
    uint16_t status;
    uint16_t sequence;
};
static_assert(sizeof(AggTxStatus) == 4);

struct __attribute__((packed)) TxRespV9 {
    uint8_t frameCount;
    uint8_t btKillCount;
    uint8_t failureRts;
    uint8_t failureFrame;
    uint32_t initialRate;
    uint16_t wirelessMediaTime;
    uint8_t paStatus;
    uint8_t paIntegResA[3];
    uint8_t paIntegResB[3];
    uint8_t paIntegResC[3];
    uint16_t measurementReqId;
    uint8_t reducedTpc;
    uint8_t reserved;
    uint32_t tfdInfo;
    uint16_t seqCtl;
    uint16_t byteCnt;
    uint8_t tlcInfo;
    uint8_t raTid;
    uint16_t frameCtrl;
    uint16_t txQueue;
    uint16_t reserved2;
    AggTxStatus status;
};
static_assert(sizeof(TxRespV9) == 44);

// Verified against Linux fw/api/tx.h (COMPRESSED_BA_TFD_API_S_VER_1 & COMPRESSED_BA_RES_API_S_VER_7).
struct __attribute__((packed)) CompressedBaTfd {
    uint16_t qNum;
    uint16_t tfdIndex;
    uint8_t scdQueue;
    uint8_t tid;
    uint8_t reserved[2];
};
static_assert(sizeof(CompressedBaTfd) == 8);

struct __attribute__((packed)) CompressedBaNotif {
    uint32_t flags;
    uint8_t staId;
    uint8_t reducedTxp;
    uint8_t tlcRateInfo;
    uint8_t retryCnt;
    uint32_t queryByteCnt;
    uint16_t queryFrameCnt;
    uint16_t txed;
    uint16_t done;
    uint8_t rtsRetryCnt;
    uint8_t reserved;
    uint32_t wirelessTime;
    uint32_t txRate;
    uint16_t tfdCnt;
    uint16_t raTidCnt;
};
static_assert(sizeof(CompressedBaNotif) == 32);

// Verified against Linux fw/api/rx.h:870-907 (FRAME_RELEASE & BAR_FRAME_RELEASE notifications).
struct __attribute__((packed)) FrameReleaseNotif {
    uint8_t baid;
    uint8_t reserved;
    uint16_t nssn;
};
static_assert(sizeof(FrameReleaseNotif) == 4);

struct __attribute__((packed)) BarFrameReleaseNotif {
    uint32_t staTid;
    uint32_t baInfo;
};
static_assert(sizeof(BarFrameReleaseNotif) == 8);

struct __attribute__((packed)) RxMpduDescV3 {
    // DW2..DW6 common header (20 B)
    uint16_t mpduLen;
    uint8_t macFlags1;
    uint8_t macFlags2;
    uint8_t amsduInfo;
    uint16_t phyInfo;
    uint8_t macPhyBand;
    uint32_t dw4;
    uint32_t status;
    uint32_t reorderData;
    // DW7..DW17 v3..v10 body (44 B)
    uint32_t filterMatch;
    uint32_t rssHash;
    uint32_t partialHash;
    uint16_t rawXsum;
    uint8_t reservedXsum;
    uint8_t macContext;
    uint32_t rateNFlags;
    uint8_t energyA;
    uint8_t energyB;
    uint8_t channel;
    uint8_t ru;
    uint32_t gp2OnAirRise;
    uint64_t tsfOnAirRise;
    uint32_t phyData5;
    uint32_t reserved;
};
static_assert(sizeof(RxMpduDescV3) == 64);

// Calibrate BE200 32-bit GP2 microsecond RX timestamps to host monotonic time (two-window minimum delay).
class Gp2RxClock {
    struct Anchor {
        uint64_t host = 0;
        uint32_t tick = 0;
        int64_t delay(uint64_t now, uint32_t value) const {
            return int64_t(now - host) - int32_t(value - tick);
        }
    } current{}, previous{};
    uint64_t begin = 0;
    static constexpr uint64_t span = 1000000;

public:
    RxMoment observe(uint64_t now, uint32_t gp2Tick, bool present) {
        const RxMoment fallback{now, RxMoment::Arrival};
        if (!present || !now) return fallback;
        const Anchor sample{now, gp2Tick};
        if (!current.host || now < current.host || now - begin >= 2 * span) {
            begin = now;
            previous = {};
            current = sample;
            return fallback;
        }
        if (now - begin >= span) {
            previous = current;
            begin = now;
            current = sample;
        }
        auto age = current.delay(now, gp2Tick);
        if (age < 0) current = sample;
        if (previous.host && now - previous.host < 2 * span) {
            const auto other = previous.delay(now, gp2Tick);
            if (other > age) age = other;
        }
        if (age > int64_t(span) || age < -int64_t(span) || (age > 0 && uint64_t(age) > now)) {
            begin = now;
            previous = {};
            current = sample;
            return fallback;
        }
        return {age > 0 ? now - uint64_t(age) : now, RxMoment::Mapped};
    }
};

struct DecodedRxMpdu {
    const uint8_t *frame = nullptr;
    uint16_t frameLen = 0;
    uint16_t macHdrLen = 0;
    uint8_t padLen = 0;
    uint8_t ccmpIvLen = 0;
    uint8_t ccmpKeyId = 0;
    uint64_t ccmpPn = 0;
    uint8_t band = 0;        // 2, 5, or 6 GHz
    uint8_t channel = 0;
    int8_t signalDbm = -127;
    uint8_t staId = 0;
    uint8_t reorderBaid = rx_status::reorderInvalidBaid;
    uint16_t reorderSn = 0;
    uint16_t reorderNssn = 0;
    bool ccmpDecrypted = false;
    bool rawGroupCiphertext = false;
    bool cipherRejected = false;
    bool duplicate = false;
    bool reorderOldSn = false;
    bool amsdu = false;
    bool amsduLast = false;
    bool ampdu = false;
    PhyMode phyMode = PhyMode::Legacy;
    uint8_t widthMHz = 20;
    uint8_t streams = 1;
    uint32_t gp2Tick = 0;
    RxMoment moment{};
};

uint16_t dot11HeaderLen(const uint8_t *frame, uint16_t len);

// Decode BZ v3 rate_n_flags (fw/api/rs.h:594-715) into a validated WhateverAir TxRate.
bool decodeTxRate(uint32_t rateNFlags, TxRate &out);

bool decodeRxMpdu(const uint8_t *payload, uint32_t payloadLen, uint64_t nowUs,
                  Gp2RxClock &clock, DecodedRxMpdu &out);

// Gen3 TFH data/management TVQM TX queue (256 slots x 256 B TFD + 8 KiB BZ byte-count table,
// 16-bit HW write/read pointers per Linux cfg/bz.c:23 max_tfd_queue_size = 65536).
class TxQueue {
public:
    static constexpr uint32_t capacity = 256;
    static constexpr uint32_t ptrMask = 0xffffu;
    static constexpr uint32_t bcTblEntries = 4096;
    static constexpr uint32_t bcTblBytes = bcTblEntries * sizeof(uint16_t);
    static constexpr uint32_t maxFrameBytes = 4096 - firstTbAlign - sizeof(CmdHeader) - sizeof(TxCmdV12);

private:
    struct Slot {
        Ticket ticket{};
        bool active = false;
        bool multicast = false;
    };

    DmaAllocator &dma;
    uint32_t queueId = 0;
    DmaBlock tfdRing{};
    DmaBlock bcTbl{};
    DmaBlock buffers[capacity]{};
    Slot slots[capacity]{};
    uint32_t writePtr = 0;
    uint32_t readPtr = 0;
    uint32_t pendingCount = 0;
    bool allocated = false;
    bool active = false;

public:
    explicit TxQueue(DmaAllocator &allocator, uint32_t qid = 0) : dma(allocator), queueId(qid) {}
    TxQueue(const TxQueue &) = delete;
    TxQueue &operator=(const TxQueue &) = delete;

    bool init();
    void activate(uint32_t fwQueueId, uint32_t initialWritePtr);
    void deactivate();
    void reset();
    Offer submit(Pci &pci, Ticket ticket, const uint8_t *frame, uint16_t frameLen,
                 uint32_t rateNFlags, uint16_t flags, uint32_t gp2Timestamp = 0);
    uint32_t complete(const RxMessage &msg, void (*cb)(void *, Ticket, TxResult), void *ctx);
    uint32_t reclaimUpTo(uint32_t nextReadPtr, TxResult defaultResult,
                         void (*cb)(void *, Ticket, TxResult), void *ctx);
    uint32_t reclaimAll(TxResult result, void (*cb)(void *, Ticket, TxResult), void *ctx);

    uint64_t dmaAddr() const { return tfdRing.io; }
    uint64_t bcTblDma() const { return bcTbl.io; }
    uint32_t id() const { return queueId; }
    uint32_t writeIndex() const { return writePtr; }
    bool isActive() const { return active; }
    uint32_t pending() const { return pendingCount; }
    bool empty() const { return pendingCount == 0; }
};

} // namespace wa::intel::bz

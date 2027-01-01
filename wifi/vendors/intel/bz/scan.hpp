#pragma once

#include "bridge/port.hpp"
#include "bridge/region.hpp"
#include "bridge/scan_plan.hpp"
#include "mld.hpp"
#include "transport.hpp"
#include <stdint.h>

namespace wa::intel::bz {

namespace scan_cmd {
constexpr uint8_t grpLong = 0x01;
constexpr uint8_t grpLegacy = 0x00;

constexpr uint8_t scanCfg = 0x0c;          // grpLong, SCAN_CFG_CMD (v5, 12 B)
constexpr uint8_t scanReqUmac = 0x0d;      // grpLong, SCAN_REQ_UMAC (v18, 1948 B)
constexpr uint8_t scanAbortUmac = 0x0e;    // grpLong, SCAN_ABORT_UMAC (8 B)
constexpr uint8_t scanCompleteUmac = 0x0f; // grpLegacy notification (fw/api/commands.h)
} // namespace scan_cmd

struct __attribute__((packed)) ScanConfigV5 {
    uint8_t enableCamMode;
    uint8_t enablePromiscuousMode;
    uint8_t bcastStaId;
    uint8_t reserved;
    uint32_t txChains;
    uint32_t rxChains;
};
static_assert(sizeof(ScanConfigV5) == 12);

namespace scan_flags_v2 {
constexpr uint16_t passAll = 1u << 1;
constexpr uint16_t ntfyIterComplete = 1u << 2;
constexpr uint16_t fragmentedLmac1 = 1u << 3;
constexpr uint16_t useAllRxChains = 1u << 6;
constexpr uint16_t adaptiveDwell = 1u << 7;
constexpr uint16_t multiSsid = 1u << 10;
constexpr uint16_t forcePassive = 1u << 11;
} // namespace scan_flags_v2

namespace scan_chan_flags {
constexpr uint8_t enableChanOrder = 1u << 5; // IWL_SCAN_CHANNEL_FLAG_ENABLE_CHAN_ORDER
} // namespace scan_chan_flags

// Verified against Linux fw/api/scan.h:183-186 (enum iwl_scan_offload_complete_status).
namespace scan_complete_status {
constexpr uint8_t completed = 1u;
constexpr uint8_t aborted = 2u;
} // namespace scan_complete_status

constexpr unsigned scanMaxChansV4 = 68;
constexpr unsigned scanProbeOptionMax = 20;
constexpr unsigned scanShortSsidMax = 8;
constexpr unsigned scanBssidMax = 16;
constexpr unsigned scanProbeBufSize = 512;
constexpr uint32_t chanCfgFlagsBandPos = 30u;

struct __attribute__((packed)) ScanProbeSegment {
    uint16_t offset;
    uint16_t len;
};
static_assert(sizeof(ScanProbeSegment) == 4);

struct __attribute__((packed)) ScanProbeReq {
    ScanProbeSegment macHeader;
    ScanProbeSegment bandData[3];
    ScanProbeSegment commonData;
    uint8_t buf[scanProbeBufSize];
};
static_assert(sizeof(ScanProbeReq) == 532);

struct __attribute__((packed)) ScanSsidIe {
    uint8_t id;
    uint8_t len;
    uint8_t ssid[32];
};
static_assert(sizeof(ScanSsidIe) == 34);

struct __attribute__((packed)) ScanGeneralParamsV11 {
    uint16_t flags;
    uint8_t reserved;
    uint8_t scanStartMacOrLinkId;
    uint8_t activeDwell[2];
    uint8_t adwellDefault2g;
    uint8_t adwellDefault5g;
    uint8_t adwellDefaultSocialChn;
    uint8_t flags2;
    uint16_t adwellMaxBudget;
    uint32_t maxOutOfTime[2];
    uint32_t suspendTime[2];
    uint32_t scanPriority;
    uint8_t passiveDwell[2];
    uint8_t numOfFragments[2];
};
static_assert(sizeof(ScanGeneralParamsV11) == 36);

struct __attribute__((packed)) ScanChannelCfgUmacV5 {
    uint32_t flags;
    uint8_t channelNum;
    uint8_t psd20;
    uint8_t iterCount;
    uint8_t iterInterval;
};
static_assert(sizeof(ScanChannelCfgUmacV5) == 8);

struct __attribute__((packed)) ScanChannelParamsV8 {
    uint8_t flags;
    uint8_t count;
    uint8_t nApsOverride[2];
    ScanChannelCfgUmacV5 channelConfig[scanMaxChansV4];
};
static_assert(sizeof(ScanChannelParamsV8) == 548);

struct __attribute__((packed)) ScanUmacSchedule {
    uint16_t interval;
    uint8_t iterCount;
    uint8_t reserved;
};
static_assert(sizeof(ScanUmacSchedule) == 4);

struct __attribute__((packed)) ScanPeriodicParamsV1 {
    ScanUmacSchedule schedule[2];
    uint16_t delay;
    uint16_t reserved;
};
static_assert(sizeof(ScanPeriodicParamsV1) == 12);

struct __attribute__((packed)) ScanProbeParamsV4 {
    ScanProbeReq preq;
    uint8_t shortSsidNum;
    uint8_t bssidNum;
    uint16_t reserved;
    ScanSsidIe directScan[scanProbeOptionMax];
    uint32_t shortSsid[scanShortSsidMax];
    uint8_t bssidArray[scanBssidMax][6];
};
static_assert(sizeof(ScanProbeParamsV4) == 1344);

struct __attribute__((packed)) ScanReqParamsV18 {
    ScanGeneralParamsV11 generalParams;
    ScanChannelParamsV8 channelParams;
    ScanPeriodicParamsV1 periodicParams;
    ScanProbeParamsV4 probeParams;
};
static_assert(sizeof(ScanReqParamsV18) == 1940);

struct __attribute__((packed)) ScanReqUmacV18 {
    uint32_t uid;
    uint32_t oocPriority;
    ScanReqParamsV18 scanParams;
};
static_assert(sizeof(ScanReqUmacV18) == 1948);

struct __attribute__((packed)) ScanAbortUmac {
    uint32_t uid;
    uint32_t flags;
};
static_assert(sizeof(ScanAbortUmac) == 8);

struct __attribute__((packed)) ScanCompleteUmac {
    uint32_t uid;
    uint8_t lastSchedule;
    uint8_t lastIter;
    uint8_t status;
    uint8_t ebsStatus;
    uint32_t timeFromLastIter;
    uint32_t reserved;
};
static_assert(sizeof(ScanCompleteUmac) == 16);

// Estimate remaining sliced scan duration in microseconds from cursor (for AWDL arbitration).
uint64_t remainingScanUs(const ScanPlan &plan, const Region &region, uint32_t cursor,
                         uint32_t minHomeUs);

// Drives BE200 c110 UMAC scan lifecycle (SCAN_REQ_UMAC v18, SCAN_ABORT_UMAC v1, SCAN_COMPLETE_UMAC).
class UmacScanner {
    Pci &pci;
    CommandRing &cmd;
    ScanReqUmacV18 reqBuf{};
    uint64_t activeOwner = 0;
    uint32_t activeUid = 0;
    uint32_t nextSliceCursor = 0;
    uint16_t startCmdSeq = 0;
    bool startAckPending = false;
    bool running = false;
    bool cancelling = false;

public:
    UmacScanner(Pci &device, CommandRing &ring) : pci(device), cmd(ring) {}
    UmacScanner(const UmacScanner &) = delete;
    UmacScanner &operator=(const UmacScanner &) = delete;

    Submission start(uint64_t ownerId, const ScanPlan &plan, const Region &region,
                     const MacAddress &localMac, uint16_t &outSeq,
                     bool linked = false, uint32_t cursor = 0, bool sliced = false);
    bool onStartResponse(uint16_t seq, uint32_t status, uint64_t &outFailedOwner);
    bool cancel(uint16_t &outSeq);
    bool completeNotification(const RxMessage &msg, uint64_t &outOwnerId, bool &outAborted,
                              uint32_t *outNextCursor = nullptr);
    void reset();

    bool isRunning() const { return running; }
    uint64_t owner() const { return activeOwner; }
    uint32_t uid() const { return activeUid; }
    uint32_t nextCursor() const { return nextSliceCursor; }
};

} // namespace wa::intel::bz

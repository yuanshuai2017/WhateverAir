#include "scan.hpp"

namespace wa::intel::bz {

namespace {
constexpr uint8_t defaultActiveDwellMs = 10u;   // IWL_SCAN_DWELL_ACTIVE (mld/scan.c:19)
constexpr uint8_t defaultPassiveDwellMs = 110u; // IWL_SCAN_DWELL_PASSIVE (mld/scan.c:20)
constexpr unsigned maxActivePerSlice = 2u;

uint8_t clampDwell(uint32_t ms, uint8_t fallback) {
    if (!ms) return fallback;
    return ms > 255u ? 255u : uint8_t(ms);
}

unsigned collectScanChannels(const ScanPlan &plan, const Region &region,
                             uint8_t (&channels)[scanMaxChansV4],
                             bool (&activeFlags)[scanMaxChansV4]) {
    unsigned count = 0;
    for (unsigned ch = 1; ch < sizeof(plan.channels) && count < scanMaxChansV4; ++ch) {
        if (!plan.channels[ch]) continue;
        if (!region.find(ch)) continue;
        channels[count] = uint8_t(ch);
        activeFlags[count] = (plan.channels[ch] == 2u) && region.permits(ch);
        ++count;
    }
    return count;
}

unsigned sliceCountAt(const ScanPlan &plan, const bool (&activeFlags)[scanMaxChansV4],
                      unsigned total, unsigned startIdx, uint8_t activeDwell) {
    if (startIdx >= total) return 0;
    if (!activeFlags[startIdx]) return 1u;
    unsigned limit = maxActivePerSlice;
    if (plan.awayMs != 0u) {
        const unsigned denom = activeDwell ? activeDwell : defaultActiveDwellMs;
        unsigned byAway = plan.awayMs / denom;
        if (byAway < 1u) byAway = 1u;
        if (byAway < limit) limit = byAway;
    }
    unsigned take = 0;
    while (take < limit && startIdx + take < total && activeFlags[startIdx + take]) {
        ++take;
    }
    return take;
}
} // namespace

uint64_t remainingScanUs(const ScanPlan &plan, const Region &region, uint32_t cursor,
                         uint32_t minHomeUs) {
    uint8_t channels[scanMaxChansV4]{};
    bool activeFlags[scanMaxChansV4]{};
    const unsigned total = collectScanChannels(plan, region, channels, activeFlags);
    if (cursor >= total) return 0;

    const uint8_t activeDwell = clampDwell(plan.activeMs, defaultActiveDwellMs);
    const uint8_t passiveDwell = clampDwell(plan.passiveMs, defaultPassiveDwellMs);
    uint64_t totalUs = 0;
    unsigned idx = cursor;
    unsigned slices = 0;
    while (idx < total) {
        const unsigned take = sliceCountAt(plan, activeFlags, total, idx, activeDwell);
        if (!take) break;
        const uint64_t sliceUs = activeFlags[idx]
            ? (uint64_t(take) * uint64_t(activeDwell) * 1000ULL + 60000ULL)
            : (uint64_t(passiveDwell) * 1000ULL + 60000ULL);
        totalUs += sliceUs;
        if (slices > 0) totalUs += minHomeUs;
        ++slices;
        idx += take;
    }
    return totalUs;
}

Submission UmacScanner::start(uint64_t ownerId, const ScanPlan &plan, const Region &region,
                              const MacAddress &localMac, uint16_t &outSeq,
                              bool linked, uint32_t cursor, bool sliced) {
    if (running || !ownerId || !localMac.valid() || plan.empty) {
        return Submission::Refused;
    }

    uint8_t channels[scanMaxChansV4]{};
    bool activeFlags[scanMaxChansV4]{};
    const unsigned totalValid = collectScanChannels(plan, region, channels, activeFlags);
    if (totalValid == 0) return Submission::Refused;

    const uint8_t activeDwell = clampDwell(plan.activeMs, defaultActiveDwellMs);
    const uint8_t passiveDwell = clampDwell(plan.passiveMs, defaultPassiveDwellMs);

    unsigned startIdx = 0;
    unsigned endIdx = totalValid;
    uint32_t nextCursorVal = 0;
    if (sliced) {
        if (cursor >= totalValid) return Submission::Refused;
        startIdx = cursor;
        const unsigned take = sliceCountAt(plan, activeFlags, totalValid, startIdx, activeDwell);
        if (!take) return Submission::Refused;
        endIdx = startIdx + take;
        nextCursorVal = (endIdx < totalValid) ? uint32_t(endIdx) : 0u;
    } else if (cursor != 0u) {
        return Submission::Refused;
    }

    __builtin_memset(&reqBuf, 0, sizeof(reqBuf));
    auto &req = reqBuf;
    // Verified against Linux fw/api/scan.h:448 (IWL_MAX_UMAC_SCANS = 4) & mld/scan.c:329,1250:
    // uid is a fixed slot index in [0..3], always 0 for a single active scan.
    constexpr uint32_t uid = 0u;
    req.uid = uid;
    // Verified against Linux mld/scan.c:307-315,548: regular scans use IWL_SCAN_PRIORITY_EXT_6.
    req.oocPriority = 6u;

    bool anyActive = false;
    for (unsigned i = startIdx; i < endIdx; ++i) {
        anyActive |= activeFlags[i];
    }

    // Populate direct SSIDs (capped at SCAN_PROBE_OPTION_MAX and plan.targets capacity).
    // Verified against Linux mld/scan.c:663-674,854: channel_config[].flags bits [19:0] are the
    // direct_scan[] SSID bitmap; bitmap 0 forces passive scan (ZERO Probe Requests). Wildcard
    // active scans MUST populate a 0-length SSID entry and set its bit in ssidMask.
    uint32_t ssidMask = 0;
    unsigned ssidCount = 0;
    unsigned directedCount = 0;
    const unsigned maxTargets = plan.count <= 11u ? plan.count : 11u;
    for (unsigned i = 0; i < maxTargets && ssidCount < scanProbeOptionMax; ++i) {
        const uint8_t len = plan.targets[i][0];
        if (!len || len > 32u) continue;
        req.scanParams.probeParams.directScan[ssidCount].id = 0;
        req.scanParams.probeParams.directScan[ssidCount].len = len;
        __builtin_memcpy(req.scanParams.probeParams.directScan[ssidCount].ssid,
                         plan.targets[i] + 1, len);
        ssidMask |= (1u << ssidCount);
        ++ssidCount;
        ++directedCount;
    }
    if (anyActive && (directedCount == 0u || plan.wildcard) && ssidCount < scanProbeOptionMax) {
        req.scanParams.probeParams.directScan[ssidCount].id = 0;
        req.scanParams.probeParams.directScan[ssidCount].len = 0;
        ssidMask |= (1u << ssidCount);
        ++ssidCount;
    }

    // Build regulatory-filtered channel list using SCAN_CHANNEL_CONFIG_API_S_VER_5.
    unsigned chCount = 0;
    for (unsigned i = startIdx; i < endIdx; ++i) {
        const uint8_t ch = channels[i];
        const uint8_t band = (ch <= 14u) ? phy_band::ghz24 : phy_band::ghz5;
        const bool active = activeFlags[i];
        auto &cfg = req.scanParams.channelParams.channelConfig[chCount++];
        cfg.flags = (uint32_t(band) << chanCfgFlagsBandPos) | (active ? ssidMask : 0u);
        cfg.channelNum = ch;
        cfg.psd20 = 0;
        cfg.iterCount = 1;
        cfg.iterInterval = 0;
    }
    if (chCount == 0) return Submission::Refused;
    req.scanParams.channelParams.flags = scan_chan_flags::enableChanOrder;
    req.scanParams.channelParams.count = uint8_t(chCount);
    // Verified against Linux mld/scan.c:36-40: adaptive dwell AP-count overrides.
    req.scanParams.channelParams.nApsOverride[0] = 10u; // GO_FRIENDLY
    req.scanParams.channelParams.nApsOverride[1] = 2u;  // SOCIAL_CHS

    // General scan parameters (v11), verified against Linux mld/scan.c:19-92,438-575.
    auto &gp = req.scanParams.generalParams;
    uint16_t genFlags = scan_flags_v2::passAll | scan_flags_v2::ntfyIterComplete |
                        scan_flags_v2::adaptiveDwell;
    if (!anyActive) {
        genFlags |= scan_flags_v2::forcePassive;
    } else if (ssidCount == 1u && directedCount == 1u) {
        // Verified against Linux mld/scan.c:455: USE_ALL_RX_CHAINS only for a single directed SSID.
        genFlags |= scan_flags_v2::useAllRxChains;
    }
    if (linked) {
        if (sliced) {
            // IWL_SCAN_TYPE_WILD: host slices channels with home rest; FW enforces 120ms/30ms guard.
            gp.maxOutOfTime[0] = 120u;
            gp.suspendTime[0] = 30u;
        } else {
            // IWL_SCAN_TYPE_FRAGMENTED: FW interleaves home return every 44ms for 95ms.
            genFlags |= scan_flags_v2::fragmentedLmac1;
            gp.maxOutOfTime[0] = 44u;
            gp.suspendTime[0] = 95u;
            gp.numOfFragments[0] = 3u;
        }
    }
    gp.flags = genFlags;
    gp.scanStartMacOrLinkId = 0;
    gp.activeDwell[0] = activeDwell;
    gp.activeDwell[1] = activeDwell;
    gp.adwellDefault2g = 2u;
    gp.adwellDefault5g = 8u;
    gp.adwellDefaultSocialChn = 10u;
    // Live BE200 linked scans hit 400 ms sliceUs when adwellMaxBudget was 300 ms across 3 channels;
    // cap sliced adaptive dwell budget to 60/80 ms so every slice completes well inside 400 ms.
    gp.adwellMaxBudget = sliced ? ((directedCount > 0u) ? 60u : 80u)
                                : ((directedCount > 0u) ? 100u : 300u);
    gp.passiveDwell[0] = passiveDwell;
    gp.passiveDwell[1] = passiveDwell;
    gp.scanPriority = 6u;

    // Single immediate scan iteration.
    req.scanParams.periodicParams.schedule[0].interval = 0;
    req.scanParams.periodicParams.schedule[0].iterCount = 1;

    // Build 802.11 Probe Request template per Linux mld/scan.c:382-438:
    // - mac_header (26 B): 24 B MAC header + 2 B empty SSID IE (FW substitutes directScan SSIDs).
    // - band_data[0] (2.4 GHz, 19 B): Supported Rates + Extended Supported Rates + DS Param placeholder.
    // - band_data[1] (5 GHz, 10 B): OFDM Supported Rates (mandatory per 802.11-2020 9.3.3.10).
    // - common_data: optional plan.probe extra IEs + 9 B WFA TPC Report IE (FW fills TX power).
    auto &preq = req.scanParams.probeParams.preq;
    preq.macHeader.offset = 0;
    preq.macHeader.len = 26;
    preq.buf[0] = 0x40; // Probe Request FC0
    preq.buf[1] = 0x00;
    __builtin_memset(preq.buf + 4, 0xff, 6); // DA = broadcast
    const uint8_t *sa = plan.separateAddress() ? plan.probeAddress : localMac.bytes;
    __builtin_memcpy(preq.buf + 10, sa, 6);
    const bool hasBssid = (plan.bssid[0] | plan.bssid[1] | plan.bssid[2] |
                           plan.bssid[3] | plan.bssid[4] | plan.bssid[5]) != 0;
    if (hasBssid) {
        __builtin_memcpy(preq.buf + 16, plan.bssid, 6);
    } else {
        __builtin_memset(preq.buf + 16, 0xff, 6); // BSSID = wildcard
    }
    preq.buf[24] = 0x00; // WLAN_EID_SSID
    preq.buf[25] = 0x00; // length 0 (wildcard / firmware-substituted direct SSID)

    uint16_t off = 26u;
    static constexpr uint8_t band2gIes[] = {
        0x01, 0x08, 0x02, 0x04, 0x0b, 0x16, 0x0c, 0x12, 0x18, 0x24, // Supported Rates (1..18M)
        0x32, 0x04, 0x30, 0x48, 0x60, 0x6c,                         // Ext Supported Rates (24..54M)
        0x03, 0x01, 0x00,                                           // DS Parameter Set (FW fills ch)
    };
    preq.bandData[0].offset = off;
    preq.bandData[0].len = uint16_t(sizeof(band2gIes));
    __builtin_memcpy(preq.buf + off, band2gIes, sizeof(band2gIes));
    off = uint16_t(off + sizeof(band2gIes));

    static constexpr uint8_t band5gIes[] = {
        0x01, 0x08, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c, // OFDM Supported Rates (6..54M)
    };
    preq.bandData[1].offset = off;
    preq.bandData[1].len = uint16_t(sizeof(band5gIes));
    __builtin_memcpy(preq.buf + off, band5gIes, sizeof(band5gIes));
    off = uint16_t(off + sizeof(band5gIes));

    preq.bandData[2].offset = off;
    preq.bandData[2].len = 0u;

    static constexpr uint8_t wfaTpcIe[] = {
        0xdd, 0x07, 0x00, 0x50, 0xf2, 0x08, 0x00, 0x00, 0x00, // WFA TPC Report (mld/scan.c:302)
    };
    preq.commonData.offset = off;
    uint16_t commonLen = 0u;
    if (plan.probe.used > 0u &&
        uint32_t(off) + uint32_t(plan.probe.used) + uint32_t(sizeof(wfaTpcIe)) <= scanProbeBufSize) {
        __builtin_memcpy(preq.buf + off, plan.probe.data, plan.probe.used);
        off = uint16_t(off + plan.probe.used);
        commonLen = uint16_t(commonLen + plan.probe.used);
    }
    __builtin_memcpy(preq.buf + off, wfaTpcIe, sizeof(wfaTpcIe));
    commonLen = uint16_t(commonLen + sizeof(wfaTpcIe));
    preq.commonData.len = commonLen;

    if (!cmd.submit(pci, scan_cmd::grpLong, scan_cmd::scanReqUmac, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), outSeq)) {
        return Submission::Fault;
    }

    activeOwner = ownerId;
    activeUid = uid;
    nextSliceCursor = nextCursorVal;
    startCmdSeq = outSeq;
    startAckPending = true;
    running = true;
    cancelling = false;
    return Submission::Accepted;
}

bool UmacScanner::onStartResponse(uint16_t seq, uint32_t status, uint64_t &outFailedOwner) {
    outFailedOwner = 0;
    if (!running || !startAckPending || seq != startCmdSeq) return false;
    startAckPending = false;
    if (status != 0u) {
        outFailedOwner = activeOwner;
        reset();
    }
    return true;
}

bool UmacScanner::cancel(uint16_t &outSeq) {
    if (!running || cancelling) return false;
    ScanAbortUmac abortCmd{activeUid, 0};
    if (!cmd.submit(pci, scan_cmd::grpLong, scan_cmd::scanAbortUmac, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&abortCmd), sizeof(abortCmd), outSeq)) {
        return false;
    }
    cancelling = true;
    return true;
}

bool UmacScanner::completeNotification(const RxMessage &msg, uint64_t &outOwnerId, bool &outAborted,
                                       uint32_t *outNextCursor) {
    if (!running || !msg.notification || msg.groupId != scan_cmd::grpLegacy ||
        msg.cmd != scan_cmd::scanCompleteUmac || !msg.payload ||
        msg.payloadLen < sizeof(ScanCompleteUmac)) {
        return false;
    }
    ScanCompleteUmac comp{};
    __builtin_memcpy(&comp, msg.payload, sizeof(comp));
    if (comp.uid != activeUid) return false;

    outOwnerId = activeOwner;
    // Verified against Linux fw/api/scan.h:183-186 & mld/scan.c:2030:
    // IWL_SCAN_OFFLOAD_COMPLETED == 1, IWL_SCAN_OFFLOAD_ABORTED == 2.
    outAborted = (comp.status != scan_complete_status::completed);
    if (outNextCursor) *outNextCursor = outAborted ? 0u : nextSliceCursor;
    reset();
    return true;
}

void UmacScanner::reset() {
    running = false;
    cancelling = false;
    startAckPending = false;
    startCmdSeq = 0;
    activeOwner = 0;
    activeUid = 0;
    nextSliceCursor = 0;
}

} // namespace wa::intel::bz

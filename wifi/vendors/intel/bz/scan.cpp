#include "scan.hpp"

namespace wa::intel::bz {

namespace {
uint8_t clampDwell(uint32_t ms, uint8_t fallback) {
    if (!ms) return fallback;
    return ms > 255u ? 255u : uint8_t(ms);
}
} // namespace

Submission UmacScanner::start(uint64_t ownerId, const ScanPlan &plan, const Region &region,
                              const MacAddress &localMac, uint16_t &outSeq) {
    if (running || !ownerId || !localMac.valid() || plan.empty) {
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

    // Populate direct SSIDs (capped at SCAN_PROBE_OPTION_MAX and plan.targets capacity).
    uint32_t ssidMask = 0;
    unsigned ssidCount = 0;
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
    }

    // Build regulatory-filtered channel list using SCAN_CHANNEL_CONFIG_API_S_VER_5.
    unsigned chCount = 0;
    bool anyActive = false;
    for (unsigned ch = 1; ch < sizeof(plan.channels) && chCount < scanMaxChansV4; ++ch) {
        if (!plan.channels[ch]) continue;
        if (!region.find(ch)) continue;
        const uint8_t band = (ch <= 14u) ? phy_band::ghz24 : phy_band::ghz5;
        const bool active = (plan.channels[ch] == 2u) && region.permits(ch);
        anyActive |= active;
        auto &cfg = req.scanParams.channelParams.channelConfig[chCount++];
        cfg.flags = (uint32_t(band) << chanCfgFlagsBandPos) | (active ? ssidMask : 0u);
        cfg.channelNum = uint8_t(ch);
        cfg.psd20 = 0;
        cfg.iterCount = 1;
        cfg.iterInterval = 0;
    }
    if (chCount == 0) return Submission::Refused;
    req.scanParams.channelParams.flags = scan_chan_flags::enableChanOrder;
    req.scanParams.channelParams.count = uint8_t(chCount);

    // General scan parameters (v11).
    uint16_t genFlags = scan_flags_v2::passAll | scan_flags_v2::ntfyIterComplete;
    if (!anyActive) genFlags |= scan_flags_v2::forcePassive;
    if (ssidCount > 1u) genFlags |= scan_flags_v2::multiSsid;
    req.scanParams.generalParams.flags = genFlags;
    req.scanParams.generalParams.scanStartMacOrLinkId = 0;
    const uint8_t activeDwell = clampDwell(plan.activeMs, 30u);
    const uint8_t passiveDwell = clampDwell(plan.passiveMs, 110u);
    req.scanParams.generalParams.activeDwell[0] = activeDwell;
    req.scanParams.generalParams.activeDwell[1] = activeDwell;
    req.scanParams.generalParams.passiveDwell[0] = passiveDwell;
    req.scanParams.generalParams.passiveDwell[1] = passiveDwell;
    req.scanParams.generalParams.scanPriority = 6u;

    // Single immediate scan iteration.
    req.scanParams.periodicParams.schedule[0].interval = 0;
    req.scanParams.periodicParams.schedule[0].iterCount = 1;

    // Build 24-byte 802.11 Probe Request MAC header + 2-byte empty SSID IE (mld/scan.c:401-406).
    auto &preq = req.scanParams.probeParams.preq;
    preq.macHeader.offset = 0;
    preq.macHeader.len = 26;
    preq.buf[0] = 0x40; // Probe Request FC0
    preq.buf[1] = 0x00;
    __builtin_memset(preq.buf + 4, 0xff, 6); // DA = broadcast
    const uint8_t *sa = plan.separateAddress() ? plan.probeAddress : localMac.bytes;
    __builtin_memcpy(preq.buf + 10, sa, 6);
    __builtin_memset(preq.buf + 16, 0xff, 6); // BSSID = broadcast
    preq.buf[24] = 0x00; // WLAN_EID_SSID
    preq.buf[25] = 0x00; // length 0 (wildcard / firmware-substituted direct SSID)

    if (!cmd.submit(pci, scan_cmd::grpLong, scan_cmd::scanReqUmac, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), outSeq)) {
        return Submission::Fault;
    }

    activeOwner = ownerId;
    activeUid = uid;
    running = true;
    cancelling = false;
    return Submission::Accepted;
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

bool UmacScanner::completeNotification(const RxMessage &msg, uint64_t &outOwnerId, bool &outAborted) {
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
    running = false;
    cancelling = false;
    activeOwner = 0;
    activeUid = 0;
    return true;
}

void UmacScanner::reset() {
    running = false;
    cancelling = false;
    activeOwner = 0;
    activeUid = 0;
}

} // namespace wa::intel::bz

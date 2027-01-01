"""Decode diagnostic snapshots and recorded traces. Reading system state never initiates scans, joins, module loads or power changes."""
import fcntl
import hashlib
import ipaddress
import json
import os
import platform
import plistlib
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

NAME = "WhateverAir-MediaTek-macOS26"
IDENTIFIER = "org.whateverair.mediatek"
BUNDLE = NAME + ".kext"
EXEC = "Contents/MacOS/" + NAME
STAGE = "station"
HE_MODES = ("he80", "discovery")
VHT_MODES = ("vht80", *HE_MODES)
HT_MODES = ("ht20-single", "ht20-tx", "ht20", *VHT_MODES)
SLICED_MODES = ("slices", *HT_MODES)
MSI_MODES = ("msi", *SLICED_MODES)
MODES = (*MSI_MODES, "poll", "poll-first")
LIBRARIES = {"com.apple.iokit.IO80211Family", "com.apple.iokit.IOSkywalkFamily",
             "com.apple.iokit.IONetworkingFamily", "com.apple.driver.corecapture"}
# Legacy packages without a target must match the original MT7922 identity and combined layout.
MT7922 = dict(vendor=0x14c3, device=0x7922, service="WhateverAirMT7922",
              bundle=IDENTIFIER, diagnostics="mt7922")


def target(report):
    spec = report.get("target", MT7922)
    require(isinstance(spec, dict) and spec.keys() == MT7922.keys() and
            all(type(spec[k]) is int and 0 < spec[k] < 0xffff for k in ("vendor", "device")) and
            all(isinstance(spec[k], str) and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{1,127}", spec[k])
                for k in ("service", "bundle")), "Invalid device target")
    if (spec["vendor"], spec["device"]) == (0x14c3, 0x7922):
        require(spec == MT7922, "MT7922 target does not match the diagnostic layout")
    else:
        require(spec["diagnostics"] == "common" and spec["service"] != MT7922["service"] and
                spec["bundle"] != IDENTIFIER, "Unknown device diagnostic layout")
    return spec


# The simulator verifies these layouts against raw C++ bytes, without addresses, credentials or network names.
FRONT_V1 = """version paired enabled off on sleeps wakes scans completed cancelled scanFailures duplicates
visible omitted results scanPosts scanAcks joins unsupported invalid aborts failures associates beaconUpdates
connects leaves lastCause lastStatus posted received postErrors channel authorized protection directed cached
btProfiles btActive btChain btExtended btNss joinReplies linkUpdates abortReplies lqmPosts
state code epoch wrong queries unhandled mask0 mask1 mask2 mask3 mask4 mask5 mask6
recoveries faults joining ready session switched dhcpTx dhcpRx dhcpAck arpTx arpRx tx4 rx4 tx6 rx6 generation""".split()
# The first field build omitted pre-join callback counts. Check both version and size before reading newer fields.
FRONT_V2 = FRONT_V1.copy()
FRONT_V2[FRONT_V2.index("state"):FRONT_V2.index("state")] = ["readyPosts", "downPosts", "availabilityReceived"]
FRONT_V2[-1:-1] = ["latencyCalls", "latencyCode", "addressCalls", "addressCode", "associateCalls", "associateCode"]
FRONT_V3 = FRONT_V2.copy()
FRONT_V3[-1:-1] = ["fastLaneCalls", "fastLaneCode", "linkDoneCalls", "linkDoneCode", "enumCalls", "enumCode"]
FRONT = FRONT_V3.copy()
FRONT[FRONT.index("state"):FRONT.index("state")] = ["firmwarePosts", "firmwareReceived"]
FRONT[-1:-1] = ["linkUps", "linkDowns", "linkErrors", "linkPending"]
BOARD = """version boots online stops failures isolated exit error rollback initialMaster pages msi ready after
bands streams he coexLength coexCount issued drained stale returns timeouts command ext event status
malformed errors faultBoot faultPhase faultPending faultCommand faultExt faultEvent faultStatus faultReady faultDma
low high invalid ignored received returned pending
accepted busy success failed late phase attempts auth associate associated links ends pair group renewals
keyErrors keyRx keyTx receive send good dataFailed drops filtered first lastReason lastStatus lastPhase
arpIn arpOut ipIn ipOut dhcpIn dhcpOut generation""".split()
SESSION = """version boots online stops failures isolated exit faultBoot low high invalid ignored phase
attempts auth associate associated links ends pair group renewals keyErrors keyRx keyTx receive send good
dataFailed drops filtered first lastReason lastStatus lastPhase arpIn arpOut ipIn ipOut dhcpIn dhcpOut generation""".split()
SESSION_HT = SESSION[:-1] + """wmm htMcs txBa rxBa txRequest txGranted txRefused txExpired
rxRequest rxGranted rxRefused txQos txEligible rxQos rxWindow rxDiscarded rxDetails rxAmpdu rxHt20 generation""".split()
SESSION_VHT = SESSION_HT[:-1] + """phyMode widthMHz centerChannel streams
htMcs2 vhtRxMcs vhtTxMcs rxVht rxWide40 rxWide80 rxTwoStream generation""".split()
SESSION_HE = SESSION_VHT[:-1] + """heRxMcs heTxMcs bssColor rxHe txBudget generation""".split()
BA = """version offered beacon association txMask txOk txFail singles actions security denied rejected full
requests responses deletes unmatched lastCode lastWidth lastTid lastWaitUs lastRejectSize lastMismatch
lastFlags lastSecurity generation""".split()
MTK_BA = """version actions malformed protectedCount cipherDrops requests responses deletes
lastSize lastChannel lastFlags lastGroups lastSecurity lastError generation""".split()
MTK_DIRECT_COUNTS = "translated noDs candidates unicast group qos protectedCount split malformed cipherDrops"
MTK_DIRECT_V1 = (["version"] + MTK_DIRECT_COUNTS.split()
                 + "lastSize lastChannel lastFlags lastGroups lastSecurity lastError generation".split())
MTK_RAW_HINT = "rawHintOk rawHintRejected"
MTK_DIRECT = MTK_DIRECT_V1 + MTK_RAW_HINT.split()
MTK_DIRECT_COUNTS += " " + MTK_RAW_HINT
HT_REASON = ("no samples", "available", "missing HT capabilities", "missing HT operation", "truncated element", "reserved SMPS value",
             "no common MCS", "primary channel mismatch", "basic rates exceed single-stream support", "duplicate or malformed capabilities", "duplicate or malformed operation")
MTK = """version error rollback initialMaster pages msi ready after bands streams he coexLength coexCount
issued drained stale returns timeouts command ext event status malformed errors faultPhase faultPending
faultCommand faultExt faultEvent faultStatus faultReady faultDma received returned pending
accepted busy success failed late generation""".split()
MTK_EVENTS = MTK[:-1] + """irqActive irqEdges irqRuns irqStatus irqProgress irqBudget irqAgain
irqNoEdge irqSpurious wrongPeer noPair generation""".split()
BOOT_TIMES = ("sampleUs hostUs fwUs identityUs giveUs takeUs resetUs resetDoneUs checkedUs "
              "masterUs dmaUs romUs readyUs").split()
MTK_BOOT = ("version owner fwState chip revision initialMaster dmaFlags attempts polls "
            "resetState before ready").split() + BOOT_TIMES
WCL_V1 = """version ht vht he rateQueries rateReplies txMbps txSamples trafficQueries
legacyPower pm qos realtime rejected linkRefused limit00 limit10 limit01 limit11 window txDisabled
scanDefaults scanModes scanPrivate awayMs restMs activeMs passiveMs
arp garp arpStop garpStop wnm arpRead arpSkipped arpQueued garpQueued
btVersions btClasses btIndices btInvalid chainOff chainOn generation""".split()
WCL_V2 = WCL_V1[:-1] + """hotReads hotCount bssLists lockCalls unlockCalls roamAny roamDirected roamBlocked
ies ieRejected privateOn privateOff scanAliases realtimeActive powerRequested rtsRequested longAttempts
roamLegacy roamProfiles ulOfdma latencyStats osFlags bgMotion bgNetworks bgScan bgParams bgCache
roamLocked settingValid powerApplied rtsApplied settingChanges generation""".split()
WCL_V3 = WCL_V2[:-1] + """txVideo txVoice rxVideo rxVoice realtimeOn realtimeOff qosTight qosRestored
rtsTight rtsRestored powerOn powerOff generation""".split()
WCL = WCL_V3[:-1] + """rtsRefused powerRefused rtsReplies powerReplies rtsStatus powerStatus
rtsReplyTarget powerReplyTarget longRequested generation""".split()
WAKE = """version runs timers device output immediate timedRx samples maxUs under100 under500 under1000
under2000 slow peakRunUs generation""".split()
STAGES = {"txWait": "normal TX queue", "priorityWait": "address maintenance queue", "txReturn": "local TX completion", "rxDeliver": "RX delivery to the system"}
BINS = "Under1 Under8 Under32 Under128 Under512 Slow".split()
QUEUE = ["version", *(stage + key for stage in STAGES for key in ("Samples", "MaxUs", *BINS)), "generation"]
SCAN_V1 = ("""version started completed cancelled expired failed returned wakeSent wakeOk wakeFailed
intervals txIntervals homeTx homeRx minHomeUs""".split() +
           [stage + key for stage in ("away", "wake") for key in ("Samples", "MaxUs", *BINS)] + ["generation"])
SCAN = SCAN_V1[:-1] + ["beacons", "probeResponses", "generation"]
TRAFFIC = """version accepted busy refused malformed address purged input inputErrors dropped obsolete
flags addressChanges addressErrors generation""".split()
TRAFFIC_PULL = TRAFFIC + """pulls dequeued pauses signals resumes paused awaiting depth peak starts stops
outputErrors pushes noFrames""".split()
ADDRESS = """version hwReads hwAfter49 hwErrors setFactory setOther setRejected joinFactory joinOther
applied checked badSource arp badSha dhcp badChaddr generation""".split()
DUPLEX = """version dataPeak yields resumes hwGroup rawGroup rawOpened groupIgnored groupInput
groupArp generation""".split()
CAUSE = ("none", "system requested disconnect", "switching AP", "join canceled", "no matching network", "unsupported network configuration",
         "credentials unavailable", "authentication or association timeout", "AP rejected connection", "disconnect notification received", "handshake timeout", "handshake or key failure",
         "beacon loss", "Wi-Fi off", "device error", "sleep", "system rejected the current network address", "system rejected link notification")


DISCOVERY_V1 = """version generation creates stage createStatus role bound linked manager activity addresses seenLo seenHi
acceptedLo acceptedHi refused lastRefused lastCode badOwner revision enabled mode presence slots step
primary psfSize onceSize autoSize bitmap offset starts ends startLateUs endLateUs postFailed stale rxPosted rxRefused
plan channel lastWindow lastChannel idle visits ready missed busy offHome revoked returns psf mi sent failed rx rxRejected
aligned adjustUs drops identityOnReplies identityOnStatus identityOffReplies identityOffStatus identityFailed""".split()
DISCOVERY_V2 = DISCOVERY_V1 + ["rxPadded", "zeroModes", "psfResumed"]
DISCOVERY_V3 = DISCOVERY_V2 + """nameAtCreate advertisers parentAccepted unpaired alignRejected sampleAgeUs
pairUs longGaps startGapUs syncedStarts""".split()
DIRECT_COUNTERS = """cacheAdds cacheUpdates cacheDeletes cacheReject cachePosted cachePostFailed
txPulled txBad txStalled txReturned txRetry txReported demand unknown
inputHeld inputPosted inputFreed inputRejected inputNoBuffer inputNoRoom
umiQueued umiPosted umiPostFailed
peerReady peerRefused contextReplies dataSent dataAck dataMiss groupSent groupDone
umiSent umiAck umiMiss dataExpired dataBad dataRx dataRxRejected dataRetry dataOffSlot""".split()
DISCOVERY_V4 = DISCOVERY_V3 + ["dataUp", "contextStatus"] + DIRECT_COUNTERS
RX_PATH = """rxCandidate rxLocal rxGroup rxOther rxMetadata rxInactive rxRadio rxFull rxDecap rxHomePassive
txHome txLow txHigh""".split()
DIRECT_LEVELS = ["rxLastChannel", "txLastChannel", "cacheLastUs", "cacheMaxUs"]
DISCOVERY_V5 = DISCOVERY_V4 + RX_PATH + ["rxLastChannel","txLastChannel","cacheAbandoned","cacheLastUs","cacheMaxUs"]
RATE_ELEMENTS = "txHtFrames txVhtFrames txNoPhy rxHtFrames rxVhtFrames rxNoPhy".split()
DISCOVERY_V6 = DISCOVERY_V5 + RATE_ELEMENTS
VISIT_COUNTERS = """rxRetained rxWrongChannel rxTransition rxUnproven awayRequests awayStarted
rxAway awayHome awayMissed awayPmFailed""".split()
VISIT_LEVELS = ["awayMaxUs", "awayLastChannel"]
DISCOVERY_V7 = DISCOVERY_V6 + VISIT_COUNTERS + VISIT_LEVELS
SCHEDULE_COUNTERS = """awayTx awayPeer awayAnnounce soloReady soloReused continuedWindows
interleavedScans scanWindows txRequests""".split()
DISCOVERY = DISCOVERY_V7 + SCHEDULE_COUNTERS
DIRECT_LEVELS += VISIT_LEVELS
DIRECT_COUNTERS = DIRECT_COUNTERS + RX_PATH + ["cacheAbandoned"] + RATE_ELEMENTS + VISIT_COUNTERS + SCHEDULE_COUNTERS
AWDL_REQUESTS = (1, 4, 9, 13, 116, 117, 118, 122, 126, 129, 130, 132, 134, 135, 136, 155, 158,
             205, 208, 213, 220, 226, 247, 262, 338, 341, 344,
             1, 4, 116, 117, 118, 122, 125, 126, 129, 132, 134, 135, 136, 143, 149, 151, 155,
             164, 205, 208, 213, 219, 220, 225, 226, 229, 262, 263, 293, 342, 344, 411, 414, 418, 432, 467)

def require(ok, message):
    if not ok:
        raise ValueError(message)


def input_key(source, diagnostic):
    require(type(diagnostic) is bool, "Invalid diagnostic configuration")
    return hashlib.sha256(f"{source}\0wifi:diagnostic={int(diagnostic)}".encode()).hexdigest()


def candidate(directory):
    """Pair offline diagnostics with the module report from the same build."""
    return json.loads((directory / "report.json").read_text())["wifi"]


def snapshot(data, fields, version=None):
    if fields == MTK_DIRECT and isinstance(data, bytes) and len(data) == 4*len(MTK_DIRECT_V1):
        fields = MTK_DIRECT_V1
    if fields == DISCOVERY and isinstance(data, bytes):
        for layout in (DISCOVERY_V1, DISCOVERY_V2, DISCOVERY_V3, DISCOVERY_V4, DISCOVERY_V5, DISCOVERY_V6, DISCOVERY_V7):
            if len(data) == 4*len(layout):
                fields = layout
                break
    if fields == WCL and isinstance(data, bytes):
        for layout in (WCL_V1, WCL_V2, WCL_V3):
            if len(data) == 4*len(layout):
                fields = layout
                break
    if fields == SCAN and isinstance(data, bytes) and len(data) == 4*len(SCAN_V1):
        fields = SCAN_V1
    if fields == SESSION and isinstance(data, bytes):
        if len(data) == 4*len(SESSION_HE):
            fields = SESSION_HE
        elif len(data) == 4*len(SESSION_VHT):
            fields = SESSION_VHT
        elif len(data) == 4*len(SESSION_HT):
            fields = SESSION_HT
    if fields == MTK and isinstance(data, bytes) and len(data) == 4*len(MTK_EVENTS):
        fields = MTK_EVENTS
    if fields == FRONT and isinstance(data, bytes):
        for layout in (FRONT_V1, FRONT_V2, FRONT_V3):
            if len(data) == 4*len(layout):
                fields = layout
                break
    if version is None:
        version = (8 if fields == DISCOVERY else 7 if fields == DISCOVERY_V7 else
                   6 if fields == DISCOVERY_V6 else 5 if fields in (SESSION_HE, DISCOVERY_V5)
                   else 4 if fields in (FRONT, SESSION_VHT, WCL, DISCOVERY_V4)
                   else 3 if fields in (FRONT_V3, SESSION_HT, WCL_V3, DISCOVERY_V3)
                   else 2 if fields in (FRONT_V2, TRAFFIC_PULL, SESSION, MTK_EVENTS, WCL_V2, DISCOVERY_V2, MTK_DIRECT, SCAN) else 1)
    require(isinstance(data, bytes) and len(data) == 4*len(fields), "Driver diagnostic field length mismatch")
    values = dict(zip(fields, struct.unpack(f"<{len(fields)}I", data)))
    require(len(values) == len(fields) and values["version"] == version, "Driver diagnostic layout changed")
    return values


def check_ba(b, ba, raw):
    # Common counters start at association, device counters at hardware boot. Their baselines differ.
    require(ba["offered"] < 256 and ba["txMask"] < 256 and
            max(ba["beacon"], ba["association"]) < len(HT_REASON) and
            ba["txOk"] + ba["txFail"] <= b["txRequest"] and ba["unmatched"] <= ba["responses"] and
            ba["lastTid"] < 8 and ba["lastWaitUs"] < 1000000 and ba["lastMismatch"] <= 8 and
            ba["lastSecurity"] < 16 and ba["lastFlags"] < 256 and
            sum(ba[k] for k in ("security", "denied", "rejected", "full", "requests", "responses",
                                "deletes")) % 2**32 == ba["actions"], "Inconsistent block ack diagnostics for this association")
    require(raw["malformed"] + raw["cipherDrops"] <= raw["actions"] and
            sum(raw[k] for k in ("requests", "responses", "deletes", "protectedCount")) <= raw["actions"] and
            max(raw[k] for k in ("lastChannel", "lastFlags", "lastGroups", "lastSecurity")) < 256,
            "Inconsistent device block ack diagnostics")


def check_pm(row, samples):
    require(row["pmCount"] <= 8191 and row["pmStatus"] <= 3 and row["pmPaired"] <= 1
            and (samples or not (row["pmCount"] or row["pmStatus"] or row["pmPaired"])),
            "Invalid PM0 TX result")


def radio_queue(row):
    """Cancellation samples count consecutive ready entries only. Subsequent consumption determines the actual event sequence."""
    check_pm(row, row["flags"] & 32)
    if row["flags"] & 32:
        require(bool(row["flags"] & 64) == (row["pmStatus"] == 0), "PM0 status does not match its completion")
    cancelled = bool(row["flags"] & 384)
    matched = bool(row["flags"] & 2)
    lane, rank = row["eventLane"], row["eventRank"]
    require(row["checked"] == int(cancelled) and lane in (0, 2, 4)
            and row["ready0"] <= 16 and row["ready2"] <= 128 and row["ready4"] <= 64,
            "Invalid scan cancellation queue snapshot")
    if cancelled:
        require(row["enterUs"] <= row["cancelPrevPollUs"] <= row["terminalUs"] <= row["checkedUs"],
                "Invalid scan cancellation sample timing")
    else:
        require(not any(row[k] for k in ("cancelPrevPollUs", "checkedUs", "ready0", "ready2", "ready4")),
                "Unexpected queue snapshot for an uncanceled scan")
    if rank:
        require(cancelled and matched and row["eventUs"] >= row["checkedUs"], "Scan event belongs to the wrong queue")
    else:
        require(not lane and (not (cancelled and matched) or row["eventUs"] <= row["terminalUs"]),
                "Missing scan event dequeue order")
    row["inReadyPrefix"] = rank <= row[f"ready{lane}"] if rank else None
    if row["drainWaits"]:
        require(matched and row["drainLane"] in (0, 2, 4) and row["drainReason"] in (1, 2, 3, 4),
                "Invalid scan drain queue")
    else:
        require(not (row["drainLane"] or row["drainReason"]), "Blocked record without a drain wait")


RX_POINT = "FrameBytes PageBytes Vector Signal Ring Phase Result".split()


def radio_edges(b):
    """Assign gaps to the bucket containing their end. The start and earlier retries may belong to previous buckets."""
    for key in ("pathMaxUs", "switchMaxUs"):
        require(not b[key] or (b["homes"] and b[key] <= b["awayMaxUs"]), "Return command timing outside this bucket")
    for bits, count in (("verifiedPhases", "accepted"), ("repeatPhases", "filtered")):
        require(b[bits] < 256 and (not b[bits] or b[count]), "RX stage does not match the delivery count")
    for side in ("left", "right"):
        frame, page, vector, signal, ring, phase, result = (b[side+k] for k in RX_POINT)
        if not b["hostGapUs"]:
            require(not any(b[side+k] for k in RX_POINT), "RX gap endpoints without a gap")
            continue
        require(24 <= frame <= page - 24 and page <= 4096 and ring in (0, 2, 4)
                and -127 <= signal <= 0 and (not vector or vector & 0x8080 == 0x8000)
                and 1 <= phase <= 8 and 1 <= result <= 5, "Invalid RX gap endpoints")
    flags = b["gapFlags"]
    if b["sameRetries"]:
        require(1 <= b["retryOrigin"] <= 8 and b["leftResult"] == 5 and b["retryTrail"] < 256
                and b["retryTrail"] & (1 << (b["leftPhase"]-1)), "Missing start or phase for a retry with the same sequence number")
    else:
        require(not (b["retryOrigin"] or b["retryTrail"]), "Retry phase recorded without a matching retry")
    if b["hostGapUs"]:
        left, right = b["leftResult"], b["rightResult"]
        outcome = ("accepted", "blocked", "filtered", "dropped", "filtered")[right-1]
        bit = 1 << (b["rightPhase"]-1)
        require(b[outcome] and (left != 5 or flags & 8)
                and (right != 5 or (flags & 2 and b["repeatPhases"] & bit))
                and (not flags & 1 or left == right == 1)
                and (not (flags & 1 or b["resumePnStep"]) or (right == 1 and b["verifiedPhases"] & bit)),
                "RX gap endpoints do not match delivery or retry records")


# Host and device tasks use monotonic microseconds since boot. Keep paired raw readings. Hardware ticks
# and manager sync values may use different clocks. Each ring shows only the records it still holds.
def timing_header(data, words, header, version=1):
    require(isinstance(data,bytes) and len(data)==words*4, "Invalid AWDL timeline length")
    names=header.split()
    out=dict(zip(names,struct.unpack_from(f"<{len(names)}I",data)))
    require(out["version"]==version, "Invalid AWDL timeline version")
    if "stampLo" in out:
        out["stampUs"]=out.pop("stampLo")|(out.pop("stampHi")<<32)
    return out


def timing_ring(data,offset,total,capacity,layout):
    keys=layout.split()
    fmt=struct.Struct(f"<{len(keys)}I")
    rows=[]
    for i in range(max(0,total-capacity),total):
        row=dict(zip(keys,fmt.unpack_from(data,offset+fmt.size*(i%capacity))))
        row["serial"]=i+1
        row["atUs"]=row.pop("at")|(row.pop("atHi")<<32)
        rows.append(row)
    return rows,offset+fmt.size*capacity


WINDOW_FLAGS=("synced linked scan suspended needHome empty scheduled waiting requested submitted granted "
              "open posted ended restored busy homeGuard noDemand short deferred").split()


def roam_probe(data):
    fields = ("version profiles profile bands trigger delta scans selected noMatch submitted "
              "success rollback failed elapsedMs brackets currentTrigger currentDelta").split()
    require(isinstance(data, bytes) and len(data) == 4*len(fields), "Invalid roaming snapshot length")
    values = dict(zip(fields, struct.unpack("<4I2i9I2i", data)))
    require(values["version"] == 1, "Invalid roaming snapshot version")
    return values


def clock_probe(data):
    wide=isinstance(data,bytes) and len(data)==4*(8+16*25+32*15+64*38)
    phase_b=wide or (isinstance(data,bytes) and len(data)==4*(8+16*25+32*15+64*36))
    out=timing_header(data,8+16*25+32*15+64*(38 if wide else 36 if phase_b else 25),
                      "version generation stampLo stampHi session changes slots samples",4 if wide else 3 if phase_b else 1)
    out["change"],at=timing_ring(data,32,out["changes"],16,
        "at session plan previous parent root flags requestAt requestNumber requestDown requestDelay requestInterval "
        "requestPeriod ageUs airNumber airDown channel tick local localDown projected projectedDown chosen chosenDown atHi")
    out["sample"],at=timing_ring(data,at,out["samples"],32,
        "at session peer root counter down period presence kind channel tick hasTick aligned parent atHi")
    out["slot"],at=timing_ring(data,at,out["slots"],64,
        "at session plan number index channel parent flags first operation submitted granted opened posted ended restored "
        "ageUs demand dataAck dataMiss dataRx dataRetry rxRadio announcements atHi"+
        (" calls call41 done41 call43 done43 gate41 gate43 homeAt homeHi homeDone homeChannel" if phase_b else "")+
        (" center widthMHz" if wide else ""))
    require(at==len(data),"AWDL window field count mismatch")
    for v in out["change"]:
        require(v["flags"]<32 and v["channel"]<=255, "Master change field out of range")
        if v["flags"]&8:
            v["requestAtUs"]=v["atUs"]-((v["atUs"]-v["requestAt"])&0xffffffff)
    for v in out["sample"]:
        require(v["channel"]<=255 and max(v["hasTick"],v["aligned"])<=1 and v["counter"]<=65535,
                "Clock synchronization sample field out of range")
    for v in out["slot"]:
        require(v["flags"]<1<<len(WINDOW_FLAGS) and v["index"]<16 and v["number"]<=65535
                and v["channel"]<=255 and v["demand"]<=3, "Observed window field out of range")
        v["progress"]=[name for i,name in enumerate(WINDOW_FLAGS) if v["flags"]&(1<<i)]
        if wide:
            require((0<v["center"]<=255 and v["widthMHz"] in (20,40,80)) if "open" in v["progress"]
                    else not (v["center"] or v["widthMHz"]), "Invalid channel specification for the open window")
        # Sync may shift the start slightly. Preserve signed offsets and missing values so a missing event 41 never counts as on time.
        for key in ("first","submitted","granted","opened","posted","ended","restored"):
            present=key=="first" or ("open" if key=="opened" else key) in v["progress"]
            delta=v.pop(key)-v["atUs"]
            v[key+"Us"]=v["atUs"]+((delta+2**31)%2**32-2**31) if present else None
        if phase_b:
            require(v["calls"]<4 and v["homeChannel"]<=255, "Window handoff marker out of range")
            for number,bit in ((41,1),(43,2)):
                for edge in ("gate","call","done"):
                    key=edge+str(number)
                    delta=v.pop(key)-v["atUs"]
                    v[key+"Us"]=v["atUs"]+((delta+2**31)%2**32-2**31) if v["calls"]&bit else None
            begin=v.pop("homeAt")|(v.pop("homeHi")<<32)
            end=v.pop("homeDone")
            v["homePrepareUs"]=begin if v["homeChannel"] else None
            v["homePreparedUs"]=begin+((end-begin)&0xffffffff) if v["homeChannel"] else None
    return out


RATE_KEYS=("IfRate","IfTrRate","IfRatMax")


AF_LAYOUT=(
    ("afPost","afPosts",64,struct.Struct("<4Q16I"),
     "atUs receivedUs arrivedUs beforeSyncUs session peer sample source channel meta number start flags before "
     "issued transmitted counter presence period down"),
    ("afRead","afReads",96,struct.Struct("<2Q4Ii5I"),
     "atUs syncUs session peer flags raw diff number start after counter down"),
    ("afMaster","afMasters",16,struct.Struct("<Q6I"),"atUs session peer stamp number down selected"),
)
AF_BYTES=16+sum(capacity*fmt.size for _,_,capacity,fmt,_ in AF_LAYOUT)


def action_stamps(data,out,offset):
    counts=struct.unpack_from("<4I",data,offset)
    offset+=16
    out["afReplaced"]=counts[3]
    for (key,name,capacity,fmt,fields),total in zip(AF_LAYOUT,counts):
        out[name]=total
        rows=out[key]=[]
        for i in range(max(0,total-capacity),total):
            v=dict(zip(fields.split(),fmt.unpack_from(data,offset+(i%capacity)*fmt.size)),serial=i+1)
            if key=="afPost":
                require(v["flags"] in (0,1,3) and v["source"] in (1,2,3) and
                        0<v["channel"]<=255 and 0<v["presence"]<=63 and 8<=v["period"]<=64 and
                        v["receivedUs"]<=v["arrivedUs"]<=v["atUs"],"Invalid announcement RX time or source")
            elif key=="afRead":
                require(v["flags"] in (0,1,3) and max(v["counter"],v["down"])<=65535,"Invalid announcement readback fields")
            else:
                require(v["selected"]<=1 and max(v["number"],v["down"])<=65535,"Invalid election fields for request 229")
            rows.append(v)
        offset+=fmt.size*capacity
    require(offset==len(data),"Announcement clock probe length mismatch")


def monitor_probe(data):
    base=8+10+9*27+1
    # v3 tracks infrastructure accounting, v4 tracks clocks, v5 combines both. v6 adds raw SET 129 bandwidth before clock data.
    version={4*base:1,1712:2,2000:3,1712+AF_BYTES:4,2000+AF_BYTES:5,2136+AF_BYTES:6}.get(
        len(data) if isinstance(data,bytes) else None)
    require(version is not None, "Invalid monitor record length")
    out=timing_header(data,len(data)//4,
                      "version generation stampLo stampHi available samples compared different",version)
    if version>=4:
        action_stamps(data,out,len(data)-AF_BYTES)
    out["packets"]=list(struct.unpack_from("<5Q",data,32))
    out["unavailable"],=struct.unpack_from("<I",data,base*4-4)
    if version>=2:
        def rates(values,valid):
            require(valid in (0,1) and (valid or not any(values)), "Stale rate retained when radio rate is unavailable")
            return dict(zip(RATE_KEYS,values if valid else (None,)*3))
        out.update(rates(struct.unpack_from("<3Q",data,base*4),out["available"]))
        out["rate"]=[]
        for i in range(max(0,out["samples"]-16),out["samples"]):
            at,a,b,c,valid,session=struct.unpack_from("<4QII",data,base*4+24+(i%16)*40)
            out["rate"].append(dict(serial=i+1,atUs=at,available=valid,session=session,**rates((a,b,c),valid)))
    if version in (3,5,6):
        def lanes(at):
            return list(struct.unpack_from("<5Q",data,at))
        out["bytes"]=lanes(1712)
        for name,at in (("eligible",1752),("submitted",1832)):
            out[name]=dict(packets=lanes(at),bytes=lanes(at+40))
        out["missing"],out["errors"]=struct.unpack_from("<QQ",data,1912)
        at,accepted,refused,changes,count,step=struct.unpack_from("<4QII",data,1928)
        channels=data[1968:2000]
        require(count<=32 and step<=255 and changes<=accepted and not any(channels[count:]) and
                ((accepted and count and step and changes) or not (at or accepted or count or step)),
                "Invalid SET 129 count or channel sequence")
        out["schedule129"]=dict(atUs=at,accepted=accepted,refused=refused,changes=changes,
                                step=step,channels=list(channels[:count]))
        if version==6:
            options,encoding,*flags=struct.unpack_from("<34I",data,2000)
            require(max(options,encoding)<256 and not any(flags[count:]),"SET 129 bandwidth field out of range")
            out["schedule129"].update(options=options,encoding=encoding,flags=flags[:count])
    require(out["available"]<=1 and (out["available"] or
            not any(out["packets"]+out.get("bytes",[]))), "Invalid infrastructure Wi-Fi counters")
    out["peer"]=[]
    for i in range(9):
        offset=72+i*108
        record=dict(zip("at session key status diff systemCount cachedCount filtered syncLo syncHi atHi".split(),
                        struct.unpack_from("<11I",data,offset)))
        if not record["key"]:
            continue
        a,b=record["systemCount"],record["cachedCount"]
        require(max(a,b)<=32 and record["status"]<=3, "Manager returned an invalid peer record")
        record["atUs"]=record.pop("at")|(record.pop("atHi")<<32)
        record["sync"]=record.pop("syncLo")|(record.pop("syncHi")<<32)
        record["system"]=list(data[offset+44:offset+44+a])
        record["cached"]=list(data[offset+76:offset+76+b])
        diff=0
        if record["status"]==3:
            diff=sum(1<<j for j in range(max(a,b)) if j>=min(a,b) or record["system"][j]!=record["cached"][j])
        require(diff==record["diff"] and (i<8 or diff), "Peer channel delta disagrees with the raw record")
        if i==8:
            out["lastDiff"]=record
        else:
            out["peer"].append(record)
    return out


# WAMT7922Visit v2 adds direct unicast RXDs. v3 records local TIM hints in reserved bytes. Match operation IDs only within one boot.
VISIT_STAGE=("home begin enter tuned listening recall empty beforeBack afterBack restored closed prepare "
             "context pending applied declined move broadcast endMove wake pathOut switchOut bssRemove "
             "pathBack switchBack bssAdd rlm staRemove staCreate staAssociate priorContext drain reuse hold5").split()
VISIT_POINT="mark submit dma reply done error".split()
VISIT_TX={3:"PM0",8:"data",9:"baAction",10:"announcement",11:"group",12:"umi"}
VISIT_RX="other local group action apData apBeacon foreign cipherDrop".split()


# The diagnostic package ships a standalone check.py, so binary verification and incremental writes must stay here.
STEP_FIELDS={
    "echoProbe":dict(echo="total"),
    "evidenceProbe":dict(afTx="frames",baEvent="events",afCandidate="candidates",electionSet="controls",afReject="afRejects"),
    "stepProbe":dict(packet="packets",decision="decisions",guard="guards",rxOpen="rxOpens"),
    "sequenceProbe":dict(sequence="count",cacheEdge="cacheEdges"),
    "mtStep":dict(mtMiss="misses",mtTail="tails",command="commands",hwPacket="frames",guard="guards",
                  scanPart="scanParts",homeTx="homeTxs",homeRx="homeRxs"),
}
STEP_EVENT=("invalid window demand request denied opened offSlot stop busy credit scanQueued "
            "scanSubmitted scanEnd scanConflict closing arbitration awaitWindow admission").split()
RADIO_ACTION="home finish scan share request wait".split()
RADIO_REASON="mandatory inUse protected directed firstSlice scanDeadline noDemand tooShort current next expired".split()
STEP_GUARD="invalid syncStart syncEnd draining drained doze wake served".split()
STEP_CACHE="invalid add update delete posted postFailed abandoned cleared".split()
STEP_CMD={**{i:VISIT_STAGE[i] for i in range(20,30)},
          40:"powerOff",41:"powerOn",42:"cachedOff",43:"cachedOn",44:"rts"}


def step_ring(data,out,key,total,base,cap,fmt,names):
    layout=struct.Struct("<"+fmt)
    fields=names.split()
    rows=out[key]=[]
    for i in range(max(0,total-cap),total):
        values=layout.unpack_from(data,base+(i%cap)*layout.size)
        require(len(fields)==len(values),"Packet trace field count mismatch")
        row=dict(zip(fields,values),serial=i+1)
        require(row["boot"] or key=="cacheEdge","Invalid packet trace device generation")
        rows.append(row)
        yield row


def guard_rows(data,out,offset):
    for v in step_ring(data,out,"guard",out["guards"],offset,128,"3Q6I",
                       "atUs operation scan boot session event state policy minHomeUs"):
        require(0<v["event"]<len(STEP_GUARD) and v["state"]<=1 and v["policy"]<64,"Protection phase out of range")
        v["event"]=STEP_GUARD[v["event"]]


def evidence_probe(data):
    head="version generation frames events candidates peak controls reserved"
    base=144+64*384+128*64+64*56+64*32
    v4=len(data)==base+8+16*32
    modern=v4 or len(data)==base
    stride=384 if modern else 368
    v3=v4 or (modern and struct.unpack_from("<I",data)[0]==3)
    size=base+8+16*32 if v4 else base if modern else base-64*16
    out=timing_header(data,size//4,head,4 if v4 else 3 if v3 else 2 if modern else 1)
    totals="sent sentBytes confirmed confirmedBytes delivered deliveredBytes posted entryFull retiringFull laneFull blockedAtUs unblocked longestUs blockedUs"
    out.update(zip(totals.split(),struct.unpack_from("<14Q",data,32)))
    if v3:
        sample=out.pop("reserved")
        require(sample>>12<=16,"Unknown TID for a full ingress queue")
        out["lastEntryFull"]=dict(sn=sample&4095,tid=sample>>12 if sample>>12<16 else None) if out["entryFull"] else None
    results=["reclaimed","sent","confirmed","failed"]
    for r in step_ring(data,out,"afTx",out["frames"],144,64,"4Q18I160s96s2I"+("4I" if modern else ""),
                       "builtUs submitUs doneUs operation boot session plan schedule slot source ticket result bitmap "
                       "offsetUs primary parent root channel size revision headerSize tags header directory electionLength roles"+
                       (" target legacy versionInfo pathFlags" if modern else "")):
        if modern:
            r["hasTlv5"]=bool(r["legacy"])
            r["matches24"]={2:True,3:False}.get(r.pop("legacy"))
            for name in ("versionInfo","pathFlags"):
                if r[name]==0xffffffff:
                    r[name]=None
        h=r.pop("header")
        n=r["headerSize"]
        require(100<=n<=160 and n<=r["size"] and not any(h[4:22]+h[64:70]+h[n:]) and h[40]==4 and
                43+h[41]<n and h[43+h[41]]==18 and r["result"]<=4 and r["source"] in (1,149,151,225),
                "Direct announcement layout or redaction mismatch")
        r["source"]={1:"umi",149:"once",151:"psf",225:"periodic"}[r["source"]]
        r["result"]=results[r["result"]-1] if r["result"] else None
        r["header"]=h[:n].hex()
        r["counter"],r["down"],r["remaining"]=[struct.unpack_from("<H",h,k)[0] for k in (72,44,58)]
        count=h[76]+1
        outer=43+h[41]+9
        require(n==96+4*count and h[41]==41+2*count and h[outer-6]+1==count and
                h[outer-8]==9+2*count,"Direct announcement sequence length mismatch")
        r["inner"]=list(h[82:82+2*count])
        r["wire"],r["classes"]=list(h[outer:outer+2*count:2]),list(h[outer+1:outer+2*count:2])
        r["directory"]=list(struct.iter_unpack("<BH",r.pop("directory")[:3*min(32,r["tags"])]))
    names="invalid request queued done received changed expired reset closed rxOpen rxClose rxHold localDrop rxReleased".split()
    if v3:
        names.append("discarded")
    for r in step_ring(data,out,"baEvent",out["events"],144+64*stride,128,"4Q8I",
                       "atUs operation epoch retryAtUs boot peer tx tid dialog event state code"):
        states=("idle","request","waiting","activating","active","retiring") if r["tx"] else ("idle","active","retiring")
        require(0<r["event"]<len(names) and r["tid"]<8 and r["state"]<len(states),"Unknown direct BA event")
        r["phase"]=states[r["state"]]
        r["event"]=names[r["event"]]
        if v3 and r["event"] in ("reset","closed","rxClose","discarded"):
            r["beforeEpoch"]=r["epoch"]
            r["afterEpoch"]=r.pop("retryAtUs")
        if r["event"] in ("queued","done","received","localDrop","discarded"):
            require(r["code"]>>16<3,"Unknown direct BA action")
            r["action"]=["request","response","delete"][r["code"]>>16]
            r["code"]&=65535
        if r["event"]=="discarded":
            reasons=("reset","detach","binding","superseded","stale","encode")
            require(r["code"]<len(reasons),"Unknown direct BA discard reason")
            r["reason"]=reasons[r["code"]]
        if r["event"]=="done":
            require(r["code"]<4,"Unknown direct BA completion")
            r["result"]=results[r.pop("code")]
    list(step_ring(data,out,"afCandidate",out["candidates"],144+64*stride+128*64,64,"2Q6Ii3I",
                   "receivedUs submitUs boot session sample peer kind channel signal accepted electionLength roles"))
    start=144+64*stride+128*64+64*56
    out["electionSet"]=[dict(zip(("atUs","session","id","a","b","c","d"),
        struct.unpack_from("<Q6I",data,start+(i%64)*32)),serial=i+1)
        for i in range(max(0,out["controls"]-64),out["controls"])]
    for row in out["electionSet"]:
        if row["id"] in (1,149,151,225):
            row.update(offsetUs=row["a"],bitmap=row["b"],size=row["c"],plan=row["d"])
        elif row["id"] in (134,155,229):
            row.update(role=("none","local","external","unknown")[row["d"]&3],peer=row["d"]>>2)
    if v4:
        reasons=(None,"metadata","staleScan","protected","inactive","scanTagged","noGrant",
                 "session","malformed","address","batchFull")
        out["afRejects"]=struct.unpack_from("<Q",data,base)[0]
        for r in step_ring(data,out,"afReject",out["afRejects"],base+8,16,"2Q2I2HI",
                           "atUs scanOp boot peer kind channel reason"):
            require(r["peer"] and r["kind"]<=255 and r["channel"]<=255 and
                    0<r["reason"]<len(reasons),"Unknown scan announcement rejection reason or identifier")
            r["reason"]=reasons[r["reason"]]
    return out


def iflist_counters(raw,index):
    # Use Darwin if_msghdr2 (net/if.h) and if_data64 (net/if_var.h). Subtract multicast from totals independently of PeerManager.
    pos=0
    while pos+4<=len(raw):
        n,version,kind=struct.unpack_from("<HBB",raw,pos)
        if n<4 or pos+n>len(raw):
            break
        if version==5 and kind==0x12 and n>=128 and struct.unpack_from("<H",raw,pos+12)[0]==index:
            ip,_,op,_,_,ib,ob,im,om=struct.unpack_from("<9Q",raw,pos+56)
            if ip>=im and op>=om:
                return dict(rxNonMulticast=ip-im,txNonMulticast=op-om,rxBytes=ib,txBytes=ob)
        pos+=n
    return None


def awdl_counters():
    if sys.platform!="darwin":
        return None
    import ctypes as c
    try:
        index=socket.if_nametoindex("awdl0")
        query=(c.c_int*6)(4,17,0,0,6,index)  # CTL_NET / PF_ROUTE / NET_RT_IFLIST2
        size=c.c_size_t()
        read=c.CDLL(None).sysctl
        if read(query,6,None,c.byref(size),None,0) or not size.value:
            return None
        buf=c.create_string_buffer(size.value)
        if not read(query,6,buf,c.byref(size),None,0):
            return iflist_counters(buf.raw[:size.value],index)
    except (OSError,AttributeError):
        return None
    return None


def mode_event(row):
    # System logs may be incomplete or redacted. Keep only explicit target states from the monitor.
    if not isinstance(row,dict):
        return None
    message=row.get("eventMessage")
    if not isinstance(message,str) or "monitorAWDLDataMode" not in message:
        return None
    matches=re.findall(r"\b(?:to|enter(?:ing)?|new(?:\s*mode)?)\s*[:=]?\s*(idle|data)\b",message,re.I)
    if not matches:
        return None
    stamp=row.get("machTimestamp")
    return dict(mode=matches[-1].lower(),machTicks=stamp if type(stamp)==int else None)


class ModeWatch:
    """Started by the capture monitor only. Subscribe to kernel events without writing raw logs or changing the sampling cadence."""
    def __init__(self):
        self.process=None
        self.pending=b""
        self.mode=None
        if sys.platform!="darwin":
            return
        try:
            self.process=subprocess.Popen(["/usr/bin/log","stream","--style","ndjson","--level","debug",
                "--predicate",'process == "kernel" AND eventMessage CONTAINS "monitorAWDLDataMode"'],
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            os.set_blocking(self.process.stdout.fileno(),False)
        except OSError:
            self.close()

    def sample(self):
        if not self.process or self.process.poll() is not None:
            return None
        try:
            chunk=os.read(self.process.stdout.fileno(),65536)
        except BlockingIOError:
            return []
        except OSError:
            self.close()
            return None
        lines=(self.pending+chunk).split(b"\n")
        self.pending=lines.pop()[-65536:]
        events=[]
        for line in lines:
            try:
                event=mode_event(json.loads(line))
            except (ValueError,UnicodeError):
                continue
            if event and event["mode"]!=self.mode:
                self.mode=event["mode"]
                events.append(event)
        return events

    def close(self):
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process.stdout.close()
            self.process=None


def step_probe(data):
    # v3 extends the pending section at the end, retaining v2 offsets for completed packets and the decision ring.
    require(isinstance(data,bytes) and len(data)>=4,"Missing packet trace header")
    version=struct.unpack_from("<I",data)[0]
    require(version in (2,3,4,5,6),"Unknown packet trace version")
    slots=40 if version>=3 else 32
    def projection(v):
        flags=v["flags"]
        require(flags<1<<24 and (flags<65536 or (version>=4 and v["submitUs"] and
                ((flags<1<<23 and flags&65536) or flags>>16==128))) and
                (not flags&(1<<22) or flags&131072),
                "Peer clock evidence missing or unsubmitted")
        if version>=4 and v["submitUs"]:
            v.update(peerClock="unicast" if flags&(1<<23) else "psfCache" if flags&(1<<22) else "independent" if flags&131072 else
                     "sameRoot" if flags&65536 else "bootstrap",peerIndex=(flags>>18)&15 if flags&65536 else None)
    # v6 moves the protection ring to the hardware snapshot and reuses the counter position for RX BA setup.
    flight=104488 if version<6 else 98344
    tail=flight+120*slots
    header="guards" if version<6 else "rxOpens"
    length=tail+{5:8+32*48,6:32*48}.get(version,0)
    out=timing_header(data,length//4,
                      f"version generation packets decisions {header} lostPost suppressed boot",version)
    fields=("id pullUs submitUs completeUs deliverUs postUs operation lifetime "
            "boot session key pullSlot sendSlot sample flags retries pullSample pullKey pullFlags pullPlan")
    for v in step_ring(data,out,"packet",out["packets"],32,512,"8Q12I",fields):
        times=[v[k+"Us"] for k in ("pull","submit","complete","deliver","post") if v[k+"Us"]]
        unknown=v["flags"] & (16384|32768)
        projection(v)
        require(v["session"] and v["id"] and v["deliverUs"] and times==sorted(times)
                and (not unknown or (unknown in (16384,32768) and v["completeUs"] and not v["flags"]&(1|128|512)))
                and (not v["flags"]&12288 or (not v["submitUs"] and v["flags"]&12288!=12288))
                and (not v["completeUs"] or v["submitUs"]) and (not v["flags"]&1 or v["completeUs"])
                and (not v["flags"]&8 or v["flags"]&4) and (not v["flags"]&4 or v["sample"])
                and v["pullFlags"]<512 and (not v["pullFlags"]&8 or v["pullFlags"]&4)
                and (not v["pullFlags"]&4 or v["pullSample"]),
                "Invalid unicast association ID, event order or flags")
    for v in step_ring(data,out,"decision",out["decisions"],32+512*112,256,"7Q26I",
                       "atUs operation scan deadlineUs slotEndUs requestedUs scanOp "
                       "boot session plan slot index channel event flags away phase caller restMs cursor "
                       "scanFlags queued inflight known cached wire repeats limit awayMs "
                       "blockers queuedPeers initialHomeUs homeLeftUs"):
        require(0<v["event"]<len(STEP_EVENT) and v["index"]<16 and v["away"]<=10 and v["phase"]<=5
                and not v["wire"]&~v["known"] and v["scanFlags"]<32 and v["queued"]<=slots and
                v["blockers"]<2048 and (not v["homeLeftUs"] or v["away"]==9) and
                (v["known"]|v["wire"]|v["cached"]|v["queuedPeers"])<256,"Invalid legacy path event or demand mask")
        v["event"]=STEP_EVENT[v["event"]]
        if v["event"]=="arbitration":
            require(v["flags"]<len(RADIO_ACTION) and v["limit"]<len(RADIO_REASON),"Unknown radio proposal or arbitration reason")
            v["action"]=RADIO_ACTION[v["flags"]]
            v["reason"]=RADIO_REASON[v["limit"]]
        elif v["event"]=="offSlot":
            v["blockReason"]={1:"peerLater",2:"noOverlap",3:"expired",4:"notIn143",5:"noContact"}.get(v["limit"])
        elif v["event"]=="awaitWindow":
            require(v["flags"]<=1,"Invalid window submission state")
            v["opening"]=bool(v["flags"])
        elif v["event"]=="admission":
            v["eligible"]=v["limit"]
            v["projected"]=v["flags"]&255
            v["comparable"]=v["flags"]>>8
            require((v["eligible"]|v["comparable"])<256 and not v["projected"]&~v["comparable"],
                    "Projected unicast admission lacks matching interval evidence")
    if version<6:
        guard_rows(data,out,98336)
    count,reserved=struct.unpack_from("<II",data,flight-8)
    require(count<=slots and not reserved,"Pending unicast count out of range")
    for v in step_ring(data,out,"flight",count,flight,slots,"8Q14I",fields+" state reserved"):
        v.pop("serial")
        projection(v)
        require(v["id"] and v["session"] and 1<=v["state"]<=4 and not v["reserved"] and
                not v["deliverUs"] and not v["postUs"],"Pending and completed packet records overlap")
    require(len({v["id"] for v in out["flight"]})==count,"Duplicate reservation for the same unicast packet")
    if version==5:
        out["rxOpens"],pad=struct.unpack_from("<II",data,tail)
        require(not pad,"Invalid reserved bits in direct RX BA setup header")
        tail+=8
    if version>=5:
        for v in step_ring(data,out,"rxOpen",out["rxOpens"],tail,32,"4Q2IH6B",
                           "requestUs installedUs operation adopted boot session ssn tid width peer channel dialog calibrated"):
            require(v["session"] and v["requestUs"]<=v["installedUs"] and v["ssn"]<4096 and v["tid"]<8
                    and 0<v["width"]<=64 and not (v["adopted"]>>v["width"]) and 0<v["peer"]<=8
                    and v["channel"] and v["calibrated"]<=1,"Invalid direct RX BA timestamp, sequence number or delivery range")
    return out


def sequence_probe(data):
    out=timing_header(data,41768//4,"version generation count reads edges late reordered stale",2)
    for v in step_ring(data,out,"sequence",out["count"],32,96,"6Q32I8B32s32s16s32s32s32s4I",
                       "receivedUs submitUs checkedUs syncUs lifetime previousSyncUs "
                       "boot session sample peer root parent plan channel lane source period presence "
                       "key flags raw previousRaw localCount localStep cachedCount beforeStatus "
                       "beforeCount afterStatus afterCount filtered localRoot localPeriod localPresence "
                       "counter down readCounter readDown slot state count encoding repeat step pad "
                       "fill1 fill2 wire classes local cached before after "
                       "previousSample lookupBeforeUs lookupAfterUs lookupLateUs"):
        require(v["session"] and v["sample"] and v["peer"] and v["receivedUs"]<=v["submitUs"] and
                v["state"]<=5 and v["flags"]<131072 and v["lane"] in (0,2,4,255) and v["source"]<=3 and
                v["beforeStatus"]<=3 and v["afterStatus"]<=3 and v["localCount"]<=32 and
                max(v[k] for k in ("count","cachedCount","beforeCount","afterCount"))<=32,
                "Invalid announcement sequence, read state or observation source")
        if v["state"] in (1,4,5):
            valid={1:(3,),4:(0,1,3),5:(0,1)}
            require(v["count"] and v["encoding"] in valid[v["state"]] and not v["repeat"] and v["step"] and
                    v["pad"]<=3 and v["fill1"]==v["fill2"]==255,"Inconsistent decoded sequence header fields")
        via=v["flags"]&98304
        require((via in (32768,65536) if v["flags"]&1024 else via==0) and
                (not v["flags"]&8192 or (v["previousSample"] and v["lifetime"])), "Invalid announcement source or deferred readback path")
        if v["flags"]&512:
            expected=int.from_bytes((v["receivedUs"]&0xffffffff).to_bytes(4,"little"),"big")
            require(v["raw"]==expected!=0 and v["submitUs"]<=v["syncUs"]<=v["checkedUs"] and
                    v["flags"]&312==312 and not v["flags"]&4096 and v["previousSyncUs"]<v["syncUs"] and
                    v["counter"]==v["readCounter"] and v["down"]==v["readDown"],"Cannot match announcement to system clock")
        for key,size in (("local","localCount"),("cached","cachedCount"),("wire","count"),
                         ("classes","count"),("before","beforeCount"),("after","afterCount")):
            v[key]=list(v[key][:v[size]])
    out["cacheEdges"],out["cacheRefused"]=struct.unpack_from("<2I",data,36128)
    for v in step_ring(data,out,"cacheEdge",out["cacheEdges"],36136,64,"4Q3I4B32s2I",
                       "atUs key lifetime previousLife boot session plan kind index count flags slots priorSample priorPeer"):
        require(0<v["kind"]<len(STEP_CACHE) and v["key"] and v["lifetime"] and
                v["index"]<8 and v["count"]<=32 and v["flags"]<=3 and
                bool(v["priorSample"])==bool(v["priorPeer"]) and
                (v["kind"]<=2 or v["count"]==0),"Invalid 143/51 generation or slot table")
        v["kind"]=STEP_CACHE[v["kind"]]
        v["slots"]=list(v["slots"][:v["count"]])
    return out


def echo_probe(data):
    """Infrastructure echo exposes only measurement ID, sequence, time and reorder evidence. Preserve missing timestamps as unknown."""
    stamp=isinstance(data,bytes) and len(data)==12312
    out=timing_header(data,4+256*12+2*stamp,"version generation total reserved",1+stamp)
    if stamp:
        out["stampUs"],=struct.unpack_from("<Q",data,12304)
    require(out.pop("reserved")==0,"Nonzero reserved bits in infrastructure echo header")
    events=out["echo"]=[]
    stages=(None,"offer","complete","reorder","deliver","input")
    sources=("unknown","arrival","mapped","synchronized")
    results=("reclaimed","sent","confirmed","failed")
    for i in range(max(0,out["total"]-256),out["total"]):
        owner,key,first,at,sn,head,nxt,stage,flags,tick,present,lane,pad=struct.unpack_from(
            "<4Q3H2BI2BH",data,16+i%256*48)
        run,seq=key>>16,key&65535
        require(owner and 0<run<=0xffffffff and seq and at and 0<stage<len(stages)
                and max(sn,head,nxt)<4096 and not pad and present<=1 and (present or not tick),
                "Infrastructure echo event out of range")
        row=dict(serial=i+1,owner=owner,run=run,seq=seq,stage=stages[stage],atUs=at,
                 firstUs=first or None)
        if stage not in (3,4) or (stage==4 and flags&16):
            require(not present and lane==255,"RX tick on a non-RX record")
        if stage!=3:
            require(not head and not nxt and (stage==4 or not sn),"Reorder window on an unrelated record")
        if stage in (1,5):
            require(not flags and first<=at,"Invalid infrastructure echo queue timestamp or flags")
        elif stage==2:
            require(flags<len(results) and first<=at,"Invalid infrastructure echo completion")
            row["result"]=results[flags]
        else:
            row.update(source=sources[flags&3],sn=sn,hwTick=tick if present else None,
                       ring=lane if lane!=255 else None)
            if stage==3:
                require(flags<128,"Infrastructure echo TID out of range")
                row.update(tid=flags>>4,held=bool(flags&4),retry=bool(flags&8),head=head,next=nxt)
            else:
                require((flags&~0x28) in (0,1,2,3,16) and (not flags&16 or not first),
                        "Invalid infrastructure echo delivery flags")
                row.update(expired=bool(flags&16),retry=bool(flags&8),moreData=bool(flags&32))
        events.append(row)
    return out


def home_rows(data,out):
    counts=struct.unpack_from("<4I",data,57392)
    out.update(zip(("scanParts","homeTxs","homeRxs","homeOverwritten"),counts))
    for v in step_ring(data,out,"scanPart",out["scanParts"],57408,32,"12Q4I8H16B",
                       "scanOp issueUs queuedUs edgeUs pollUs takeUs matchedUs drainedUs pathUs channelUs readyUs "
                       "returnedUs boot awayMs requestedMs restMs dwell minimum timeout eventSize idle0 idle1 scan0 "
                       "scan1 token home first second active names flags count version entries ring state completed "
                       "valid seen0 seen1"):
        stages=[v[k+"Us"] for k in ("issue","queued","take","matched","drained","path","channel","ready","returned")]
        times=[t for t in stages if t]
        require(v["scanOp"] and v["issueUs"] and v["token"]<128 and v["home"] and v["first"] and
                v["active"]<=1 and v["count"]==1+bool(v["second"]) and v["valid"]<1<<v["count"] and
                v["eventSize"] in (0,348,476) and v["ring"] in (0,2,4) and times==sorted(times) and
                (not v["returnedUs"] or all(stages)), "Connected scan command, event or return order mismatch")
        # Keep the main timeline when statistics are missing, unknown or on another channel. Leave missing values unset.
        for i,key in enumerate(("first","second")):
            known=bool(v["valid"]&(1<<i))
            seen=v["seen"+str(i)]
            require((not seen and not known) or (known and seen==v[key] and v["count"]==v["completed"]
                    ==v["entries"] and v["state"]==7 and v["eventSize"]), "Scan statistics are misaligned with the target channel")
            if not known:
                v["idle"+str(i)]=None
            if not known or v["eventSize"]!=476 or v["version"]!=4:
                v["scan"+str(i)]=None
    kinds=(None,"PM1","PM0","scanWake","announcement","echo")
    for v in step_ring(data,out,"homeTx",out["homeTxs"],62016,128,"7Q3I2H8B",
                       "operation submitUs emptyPollUs edgeUs pollUs takeUs handledUs boot rawWord ticket token "
                       "reportedWcid kind ring ok triesWritten wcid hasPair channel reserved"):
        done=bool(v["handledUs"])
        raw=v["rawWord"]
        require(0<v["kind"]<len(kinds) and v["token"]<8192 and v["reportedWcid"]<1024 and
                v["ring"] in (0,2,4) and not v.pop("reserved") and v["submitUs"] and
                0<v["triesWritten"]<32 and v["hasPair"]<=1 and v["ok"]<=1 and
                (raw>>16==v["token"] and v["submitUs"]<=v["takeUs"]<=v["handledUs"] and
                 v["ok"]==((raw>>13)&3==0) if done else
                 not (raw or v["takeUs"] or v["reportedWcid"] or v["hasPair"] or v["ok"])),
                "Home channel completion does not match the submitted token or dequeue order")
        v.update(kind=kinds[v["kind"]],completed=done,hasPair=bool(v["hasPair"]) if done else None,
                 status=(raw>>13)&3 if done else None,count=raw&0x1fff if done else None)
        if out["version"]>=7:
            first,last,samples,initial,peak,at_free,retry,pages,prior,same,deferred=struct.unpack_from(
                "<2QI4BI2BH",data,82496+((v["serial"]-1)%128)*32)
            require(initial<=prior<=peak<=128 and peak==max(prior,at_free) and retry<=1 and
                    same<=prior and (not same or done and deferred) and
                    (not deferred or prior and deferred<samples) and
                    (not first or first>=v["submitUs"]) and (not last or last>=v["submitUs"]) and
                    (not at_free or done) and bool(peak)==bool(first) and
                    (v["kind"]=="PM0" and v["operation"] and samples or
                     not (first or last or samples or initial or peak or at_free or retry or pages)),
                    "Return RX2 observation does not match the PM0 ticket")
            if samples:
                v["rx2"]=dict(samples=samples,pagesBefore=pages,peakBeforeReceipt=prior,
                              samePollPeak=same if done else None,deferredChecks=deferred,
                              atSubmit=initial,peak=peak,atReceipt=at_free if done else None,
                              firstReadyUs=first or None,lastEmptyUs=last or None,softwareRetry=bool(retry))
        if v["kind"]=="echo":
            tag=v.pop("operation")
            v.update(run=tag>>16,seq=tag&65535)
            require(done and 0<v["run"]<=0xffffffff and v["seq"],"Echo TX missing measurement ID, sequence number or completion time")
    reasons=(None,"retiring","invalid","permission","backlog","window","delivery")
    states=("idle","waitDoze","protected","needWake","waitWake","confirmed","fault")
    for v in step_ring(data,out,"homeRx",out["homeRxs"],72256,128,"7Q2I4H8B",
                       "tag operation scanOp emptyPollUs edgeUs pollUs takeUs boot hwTick sn head wcid frameBytes "
                       "ring channel bss tid flags reject phy aggregation"):
        tag,flags=v.pop("tag"),v.pop("flags")
        run,seq=tag>>16,tag&65535
        require(v["takeUs"] and v["sn"]<4096 and (v["head"]<4096 or v["head"]==65535) and
                24<=v["frameBytes"]<=4096 and v["ring"] in (0,2,4) and v["wcid"]<1024 and v["bss"]<64 and
                (v["tid"]<16 or v["tid"]==255) and v["aggregation"]<=2 and v["reject"]<len(reasons) and
                flags>>4<len(states) and (0<run<=0xffffffff and seq if tag else v["reject"]),
                "Inconsistent home channel RX tick, sequence number or rejection reason")
        if out["version"]>=7:
            check,station,previous,tick,pages,bad,signal,has_tick,tid,reserved=struct.unpack_from(
                "<3Q3Ib3B",data,86592+((v["serial"]-1)%128)*40)
            require(not reserved and has_tick<=1 and (not has_tick or previous) and
                    (tid<16 or tid==255) and max(check,station,previous)<=v["takeUs"] and
                    (not tag or not v["reject"] or v["reject"]>=3),
                    "Home channel RX2 observation does not match dequeue order or rejection tag")
            v["context"]=dict(emptyCheckUs=check or None,stationSubmitUs=station or None,
                              previousDataUs=previous or None,previousTick=tick if has_tick else None,
                              previousTid=tid if previous and tid!=255 else None,
                              pagesBefore=pages,malformedBefore=bad,signal=signal)
        v.update(run=run,seq=seq,power=states[flags>>4],reject=reasons[v["reject"]],
                 retry=bool(flags&2),group=bool(flags&4),moreData=bool(flags&8),
                 hwTick=v["hwTick"] if flags&1 else None,head=None if v["head"]==65535 else v["head"])


def cost_probe(data):
    require(isinstance(data,bytes) and len(data)>=4,"Missing hardware probe header")
    version=struct.unpack_from("<I",data)[0]
    sizes={2:47144,3:51240,4:51240,5:57392,6:82496,7:91712,8:94792,9:94792+256*64}
    require(version in sizes,"Unknown hardware probe version")
    extended=version>=3
    peak=version>=4
    out=timing_header(data,sizes[version]//4,
                      "version generation commands frames lost mismatches offHits onHits",version)
    out["rtsHits"],out["interrupted"]=struct.unpack_from("<2I",data,51232 if extended else 47136)
    if version>=5:
        out["guards"],reserved=struct.unpack_from("<2I",data,51240)
        require(not reserved,"Invalid reserved field in the hardware protection ring")
        guard_rows(data,out,51248)
    if version>=9:
        out["misses"]=struct.unpack_from("<I",data,91716)[0]
        for r in step_ring(data,out,"mtMiss",out["misses"],94792,256,"5Q4I2H4B",
                           "id operation submitUs freeUs epoch boot session slot rawWord token reportedWcid "
                           "wcid alreadyPending depth triesWritten"):
            raw=r["rawWord"]
            r.update(status=(raw>>13)&3,count=raw&0x1fff)
            require(r["status"] and raw>>16==r["token"] and r["freeUs"]>=r["submitUs"],
                    "Invalid direct TX failure token or completion")
    if version>=8:
        out["tails"]=struct.unpack_from("<I",data,91712)[0]
        for r in step_ring(data,out,"mtTail",out["tails"],91720,64,"4Q4I",
                           "operation atUs oldestUs emptyUs boot channel pending resetWcid"):
            if r["oldestUs"]:
                r["headAgeUs"]=r["atUs"]-r["oldestUs"]
            if r["emptyUs"]:
                r["drainUs"]=r["emptyUs"]-r["atUs"]
    if version>=6:
        home_rows(data,out)
    for v in step_ring(data,out,"command",out["commands"],32,256,"6Q3I2H8B" if peak else "6Q4I8B",
                       "operation submitUs dmaUs replyUs doneUs sleptUs boot session status sleeps "
                       +("maxSleepUs " if peak else "")+
                       "kind ok sequence ring fromCh toCh wcid programmedCh"):
        if peak:
            maximum=v["maxSleepUs"]
            require(maximum<=v["sleptUs"] and (not maximum or v["sleeps"]) and
                    (maximum==65535 or v["sleptUs"]<=v["sleeps"]*maximum),
                    "Peak hardware command sleep exceeds total duration")
        times=[v[k+"Us"] for k in ("submit","dma","reply","done") if v[k+"Us"]]
        require(v["kind"] in STEP_CMD and v["ok"]<=1 and v["ring"] in (0,2,4)
                and v["sleeps"]<=1000 and v["sequence"]<16 and times==sorted(times),
                "Inconsistent command type, stage timing or poll count")
        if v["kind"] in (42,43):
            require(v["ok"] and not any(v[k] for k in ("submitUs","dmaUs","replyUs","sequence","sleeps")),
                    "Hardware response recorded for a cache hit")
        elif v["ok"]:
            require(v["submitUs"] and v["dmaUs"] and v["replyUs"] and v["doneUs"],"Missing command stage evidence")
        v["kind"]=STEP_CMD[v["kind"]]
    for v in step_ring(data,out,"hwPacket",out["frames"],32+256*72,512,"4Q3I2H4BI"+("2H4B" if extended else ""),
                       "id operation submitUs freeUs boot session rawWord token reportedWcid "
                       "wcid triesWritten ring flags visitRow"+
                       (" frameBytes reserveUs depth alreadyPending life64Tu txMode" if extended else "")):
        if extended:
            mode=v.pop("txMode")
            require(0<v["frameBytes"]<=1552 and 0<v["depth"]<=128 and v["alreadyPending"]<128 and
                    mode<=3 and v["life64Tu"]<128, "Direct TX descriptor or credit out of range")
            v.update(autoRate=bool(mode&1),aggregationAllowed=bool(mode&2))
        done=bool(v["flags"]&1)
        raw=v["rawWord"]
        require(v["id"] and v["submitUs"] and v["token"]<8192 and v["reportedWcid"]<1024
                and v["ring"] in (0,2,4) and 1<=v["triesWritten"]<=31 and v["flags"] in (0,1,3)
                and (raw>>16==v["token"] and v["freeUs"]>=v["submitUs"] if done else
                     not (raw or v["freeUs"] or v["reportedWcid"])), "Unicast does not match the hardware token")
        v.update(hasPair=bool(v["flags"]&2) if done else None,
                 status=(raw>>13)&3 if done else None,count=raw&0x1fff if done else None)
    return out


def visit_probe(data):
    base=32+1024*32+2048*40
    extended=isinstance(data,bytes) and len(data)==base+4096*48
    tim=extended and struct.unpack_from("<I",data)[0]==3
    out=timing_header(data,(base+4096*(48 if extended else 40))//4,
                      "version generation marks txCount rxCount orphans mismatches overwritten",
                      3 if tim else 2 if extended else 1)
    offset=32

    def ring(name,count,cap,wire,fields):
        nonlocal offset
        layout=struct.Struct("<"+wire)
        names=fields.split()
        total=out[count]
        out[name]=[]
        for i in range(max(0,total-cap),total):
            r=dict(zip(names,layout.unpack_from(data,offset+(i%cap)*layout.size)))
            require(r["boot"] and (name!="tx" or r["operation"]), "Missing device generation or visit ID")
            r["serial"]=i+1
            out[name].append(r)
            yield r
        offset+=layout.size*cap

    for v in ring("mark","marks",1024,"QQII8B",
                  "atUs operation boot value stage point fromCh toCh wcid sequence ring detail"):
        require(v["stage"]<len(VISIT_STAGE) and v["point"]<len(VISIT_POINT)
                and v["ring"] in (0,2,4), "MT7922 visit event out of range")
        v["stage"]=VISIT_STAGE[v["stage"]]
        v["point"]=VISIT_POINT[v["point"]]
        if v["point"]=="mark" and v["stage"] in ("tuned","listening") and v["detail"]==1:
            # Times within one event differ by much less than half a wrap. Keep the original deadline even if tuning finishes late.
            delta=(v["value"]-v["atUs"]+2**31)%2**32-2**31
            v["stopUs" if v["stage"]=="tuned" else "returnByUs"]=v["atUs"]+delta
        if v["stage"]=="closed" and v["value"]:
            require(extended and v["operation"] and v["point"]=="mark" and v["value"] in (1,2),
                    "RX2 observation at PM0 confirmation out of range")
        if v["stage"]=="hold5":
            require(extended and v["operation"] and v["point"]=="mark" and 0<v["value"]<=300000 and
                    v["fromCh"]>=36 and v["toCh"]>=36,"Inconsistent 5 GHz aggregation retention record")
        if v["stage"]=="reuse":
            channels=(v["fromCh"],v["toCh"],v["value"])
            require(v["point"]=="mark" and channels[0]!=channels[1] and
                    (all(1<=ch<=14 for ch in channels) or all(36<=ch<=196 for ch in channels)),
                    "Direct same-band reuse event does not match the channel")
    for v in ring("tx","txCount",2048,"QQQIIHH4B",
                  "submitUs freeUs operation boot rawWord token reportedWcid wcid kind triesWritten flags"):
        flags=v.pop("flags")
        raw=v["rawWord"]
        done=bool(flags&1)
        require(v["kind"] in VISIT_TX and (not flags&4 or v["kind"]==3)
                and flags>>3 in (0,2,4) and v["token"]<8192 and v["reportedWcid"]<1024
                and 1<=v["triesWritten"]<=31, "MT7922 TX parameter out of range")
        require((raw>>16==v["token"] and v["freeUs"]>=v["submitUs"]) if done else
                not (raw or v["freeUs"] or v["reportedWcid"] or flags&~4), "Inconsistent MT7922 token or completion time")
        v.update(kind="PM1" if flags&4 else VISIT_TX[v["kind"]],completed=done,
                 hasPair=bool(flags&2) if done else None,ring=flags>>3 if done else None,
                 status=(raw>>13)&3 if done else None,count=raw&0x1fff if done else None)
        if not done:
            for name in ("freeUs","rawWord","reportedWcid"):
                v[name]=None
    for v in ring("rx","rxCount",4096,"QQQIIH6B"+("2H4B" if extended else ""),
                  "takeUs dispatchUs operation boot hwTick wcid channel stage ring flags bss address"+
                  (" sn frameBytes phy aggregation tid reserved" if extended else "")):
        flags=v.pop("flags")
        address=v.pop("address")
        require(v["stage"]<len(VISIT_STAGE) and address>>2<len(VISIT_POINT) and flags>>4<len(VISIT_RX)
                and v["ring"] in (0,2,4) and v["wcid"]<1024 and v["bss"]<64 and
                v["takeUs"]<=v["dispatchUs"], "MT7922 per-frame RX evidence out of range")
        v.update(kind=VISIT_RX[flags>>4],stage=VISIT_STAGE[v["stage"]],point=VISIT_POINT[address>>2],
                 addressType=address&3,hasTick=bool(flags&1),retry=bool(flags&2),duplicate=bool(flags&8),
                 queuedUs=v["dispatchUs"] if flags&4 else None)
        if extended:
            phy=v.pop("phy")
            agg=v.pop("aggregation")
            hint=v.pop("reserved")
            if tim and v["kind"]=="apBeacon":
                require(hint<=2,"Home AP beacon buffering hint out of range")
                v["timSet"]=(None,False,True)[hint]
            else:
                require(not hint,"Buffering hint on a non-beacon or legacy record")
            require(phy<64 and agg<=2 and
                    ((v["sn"]<4096 and 24<=v["frameBytes"]<=4096 and (v["tid"]<16 or v["tid"]==255))
                     if v["kind"]=="local" else
                     (v["sn"]==65535 and v["tid"]==255 and not (phy or agg or v["frameBytes"]))),
                    "Inconsistent direct RXD sequence number or PHY fields")
            if v["sn"]==65535:
                v["sn"]=None
            if v["tid"]==255:
                v["tid"]=None
            v.update(rxPhy=(None,"HT","VHT","HE")[phy&3],rxStreams=(phy>>4) or None,
                     rxWidthMHz=20<<((phy>>2)&3) if phy&3 else None,ampdu=(None,False,True)[agg])
    require(offset==len(data),"Visit ring length mismatch")
    return out


def air_probe(data):
    out=timing_header(data,12+32*11,
        "version generation local retry duplicate delivered u2m retryU2m duplicateU2m withTime bssOne away")
    out["frame"],end=timing_ring(data,48,out["local"],32,
        "at tick hasTick channel bss wcid addressType phase flags size atHi")
    require(end==len(data),"MT7922 direct RX field count mismatch")
    for row in out["frame"]:
        require(row["addressType"]<4 and row["phase"]<=6 and row["hasTick"]<=1 and row["channel"]<=255
                and row["bss"]<64 and row["flags"]<8 and row["wcid"]<1024, "MT7922 RX evidence field out of range")
    return out


def radio_snapshot(data):
    """MT7922 scan diagnostics. Stage times start at slice scheduling. Bucket IDs count 100 ms intervals since boot."""
    sizes = {1: 3400, 2: 5500, 3: 6004, 4: 6656, 5: 8120}
    require(isinstance(data, bytes) and len(data) in sizes.values(), "Invalid radio diagnostic length")
    header = "version generation tick link home interval".split()
    out = dict(zip(header, struct.unpack_from("<6I", data)))
    version = out["version"]
    require(sizes.get(version) == len(data), "Invalid radio diagnostic version")
    names = """serial link home channel mode names cursor token ageUs startTick flags enterUs sentUs
               terminalUs eventUs drainUs homeUs wakeUs ackUs pollGapUs
               fwSize fwVersion fwState fwCompleted fwEntries fwChannel fwIdle fwScan""".split()
    firmware = names[-8:]
    if version >= 2:
        names += """cancelPrevPollUs checked checkedUs ready0 ready2 ready4 eventLane eventRank
                    drainWaits drainLane drainReason stale pmCount pmStatus pmPaired""".split()
    if version >= 3:
        names += ["waitUs", "initialHomeUs"]
    if version >= 4:
        names += ["holdUs"]
    if version >= 5:
        names += ["pathUs", "switchUs"]
    segment = struct.Struct(f"<{len(names)}I")
    for i, name in enumerate(("first", "expired", "recent")):
        r = dict(zip(names, segment.unpack_from(data, 24+segment.size*i)))
        if not r["serial"]:
            require(not any(r.values()), "Empty slice contains diagnostic data")
            out[name] = {}
            continue
        flags = r["flags"]
        # One slice may receive scan completion and then time out while draining. Cancellation can precede firmware completion.
        require(flags < 512 and flags & 384 != 384 and (flags & 127) in (0, 1, 3, 7, 15, 31, 63, 127)
                and (name != "expired" or flags & 256) and r["token"] < 128 and r["mode"] in (1, 2)
                and r["channel"] and r["home"] and r["names"] <= 4 and r["link"],
                "Invalid radio slice stage")
        last = r["enterUs"]
        for bit, field in enumerate(("sentUs", "eventUs", "drainUs", "homeUs", "wakeUs", "ackUs")):
            if flags & (1 << bit):
                require(r[field] >= last, "Radio slice time moved backwards")
                last = r[field]
            else:
                require(not r[field], "Timestamp recorded for a radio stage that never ran")
        require((r["terminalUs"] >= r["sentUs"] if flags & 384 else not r["terminalUs"]),
                "Cancellation time disagrees with slice state")
        matched = r["fwEntries"] == r["fwCompleted"] == 1 and r["fwState"] == 7 and r["fwChannel"] == r["channel"]
        require((r["fwSize"] in (348, 476) if flags & 2 else not any(r[k] for k in firmware))
                and (matched or not r["fwIdle"]) and (not r["fwScan"] or
                     (matched and r["fwVersion"] == 4 and r["fwSize"] == 476)), "Inconsistent scan completion details")
        if version >= 2:
            radio_queue(r)
        if version >= 3:
            require(r["initialHomeUs"] <= r["waitUs"] and (not r["cursor"] or not r["waitUs"]),
                    "First-slice wait disagrees with scan position")
        if version >= 4:
            require(not r["holdUs"] or (flags & 8 and r["holdUs"] <= r["homeUs"] - r["drainUs"]),
                    "Timing register write exceeds return interval")
        if version >= 5:
            total = r["pathUs"] + r["switchUs"] + r["holdUs"]
            require(not total or (flags & 8 and total <= r["homeUs"] - r["drainUs"]),
                    "Combined return stages exceed the measured duration")
        out[name] = r
    fields = """tick hostGapUs macGap awayMaxUs wakeMaxUs polls raw bigRaw bad bigBad fcs integrity shape beacons timSet
                timClear down big accepted bigAccepted blocked filtered dropped retry more txOk pmSent
                pmOk starts events homes paired weakest""".split()
    layout = "<5I28H"
    if version >= 2:
        fields += """serviceGapUs bigGapUs bigMacGap bigAtUs rx0 rx2 rx4 edgePolls fullPolls
                     pausedPolls bigFlags bigStamped wakeQueueUs wakeAtUs pmResults pmCount pmStatus pmPaired""".split()
        layout += "4I8H2I4H"
    if version >= 3:
        fields += ["gapAtUs", "pnStep", "seqStep", "gapFlags"]
        layout += "2I2H"
    if version >= 4:
        fields += ["holdMaxUs", "retrySpanUs", "resumePnStep", "resumeSeqStep", "sameRetries"]
        layout += "3I2H"
    if version >= 5:
        fields += [side+k for side in ("left", "right") for k in RX_POINT]
        fields += ["verifiedPhases", "repeatPhases", "retryOrigin", "retryTrail", "pathMaxUs", "switchMaxUs"]
        layout += "3Hb3B3Hb3B4H2I"
    sample = struct.Struct(layout)
    base = 24+3*segment.size
    bins = []
    for i in range(40):
        b = dict(zip(fields, sample.unpack_from(data, base+sample.size*i)))
        if not any(b.values()):
            continue
        tick = b["tick"]
        require(tick % 40 == i and (out["tick"]-tick) % 2**32 < 2**31, "Invalid radio interval ID")
        if (out["tick"]-tick) % 2**32 >= 40:
            continue
        total = sum(b[k] for k in ("accepted", "blocked", "filtered", "dropped"))
        require(b["bigBad"] <= min(b["bad"], b["bigRaw"]) and max(b["bad"], b["bigRaw"]) <= b["raw"]
                and min(65535, b["timSet"]+b["timClear"]) <= b["beacons"]
                and b["bigAccepted"] <= min(b["accepted"], b["big"]) and b["big"] <= b["down"]
                and min(65535, total) == b["down"] and b["paired"] <= 1 and (b["paired"] or not b["macGap"]),
                "Invalid radio interval RX count")
        if version >= 2:
            require(b["bigStamped"] <= b["bigAccepted"] and b["bigFlags"] < 32 and b["bigAtUs"] < 100000
                    and (b["bigStamped"] if b["bigFlags"] & 1 else not b["bigMacGap"])
                    and (b["bigAccepted"] if b["bigGapUs"] else not (b["bigAtUs"] or b["bigFlags"])),
                    "Invalid radio timing for large frames")
            check_pm(b, b["pmResults"])
            require(b["wakeQueueUs"] <= b["wakeMaxUs"] and b["wakeAtUs"] < 100000
                    and b["pmOk"] <= b["pmResults"]
                    and (b["pmResults"] or not (b["wakeMaxUs"] or b["wakeAtUs"])), "Invalid PM0 stage timing")
            b["wakeReceiptUs"] = b["wakeMaxUs"] - b["wakeQueueUs"] if b["pmResults"] else None
        if version >= 3:
            flags = b["gapFlags"]
            require(flags < 32 and b["gapAtUs"] < 100000 and b["seqStep"] < 4096
                    and (b["down"] if b["hostGapUs"] else not (flags or b["gapAtUs"]))
                    and (b["pnStep"] and b["accepted"] if flags & 1 else not (b["pnStep"] or b["seqStep"])),
                    "Downlink gap disagrees with the sequence record")
        if version >= 4:
            require(not b["holdMaxUs"] or (b["homes"] and b["holdMaxUs"] <= b["awayMaxUs"]),
                    "Timing register write time disagrees with the return interval")
            # A retry streak may start in an earlier bucket and exceed the retry count in this bucket.
            chain = b["sameRetries"] > 0
            require((not chain or (flags & 8 and not flags & 1))
                    and (chain or not (b["retrySpanUs"] or b["resumePnStep"])) and b["resumeSeqStep"] < 4096
                    and (b["accepted"] if b["resumePnStep"] else not b["resumeSeqStep"]),
                    "Retry and recovery sequence numbers disagree")
        if version >= 5:
            radio_edges(b)
        bins.append(b)
    out["bins"] = sorted(bins, key=lambda b: (out["tick"]-b["tick"]) % 2**32, reverse=True)
    return out


def first_boot(data):
    boot = snapshot(data, MTK_BOOT)
    missing = 0xffffffff
    stamps = [boot[k] for k in BOOT_TIMES if boot[k] != missing]
    require(boot["owner"] <= 2 and boot["initialMaster"] <= 1 and boot["revision"] <= 255 and
            boot["chip"] <= 0xffff and (boot["dmaFlags"] == missing or boot["dmaFlags"] <= 15) and
            all(boot[k] == missing or boot[k] <= 7 for k in ("fwState", "resetState", "before", "ready"))
            and stamps == sorted(stamps), "Invalid initial attach register or timing record")
    return boot


def boot_summary(boot):
    missing = 0xffffffff
    def value(name):
        return "unsampled" if boot[name] == missing else str(boot[name])
    owner = ("unsampled", "firmware", "host")[boot["owner"]]
    text = (f"Before initial attach, owner {owner}, bus master {boot['initialMaster']}, DMA flags {value('dmaFlags')}, "
            f"chip 0x{boot['chip']:04x}, revision 0x{boot['revision']:02x}."
            f" Firmware state at first read {value('fwState')}, after reset {value('resetState')}, before download {value('before')}, "
            f"after startup {value('ready')}.")
    names = ("first read", "take ownership", "read firmware", "verify chip", "return to firmware", "retake ownership", "start reset",
             "finish reset", "verify ROM", "enable bus mastering", "enable DMA", "before download", "N9 ready")
    steps = [f"{name} {boot[key]}" for key, name in zip(BOOT_TIMES, names) if boot[key] != missing]
    if steps:
        text += "\nInitial attach offsets (us)  " + ", ".join(steps) + "."
    if boot["dmaUs"] == missing:
        text += " DMA enablement not yet confirmed."
    return text


def children(parent, kind=None):
    return [v for v in parent.get("IORegistryEntryChildren", []) if isinstance(v, dict) and
            (not kind or v.get("IOObjectClass") == kind)]


def interface(service):
    parents = children(service, "WhateverAirController")
    if len(parents) != 1:
        return None
    net, bsd = children(parents[0], "WhateverAirInfra"), children(parents[0], "WhateverAirBSD")
    if len(net) != 1 or len(bsd) != 1 or net[0].get("IO80211InterfaceRole") != "Infrastructure":
        return None
    name = net[0].get("IOInterfaceName")
    if isinstance(name, str) and re.fullmatch(r"en[0-9]{1,10}", name) and bsd[0].get("BSD Name", name) == name:
        return name
    return None


def evaluate(report, loaded, devices):
    def bound(identifier, expected):
        rows = [line.upper().split() for line in loaded.splitlines() if identifier in line.split()]
        return len(rows) == 1 and expected in rows[0]

    result = dict(candidate=report["inputs_sha256"][:12], stage=STAGE, state="not-loaded")
    spec = target(report)
    identifier = spec["bundle"]
    pci = ((0x14c3, 0x7922), (0x14c3, 0x0616), (0x0b48, 0x7922)) if spec == MT7922 else (
        (spec["vendor"], spec["device"]),)
    matches = [d for d in devices if isinstance(d, dict) and d.get("IOObjectClass") == "IOPCIDevice" and
               any(d.get("vendor-id") == struct.pack("<I", v) and d.get("device-id") == struct.pack("<I", p)
                   for v, p in pci) and
               d.get("class-code") == b"\0\x80\x02\0"]
    require(len(matches) == 1, "Expected exactly one matching PCIe device")
    owners = [c for c in children(matches[0]) if c.get("IOMatchCategory") == "IODefaultMatchCategory"]
    if any(c.get("CFBundleIdentifier") != identifier for c in owners):
        return dict(result, state="other-driver")
    if not any(identifier in line.split() for line in loaded.splitlines()):
        return result
    if not bound(identifier, report["uuid"]):
        return dict(result, state="different-package")
    require(bound("com.apple.iokit.IOPCIFamily", report["pci_uuid"]) and
            all(bound(k, v) for k, v in report["native_uuids"].items()), "Loaded component does not match the verified system version")
    if not owners:
        return dict(result, state="unbound")
    require(len(owners) == 1 and owners[0].get("IOObjectClass") == spec["service"],
            "Unexpected device ownership")
    s = owners[0]
    countries = report["region"]["channels_by_country"]
    require(s.get("WAInput") == report["inputs_sha256"] and s.get("WAStage") == STAGE and
            s.get("WACountry") in countries and s.get("WAIndoor") == 1, "Driver identity or region does not match this package")
    if "mode" in report:
        require(report["mode"] in MODES and s.get("WASchedule") == report["mode"], "Scheduling mode does not match the selected package")
        result["mode"] = report["mode"]
    result.update(state="starting", native=s.get("WANativeStep"), publish=s.get("WAPublishStep"),
                  step=s.get("WADeviceStep"), device=s.get("WADeviceResult"), gateFault=s.get("WAGateFault", 0))
    if s.get("WAFaultStep") not in (None, "none"):
        result.update(faultStep=s["WAFaultStep"], faultResult=s.get("WAFaultResult"))
    for k in ("native", "publish", "step", "device", "faultStep", "faultResult"):
        if k not in result:
            continue
        require(result[k] is None or (isinstance(result[k], str) and
                re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", result[k])), "Invalid driver stage field")
    hardware_ready = True
    if "WABoard" in s:
        split = "target" in report
        result["board"] = b = snapshot(s["WABoard"], SESSION if split else BOARD)
        mode = result.get("mode")
        require((mode in HT_MODES) == ("htMcs" in b), "Negotiation layout does not match this package")
        require((mode in VHT_MODES) == ("phyMode" in b), "Wide-channel negotiation layout does not match this package")
        require((mode in HE_MODES) == ("heRxMcs" in b), "HE negotiation layout does not match this package")
        if mode in HT_MODES:
            require(b["wmm"] <= 1 and b["htMcs"] < 256 and (not b["htMcs"] or b["wmm"])
                    and max(b["txBa"], b["rxBa"]) < 256
                    and (not b["txBa"] or (b["htMcs"] and mode != "ht20-single"))
                    and (not b["rxBa"] or (b["htMcs"] and mode in ("ht20", *VHT_MODES))),
                    "Inconsistent negotiation result, enabled direction or TID range")
        if mode in VHT_MODES:
            require(b["phyMode"] <= 3 and b["widthMHz"] in (0, 20, 40, 80, 160)
                    and b["streams"] <= 2 and b["htMcs2"] < 256
                    and b["vhtRxMcs"] <= 0xffff and b["vhtTxMcs"] <= 0xffff,
                    "Invalid channel width or spatial stream negotiation fields")
        if mode in HE_MODES:
            require(b["heRxMcs"] <= 0xffff and b["heTxMcs"] <= 0xffff
                    and b["bssColor"] <= 63 and b["txBudget"] <= 64
                    and b["rxHe"] <= b["rxQos"],
                    "Invalid HE negotiation or TX budget fields")
        # Initial attach records persist across runtime snapshots, including before native interface creation and during isolation.
        if spec["diagnostics"] == "mt7922" and "WAMT7922Boot" in s:
            result["firstBoot"] = first_boot(s["WAMT7922Boot"])
        if b["isolated"]:
            return dict(result, state="isolated")
        if spec["diagnostics"] == "mt7922":
            hardware = b
            if split:
                if "WAMT7922" not in s:
                    return dict(result, state="updating")
                hardware = snapshot(s["WAMT7922"], MTK)
                if hardware["generation"] != b["generation"]:
                    return dict(result, state="updating")
                result["hardware"] = hardware
            if hardware["rollback"]:
                return dict(result, state="isolated")
            hardware_ready = hardware["msi"] and hardware["ready"] in (3, 7) and not hardware["error"]
    if result["gateFault"]:
        return dict(result, state="gate-fault")
    if result["native"] != "complete" or result["publish"] != "submitted":
        return dict(result, state="startup-failed")
    if not all(x in s for x in ("WABoard", "WAStation", "WATraffic")):
        return result
    if "dynamic_power_disabled" in report:
        disabled = s.get("WADynamicPowerDisabled", 0)
        require(type(disabled) is int and disabled in (0, 1) and bool(disabled) is report["dynamic_power_disabled"],
                "Driver and test package disagree on the dynamic power-save build option")
        result["dynamicPowerDisabled"] = disabled
    if not (s.get("WANativeLayout") == 255 and s.get("WANativeGateChecks") == 31 and
            s.get("WANativeLinked") == 1 and s.get("WANativePair") == 127 and not s.get("WANativeHeld")):
        return dict(result, state="native-fault")
    n = snapshot(s["WAStation"], FRONT)
    traffic = snapshot(s["WATraffic"], TRAFFIC_PULL if report.get("tx_pull") else TRAFFIC)
    if not (n["generation"] == b["generation"] == traffic["generation"]):
        return dict(result, state="updating")
    if "mode" in result and n["authorized"] and result.get("hardware") and b["online"]:
        require(result["hardware"].get("irqActive") == int(result["mode"] in MSI_MODES),
                "Runtime interrupt state disagrees with the build mode")
    if report.get("event_probe"):
        if result.get("mode") == "discovery":
            if "WADiscoveryProbe" not in s:
                return dict(result, state="probe-missing")
            discovery = snapshot(s["WADiscoveryProbe"], DISCOVERY)
            require(not report.get("awdl_data") or discovery["version"] >= 4, "Direct queue diagnostics missing for this version")
            if discovery["generation"] != n["generation"]:
                return dict(result, state="updating")
            require(discovery["stage"] <= 8 and discovery["slots"] <= 32 and discovery["step"] <= 255
                    and discovery["lastWindow"] <= 65535 and discovery["lastChannel"] <= 255
                    and discovery["presence"] <= 63 and discovery["psfSize"] <= 2304
                    and max(discovery["onceSize"], discovery["autoSize"]) <= 2304
                    and max(discovery[k] for k in ("manager","linked","enabled","bound")) <= 1
                    and discovery.get("nameAtCreate",0) <= 1 and discovery.get("dataUp",0) <= 1,
                    "Invalid AWDL diagnostic layout or values")
            result["discovery"] = discovery
            if discovery["version"]>=8:
                reasons=("awayTx","awayPeer","awayAnnounce")
                require(discovery["awayRequests"] == sum(discovery[k] for k in reasons) % 2**32,
                        "Inconsistent source counts for connected off-channel visits")
            if discovery["version"]>=7:
                causes=("rxWrongChannel","rxTransition","rxUnproven")
                require(discovery["rxRadio"] == sum(discovery[k] for k in causes) % 2**32
                        and discovery["awayLastChannel"]<=255, "Inconsistent direct residency diagnostics")
            if discovery["version"]>=5:
                require(discovery["rxCandidate"] == sum(discovery[k] for k in ("rxLocal","rxGroup","rxOther")) % 2**32
                        and max(discovery["txLastChannel"],discovery["rxLastChannel"])<=255,
                        "Inconsistent direct RX classification or channel")
                if spec["diagnostics"]=="mt7922":
                    if "WAMT7922Direct" not in s:
                        return dict(result, state="probe-missing")
                    raw=snapshot(s["WAMT7922Direct"],MTK_DIRECT)
                    if raw["generation"]!=n["generation"]:
                        return dict(result, state="updating")
                    # Device counters restart on hardware reset. Frontend counters survive address changes and power cycles. Compare them separately.
                    require(raw["candidates"] == (raw["unicast"]+raw["group"]) % 2**32
                            and max(raw["lastFlags"],raw["lastChannel"],raw["lastGroups"])<=255,
                            "Inconsistent MT7922 direct RX classification or descriptor")
                    result["mtDirectProbe"]=raw
            if report.get("awdl_timing"):
                checks=[("WAAwdlClock","clockProbe",clock_probe),("WAAwdlMonitor","monitorProbe",monitor_probe)]
                if report.get("awdl_evidence"):
                    checks.append(("WAAwdlEvidence","evidenceProbe",evidence_probe))
                if report.get("awdl_step0"):
                    checks.extend((("WAAwdlStep","stepProbe",step_probe),
                                   ("WAAwdlSequence","sequenceProbe",sequence_probe)))
                if spec["diagnostics"]=="mt7922":
                    checks.append(("WAMT7922Air","mtAirProbe",air_probe))
                    if report.get("awdl_phase_b"):
                        checks.append(("WAMT7922Visit","mtVisit",visit_probe))
                    if report.get("awdl_step0"):
                        checks.append(("WAMT7922Step","mtStep",cost_probe))
                decoded={}
                for name,field,decode in checks:
                    if name not in s:
                        return dict(result,state="probe-missing")
                    values=decode(s[name])
                    if values["generation"]!=n["generation"]:
                        return dict(result,state="updating")
                    decoded[field]=values
                if report.get("awdl_phase_b"):
                    c1,c2=report.get("awdl_phase_c1"),report.get("awdl_phase_c2")
                    expected=5 if c1 and c2 else 4 if c2 else 3 if c1 else 2
                    pair=decoded["clockProbe"]["version"],decoded["monitorProbe"]["version"]
                    require(pair==(3,expected) or (expected==5 and pair==(4,6)),
                            "Window callback or monitor differs from the candidate version")
                result.update(decoded)
        if report.get("wcl_probe"):
            if "WAWclProbe" not in s:
                return dict(result, state="probe-missing")
            if "WARoam" in s:
                result["roam"] = roam_probe(s["WARoam"])
            wcl = snapshot(s["WAWclProbe"], WCL)
            if wcl["generation"] != n["generation"]:
                return dict(result, state="updating")
            require(not (wcl["btVersions"] & ~14 or wcl["btClasses"] & ~31 or wcl["btIndices"] & ~1023)
                    and wcl["txDisabled"] <= 1 and wcl["linkRefused"] <= 1 and wcl["window"] < 64,
                    "System policy snapshot outside the verified range")
            if wcl["version"] >= 2:
                require(wcl["hotCount"] <= 7 and wcl["rtsRequested"] <= 2347 and
                        wcl["longAttempts"] <= 255 and wcl["rtsApplied"] <= 2347 and
                        all(wcl[key] <= 1 for key in ("settingValid", "roamLocked", "realtimeActive",
                                                     "powerRequested", "powerApplied")) and
                        (wcl["settingValid"] or not (wcl["powerApplied"] or wcl["rtsApplied"])),
                        "Roaming or power diagnostics disagree with the current configuration")
            if wcl["version"] >= 4:
                require(wcl["linkRefused"] == (wcl["rtsRefused"] | wcl["powerRefused"]),
                        "Inconsistent link option rejection flags")
                require(wcl["longRequested"] <= 255, "Long-frame retry request out of range")
                for option, maximum in (("rts", 2347), ("power", 1)):
                    code = wcl[option+"Status"]
                    setting = wcl[option+"ReplyTarget"]
                    require((setting <= maximum and bool(code) == bool(wcl[option+"Refused"]))
                            if wcl[option+"Replies"] else not (code or setting),
                            "Link configuration result disagrees with the response")
            result["wclProbe"] = wcl
        if "WAWakeProbe" not in s:
            return dict(result, state="probe-missing")
        wake = snapshot(s["WAWakeProbe"], WAKE)
        if wake["generation"] != n["generation"]:
            return dict(result, state="updating")
        require(wake["timedRx"] <= wake["timers"] <= wake["runs"] and
                wake["samples"] == sum(wake[k] for k in WAKE[9:14]) % 2**32, "Inconsistent wake statistics")
        result["wakeProbe"] = wake
        if "WAQueueProbe" not in s:
            return dict(result, state="probe-missing")
        queues = snapshot(s["WAQueueProbe"], QUEUE)
        if queues["generation"] != n["generation"]:
            return dict(result, state="updating")
        for stage in STAGES:
            require(queues[stage+"Samples"] == sum(queues[stage+k] for k in BINS), "Inconsistent queue latency sample count")
        result["queueProbe"] = queues
        if report.get("home_echo"):
            if "WAHomeEcho" not in s:
                return dict(result,state="probe-missing")
            echo=echo_probe(s["WAHomeEcho"])
            if echo["generation"]!=n["generation"]:
                return dict(result,state="updating")
            result["echoProbe"]=echo
        # Early MSI builds lack slice properties. Diagnostic builds with slices require the same publication generation as the frontend.
        if result.get("mode") in SLICED_MODES or "WAScanProbe" in s:
            if "WAScanProbe" not in s:
                return dict(result, state="probe-missing")
            scan = snapshot(s["WAScanProbe"], SCAN)
            if scan["generation"] != n["generation"]:
                return dict(result, state="updating")
            ended = sum(scan[k] for k in ("completed", "cancelled", "expired", "failed"))
            require(scan["wakeSamples"] <= scan["wakeOk"] + scan["wakeFailed"] <= scan["wakeSent"]
                    <= scan["returned"] <= ended <= scan["started"]
                    and scan["awaySamples"] <= scan["returned"]
                    and scan["txIntervals"] <= min(scan["homeTx"], scan["intervals"])
                    and scan["intervals"] <= scan["returned"] - scan["wakeSent"] + scan["wakeOk"],
                    "Inconsistent scan slice acceptance, return or TX counts")
            for stage in ("away", "wake"):
                require(scan[stage+"Samples"] == sum(scan[stage+k] for k in BINS), "Inconsistent scan latency sample count")
            result["scanProbe"] = scan
    if report.get("ba_probe"):
        if "WABaProbe" not in s or "WAMT7922Ba" not in s:
            return dict(result, state="probe-missing")
        ba = snapshot(s["WABaProbe"], BA)
        raw = snapshot(s["WAMT7922Ba"], MTK_BA)
        if not (ba["generation"] == raw["generation"] == n["generation"]):
            return dict(result, state="updating")
        check_ba(b, ba, raw)
        result.update(baProbe=ba, mtBaProbe=raw)
    if report.get("radio_probe"):
        if "WAMT7922Radio" not in s:
            return dict(result, state="probe-missing")
        radio = radio_snapshot(s["WAMT7922Radio"])
        if radio["generation"] != n["generation"]:
            return dict(result, state="updating")
        result["radioProbe"] = radio
    if report.get("duplex_probe"):
        if "WADuplexProbe" not in s:
            return dict(result, state="probe-missing")
        duplex = snapshot(s["WADuplexProbe"], DUPLEX)
        if duplex["generation"] != n["generation"]:
            return dict(result, state="updating")
        result["duplexProbe"] = duplex
    if report.get("address_probe"):
        if "WAAddressProbe" not in s:
            return dict(result, state="probe-missing")
        probe = snapshot(s["WAAddressProbe"], ADDRESS)
        if probe["generation"] != n["generation"]:
            return dict(result, state="updating")
        require(probe["applied"] in (0, 1, 2), "Invalid address type for the diagnostic package")
        result["addressProbe"] = probe
    masks = [n.pop("mask"+str(i)) for i in range(7)]
    result.update(front=n, traffic=traffic, unsupported=[i for i in range(199) if masks[i//32] & (1 << (i%32))])
    if not n["paired"] or n["state"] != 6 or not interface(s):
        return dict(result, state="pairing")
    if n["sleeps"] != n["wakes"]:
        return dict(result, state="sleep")
    if not n["enabled"]:
        return dict(result, state="off")
    if not (n["ready"] and b["online"] and hardware_ready):
        return dict(result, state="recovering")
    if not n["authorized"]:
        return dict(result, state="joining" if n["joining"] else "disconnected")
    require(n["protection"] in (1, 2) and n["channel"] in countries[s["WACountry"]] and
            n["session"] and n["connects"] and b["links"] and b["first"] and
            (n["protection"] == 1 or (b["pair"] and b["group"])), "Link state conflicts with authorization evidence")
    return dict(result, state="link-pending" if traffic["flags"] or n.get("linkPending") else "linked")


def capture(*cmd, optional=False):
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              check=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError) as err:
        if optional:
            return b""
        raise ValueError("Cannot read " + Path(cmd[0]).name) from err


def address_flags(ifaddr, packet):
    try:
        addr = ipaddress.IPv4Address(ifaddr.decode("ascii").strip())
    except (UnicodeError, ValueError):
        return False, False
    if addr.is_link_local or addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return False, False
    answer = re.search(rb"(?m)^\s*yiaddr\s*=\s*([0-9.]+)\s*$", packet)
    return True, bool(answer and answer[1] == str(addr).encode("ascii"))


def read_media(fd, name, command):
    # 25G332 x86_64 uses four-byte alignment for ifmediareq. Query count and status only, without passing a user buffer.
    layout = struct.Struct("=16siiiiiQ")
    try:
        data = fcntl.ioctl(fd, command, layout.pack(name.encode("ascii"), 0, 0, 0, 0, 0, 0))
    except OSError as err:
        return {"errno": err.errno}
    _, selected, _, status, active, count, _ = layout.unpack(data)
    return dict(count=count, valid=bool(status & 1), active=bool(status & 2),
                selected80211=(selected & 0xe0) == 0x80, active80211=(active & 0xe0) == 0x80)


def link_evidence(name):
    require(re.fullmatch(r"en[0-9]{1,10}", name), "Invalid interface name")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
            media = read_media(control.fileno(), name, 0xc02c6938)
            extended = read_media(control.fileno(), name, 0xc02c6948)
    except OSError as err:
        media = extended = {"errno": err.errno}
    # Keep only the Active bit from the dynamic store. Distinguish missing entries, read failures and explicit link down.
    try:
        out = subprocess.run(["/usr/sbin/scutil"], input=f"show State:/Network/Interface/{name}/Link\n",
                             text=True, capture_output=True, check=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    value = re.search(r"(?m)^\s*Active\s*:\s*(TRUE|FALSE)\s*$", out)
    return dict(media=media, xmedia=extended, active=value[1] == "TRUE" if value else None,
                missing="No such key" in out)


def loading(report):
    require(platform.release().split(".")[0]=="25", "Requires macOS Tahoe 26.x")
    return capture("/usr/bin/kmutil", "showloaded", "--list-only").decode()


def radio_clock(clock=time):
    """Map capture wall time to the driver boot clock. The read interval preserves call jitter."""
    raw = getattr(clock, "CLOCK_UPTIME_RAW", None)
    if raw is None:
        return None
    try:
        before = clock.clock_gettime_ns(raw)
        wall = clock.time_ns()
        after = clock.clock_gettime_ns(raw)
    except (OSError, ValueError):
        return None
    if after < before:
        return None
    return dict(wallUs=wall//1000, beforeUs=before//1000, afterUs=(after+999)//1000)


def observe(report, listing):
    spec = target(report)
    pci = "pci%x,%x" % (spec["vendor"], spec["device"])

    def sample():
        raw = capture("/usr/sbin/ioreg", "-a", "-r", "-l", "-n", pci, "-d", "4")
        devices = plistlib.loads(raw)
        result = evaluate(report, listing, devices)
        if "clockProbe" in result:
            result["clockProbe"]["clock"]=radio_clock()
        if "radioProbe" in result:
            result["radioProbe"]["clock"] = radio_clock()
        if result["state"] == "linked" or ("addressProbe" in result and result["state"] in
                                             ("disconnected", "joining", "link-pending", "off")):
            name, = [name for device in devices for c in children(device, spec["service"])
                     if c.get("WAInput") == report["inputs_sha256"] for name in (interface(c),) if name]
            return result, name
        return result, None

    for _ in range(4):
        result, name = sample()
        if name:
            evidence = link_evidence(name) if "addressProbe" in result else None
            if result["state"] == "linked":
                address, lease = address_flags(
                    capture("/usr/sbin/ipconfig", "getifaddr", name, optional=True),
                    capture("/usr/sbin/ipconfig", "getpacket", name, optional=True))
            second, newer = sample()
            if newer == name and second["state"] == result["state"] and all(
                    second["front"].get(key) == result["front"].get(key)
                    for key in ("session", "linkUps", "linkDowns", "wakes")):
                if evidence is not None:
                    second["link"] = evidence
                if second["state"] != "linked":
                    return second
                n = second["front"]
                # The system may retain a stale lease after changing networks. Track the address, transaction and traffic independently.
                second.update(ipv4=address, leaseMatchesAddress=lease,
                              dhcpLease=bool(lease and result["front"]["dhcpAck"]),
                              twoWayIP=bool((n["tx4"] and n["rx4"]) or (n["tx6"] and n["rx6"])))
                return second
            result = dict(candidate=result["candidate"], stage=STAGE, state="updating")
        if result["state"] not in ("updating", "starting"):
            break
        time.sleep(0.15)
    return result


def save(path, data):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as file:
        json.dump(data, file, ensure_ascii=False, sort_keys=True)
        file.write("\n")
    Path(file.name).replace(path)


LABELS = {
    "not-loaded": "WhateverAir is not loaded", "other-driver": "Another driver owns the adapter",
    "different-package": "Another WhateverAir build is loaded. Check the boot entry and test package",
    "unbound": "Module loaded, waiting for a matching device", "updating": "Diagnostic snapshot updating",
    "starting": "Starting", "startup-failed": "Startup or system publication incomplete",
    "isolated": "Device isolated because resources could not be reclaimed safely. Save the results and avoid a live unload",
    "gate-fault": "System command queue error", "native-fault": "Native interface verification failed",
    "pairing": "System interface not paired yet", "sleep": "Sleeping", "off": "Wi-Fi off",
    "recovering": "Radio resetting or awaiting recovery", "joining": "Joining network",
    "disconnected": "Wi-Fi on, unassociated", "linked": "Authorized",
    "link-pending": "Authentication complete, retrying interface flags, output thread startup or link publication",
    "probe-missing": "Diagnostic probes enabled but no complete snapshot available",
}


def link_summary(n, unsupported):
    if n["version"] == 2 and 164 in unsupported:
        return ". Fast Lane settings rejected during this boot"
    if n["version"] < 3:
        return ""
    msg = f". Interface enumerations {n['enumCalls']}"
    if n["enumCode"]:
        msg += f", last result 0x{n['enumCode']:08x}"
    if n["fastLaneCalls"]:
        code = n["fastLaneCode"]
        # In this legacy diagnostic layout, the driver accepted two zero values only. Either switch set to true returned unsupported.
        mode = "disable" if not code else "enable" if code == 0xe00002c7 else "configure"
        msg += f". Fast Lane requests {n['fastLaneCalls']}, last operation {mode} "
        msg += f"returned 0x{code:08x}" if code else "succeeded"
    if n["fastLaneCalls"] or n["linkDoneCalls"]:
        msg += f". Link completion callbacks {n['linkDoneCalls']}"
        if n["linkDoneCode"]:
            msg += f", last result 0x{n['linkDoneCode']:08x}"
    return msg


def power_description(disabled):
    return "Dynamic power saving forced off at build time. Off-channel and return protection remain active." if disabled else "Dynamic power saving follows system requests."


def summary(result):
    msg = connection_summary(result)
    if "dynamicPowerDisabled" in result:
        msg += "\n" + power_description(result["dynamicPowerDisabled"])
        if result["dynamicPowerDisabled"]:
            wcl = result.get("wclProbe", {})
            if wcl.get("powerApplied") or wcl.get("powerOn") or wcl.get("powerReplyTarget"):
                msg += " Warning, power saving was enabled despite the build configuration."
    if "firstBoot" in result:
        msg += "\n" + boot_summary(result["firstBoot"])
    if "clockProbe" in result and "monitorProbe" in result:
        timeline=result["clockProbe"]
        monitor=result["monitorProbe"]
        packets="/".join(map(str,monitor["packets"])) if monitor["available"] else "unavailable"
        msg += (f"\nAWDL scheduled windows {timeline['slots']}, announcements {timeline['samples']}, "
                f"clock selections {timeline['changes']}. Peer sequence comparisons {monitor['compared']}, "
                f"differences {monitor['different']}. Infrastructure Wi-Fi BE/BK/VI/VO/RX packet totals {packets}.")
        if "schedule129" in monitor:
            seq=monitor["schedule129"]
            amounts="/".join(map(str,monitor["bytes"])) if monitor["available"] else "missing"
            msg+=(f"\nByte totals in the same order {amounts}. SET 129 accepted {seq['accepted']}, "
                  f"sequence changes including the first {seq['changes']}, rejected {seq['refused']}.")
        if "IfRate" in monitor:
            rates="/".join(str(monitor[k]) for k in RATE_KEYS) if monitor["available"] else "object unavailable"
            msg+=f"\nMonitor raw IfRate / IfTrRate / IfRatMax {rates}."
        if "afPosts" in monitor:
            msg+=(f"\nAnnouncement posts {monitor['afPosts']}, readback snapshots {monitor['afReads']}, "
                  f"SET 229 requests {monitor['afMasters']}. See the timeline for matches and offsets.")
        if "mtVisit" in result:
            v=result["mtVisit"]
            msg+=(f"\nVisit events {v['marks']}, submissions {v['txCount']}, dequeues {v['rxCount']}."
                  f" Unmatched completions {v['orphans']}, invalid {v['mismatches']}, pending overwritten {v['overwritten']}.")
        if "mtAirProbe" in result:
            rx=result["mtAirProbe"]
            msg += (f"\nMT7922 direct unicast frames addressed to this host {rx['local']}, U2M {rx['u2m']}, "
                    f"retry bit set {rx['retry']}, duplicates filtered by host {rx['duplicate']}.")
    a = result.get("discovery")
    if a:
        seen = a["seenLo"] | a["seenHi"] << 32
        accepted = a["acceptedLo"] | a["acceptedHi"] << 32
        def slots(start, end):
            return " ".join(str(AWDL_REQUESTS[i]) + ("" if accepted >> i & 1 else "?")
                            for i in range(start,end) if seen >> i & 1) or "none"
        steps = ("waiting for SET 94", "base class", "factory or attach", "start", "packet pool", "queues", "registration parameters", "registration", "published")
        msg += (f"\nAWDL creation attempts {a['creates']}, {steps[a['stage']]}, result 0x{a['createStatus']:08x}."
                f" Role {a['role']}, BSD {a['bound']}, controller {a['linked']}, manager {a['manager']}, event 503 count {a['activity']}."
                f"\nManager GET {slots(0,27)}, SET {slots(27,63)}. ? means no recorded success yet."
                f"\nEnabled {a['enabled']}, sync mode {a['mode']}, primary channel {a['primary']}, "
                f"sequence length {a['slots']}, step {a['step']}. Sync/one-shot/periodic template sizes {a['psfSize']}/{a['onceSize']}/{a['autoSize']} bytes."
                f"\nReady windows {a['ready']}, 41/43 posts {a['starts']}/{a['ends']}, off-channel skips {a['offHome']}."
                f" PSF/MI queued {a['psf']}/{a['mi']}, successful completions {a['sent']}, failures {a['failed']}."
                f" Valid announcements received {a['rx']}, forwarded to manager {a['rxPosted']}, synchronized {a['aligned']}.")
        if "rxPadded" in a:
            msg += (f"\nFrames with padding removed {a['rxPadded']}, mode 0 received {a['zeroModes']}, "
                    f"new sync template reused after switch {a['psfResumed']}.")
        if "advertisers" in a:
            msg += (f"\nNames filled at creation {a['nameAtCreate']}. SET 229 accepted {a['advertisers']}, "
                    f"automatic parent matches {a['parentAccepted']}, unpaired external addresses {a['unpaired']}, "
                    f"longest pairing {a['pairUs']} us. Clock sync rejected {a['alignRejected']}, "
                    f"oldest accepted sample {a['sampleAgeUs']} us."
                    f"\nSynchronized windows {a['syncedStarts']}, longest gap between starts in the same session {a['startGapUs']} us, "
                    f"gaps of at least 1025 ms {a['longGaps']}.")
        msg += (f"\nPeriodic announcement bitmap 0x{a['bitmap']:08x}, raw offset {a['offset']}."
                f" Last ready window {a['lastWindow']}, channel {a['lastChannel']}.")
        for side, label in (("On", "enable"), ("Off", "disable")):
            count = a[f"identity{side}Replies"]
            if count:
                msg += f" Direct interface {label} replies {count}, last result 0x{a[f'identity{side}Status']:08x}."
        if a["identityFailed"]:
            msg += f" Incomplete direct interface address changes {a['identityFailed']}."
        if a["refused"]:
            msg += (f"\nRejected requests {a['refused']}, last request {a['lastRefused']} returned 0x{a['lastCode']:08x}, "
                    f"borrowed template validation failures {a['badOwner']}.")
        if "dataUp" in a:
            msg += (f"\nDirect queue enabled {a['dataUp']}. Cache adds {a['cacheAdds']}, updates {a['cacheUpdates']}, "
                    f"deletes {a['cacheDeletes']}, event 51 posts {a['cachePosted']}, post failures {a['cachePostFailed']}."
                    f" Hardware entries ready {a['peerReady']}, rejected {a['peerRefused']}, "
                    f"context replies {a['contextReplies']}, recorded error 0x{a['contextStatus']:08x}."
                    f"\nUnicast announcements submitted {a['umiSent']}, confirmed {a['umiAck']}, failed {a['umiMiss']}, event 69 posts {a['umiPosted']}."
                    f"\nPackets pulled {a['txPulled']}, backpressure {a['txStalled']}, returned {a['txReturned']}."
                    f" Multicast submitted {a['groupSent']}, unicast submitted {a['dataSent']}, confirmed {a['dataAck']}, failed {a['dataMiss']}."
                    f" Expired {a['dataExpired']}, direct RX {a['dataRx']}, rejected {a['dataRxRejected']}."
                    f" Held by system {a['inputHeld']}, delivered {a['inputPosted']}, reclaimed {a['inputFreed']}."
                    "\nLink acknowledgments and system queue entries are separate counts. Confirm receipt on the destination and record the wait time.")
            if "txHtFrames" in a:
                msg += (f"\nTX announcements with HT {a['txHtFrames']}, VHT {a['txVhtFrames']}, neither {a['txNoPhy']}."
                        f" RX announcements with HT {a['rxHtFrames']}, VHT {a['rxVhtFrames']}, neither {a['rxNoPhy']}."
                        " A frame may contain both.")
            if "cacheLastUs" in a:
                msg += (f"\nCache add/update latency from 143 to 51, latest {a['cacheLastUs']} us, maximum {a['cacheMaxUs']} us, "
                        f"already withdrawn by the system {a['cacheAbandoned']}."
                        f" Unicast submissions on home channel {a['txHome']}, off-channel 2.4 GHz {a['txLow']}, 5 GHz {a['txHigh']}, "
                        f"last channel {a['txLastChannel']}.")
                if "mtDirectProbe" in result:
                    raw=result["mtDirectProbe"]
                    msg += (f"\nSince device boot, hardware candidates {raw['candidates']}, unicast {raw['unicast']}, "
                            f"multicast {raw['group']}, descriptor rejected {raw['malformed']}, key ownership rejected {raw['cipherDrops']}.")
                    if "rawHintOk" in raw:
                        msg += f" Raw frames with translation hints accepted {raw['rawHintOk']}, rejected {raw['rawHintRejected']}."
                msg += (f"\nCommon layer candidates {a['rxCandidate']}, local {a['rxLocal']}, multicast {a['rxGroup']}, "
                        f"other addresses {a['rxOther']}, last channel {a['rxLastChannel']}."
                        f" Metadata rejected {a['rxMetadata']}, session inactive {a['rxInactive']}, radio constraints {a['rxRadio']}, "
                        f"queue full {a['rxFull']}, decapsulation failed {a['rxDecap']}, duplicates {a['dataRetry']}."
                        f" Decapsulated outside a home window {a['rxHomePassive']}, rejected by system {a['inputRejected']}.")
                if "rxRetained" in a:
                    msg += (f" Outside standalone windows {a['rxRetained']}, off-channel RX {a['rxAway']}. Radio rejections by channel mismatch {a['rxWrongChannel']}, "
                            f"transition {a['rxTransition']}, unverified residency {a['rxUnproven']}."
                            f"\nConnected off-channel requests {a['awayRequests']}, ready {a['awayStarted']}, confirmed returns {a['awayHome']}, "
                            f"missed windows {a['awayMissed']}, PM failures {a['awayPmFailed']}."
                            f" Last target channel {a['awayLastChannel']}, longest hardware submission to return {a['awayMaxUs']} us.")
                if "txRequests" in a:
                    msg += (f"\nApple unicast pulls {a['txRequests']}, completed {a['txReported']}."
                            f" Connected visits for pending TX {a['awayTx']}, peer contact {a['awayPeer']}, announcements {a['awayAnnounce']}."
                            f"\nStandalone visits ready {a['soloReady']}, reused {a['soloReused']}, consecutive windows on the same channel {a['continuedWindows']}."
                            f" Standalone scan slices {a['interleavedScans']}, inter-slice windows {a['scanWindows']}.")
        else:
            msg += "\nCheck infrastructure Wi-Fi separately. Broadcast completions cannot establish peer reception. This build does not enable AirDrop file transfers."
    b = result.get("board", {})
    if "htMcs" in b and result.get("state") == "linked":
        def tids(mask):
            return ",".join(str(i) for i in range(8) if mask & (1 << i)) or "none"
        if "phyMode" in b:
            mode_names = ("legacy rates", "HT", "VHT", "HE")
            mname = mode_names[b["phyMode"]] if b["phyMode"] < len(mode_names) else str(b["phyMode"])
            phy = (f"{mname}{b['widthMHz']} (center {b['centerChannel']}, NSS {b['streams']})"
                   if b["phyMode"] else "legacy rates")
            if b["phyMode"] == 3 and "heRxMcs" in b:
                phy += f", HE RX/TX {b['heRxMcs']:#06x}/{b['heTxMcs']:#06x}"
                if b["bssColor"]:
                    phy += f", BSS Color {b['bssColor']}"
            elif b["phyMode"] >= 2:
                phy += f", VHT RX/TX {b['vhtRxMcs']:#06x}/{b['vhtTxMcs']:#06x}"
            elif b["htMcs"]:
                phy += f", HT MCS {b['htMcs']:#04x}/{b['htMcs2']:#04x}"
            if "txBudget" in b and b["txBudget"]:
                phy += f", TX in-flight limit {b['txBudget']}"
            he_part = f"HE {b['rxHe']}, " if "rxHe" in b else ""
            rate_line = (f"confirmed RX frames by mode {he_part}VHT {b['rxVht']}, 80 MHz {b['rxWide80']}, 40 MHz {b['rxWide40']}, "
                         f"two streams {b['rxTwoStream']}, HT20 {b['rxHt20']}")
        else:
            phy = f"HT20, MCS {tids(b['htMcs'])}" if b["htMcs"] else "legacy rates"
            rate_line = f"confirmed HT20 frames {b['rxHt20']}"
        evidence = (f"Frames with aggregation metadata {b['rxDetails']}, marked A-MPDU {b['rxAmpdu']}"
                    if b["rxDetails"] else "RX aggregation unknown, aggregation flag missing")
        msg += (f"\nNegotiated {phy}, WMM {'on' if b['wmm'] else 'off'}."
                f" Active block ack TX TIDs {tids(b['txBa'])}, RX TIDs {tids(b['rxBa'])}."
                f" TX requests {b['txRequest']}, established {b['txGranted']}, rejected or incompatible {b['txRefused']}, "
                f"response timeouts {b['txExpired']}. RX requests {b['rxRequest']}, established {b['rxGranted']}, rejected {b['rxRefused']}."
                f"\nQoS frames sent {b['txQos']}, eligible for aggregation {b['txEligible']}, actual aggregate count unknown."
                f" RX window frames accepted {b['rxWindow']}, rejected {b['rxDiscarded']}."
                f" Unicast QoS frames delivered {b['rxQos']}, {rate_line}. {evidence}.")
    if "baProbe" in result and result.get("state") == "linked":
        ba, raw = result["baProbe"], result["mtBaProbe"]
        msg += (f"\nHT negotiation, offered rate mask {ba['offered']:#04x}, first beacon {HT_REASON[ba['beacon']]}, "
                f"association response {HT_REASON[ba['association']]}. Local request TX succeeded {ba['txOk']}, failed {ba['txFail']}, "
                f"single frames during negotiation {ba['singles']}. Parsed during this association, requests {ba['requests']}, responses {ba['responses']}, "
                f"unmatched {ba['unmatched']}. Action frames rejected for security {ba['security']}, format or address {ba['rejected']}."
                f"\nAdapter observed block ack requests {raw['requests']}, responses {raw['responses']}, "
                f"deletions {raw['deletes']} since boot. These include malformed descriptors and do not establish protocol acceptance.")
    n, p = result.get("front", {}), result.get("addressProbe")
    t = result.get("traffic", {})
    if "pulls" in t:
        phase = ("stopped" if t["starts"] == t["stops"] else "waiting for space" if t["paused"]
                 else "waiting for packets" if t["awaiting"] else "accepting packets")
        msg += (f"\nSystem dequeued {t['dequeued']}, driver accepted {t['accepted']}, queued {t['depth']}, "
                f"peak {t['peak']}. Queue-full pauses {t['pauses']}, wake signals {t['signals']}, "
                f"resumed deliveries {t['resumes']}, currently {phase}."
                f" Queue-full drops {t['busy']}, stale sessions rejected {t['refused']}, malformed frames {t['malformed']}, "
                f"unexpected pushes {t['pushes']}, output errors {t['outputErrors']}.")
    hw = result.get("hardware", {})
    if "irqActive" in hw:
        mode = f"Runtime MSI interrupts {hw['irqEdges']}" if hw["irqEdges"] else "Runtime MSI enabled, no interrupts observed yet"
        if not hw["irqActive"]:
            mode = "Runtime MSI disabled or stopped"
        msg += (f"\n{mode}. Runs {hw['irqRuns']}, RX status bits {hw['irqStatus']:#x}, "
                f"budget exhausted {hw['irqBudget']}, reruns after re-enable {hw['irqAgain']}, "
                f"runs with data or completions despite no new edge {hw['irqNoEdge']}."
                f" TX_FREE peer mismatches {hw['wrongPeer']}, missing pairing IDs {hw['noPair']}.")
    w = result.get("wakeProbe")
    if w:
        msg += (f"\nDevice task runs {w['runs']}, device wakeups {w['device']}, output wakeups {w['output']}, "
                f"immediate reruns {w['immediate']}, timed runs {w['timers']}, RX deliveries on timed runs {w['timedRx']}."
                f" Latency from first callback to processing, samples {w['samples']}, at least 2 ms {w['slow']}, "
                f"maximum {w['maxUs']} us.")
    q = result.get("queueProbe")
    if q:
        for stage, label in STAGES.items():
            samples = q[stage+"Samples"]
            if samples:
                msg += (f"\n{label} frames {samples}, delayed at least 128 ms {q[stage+'Under512']+q[stage+'Slow']}, "
                        f"maximum {q[stage+'MaxUs']} us.")
    if "roam" in result:
        r = result["roam"]
        msg += (f"\nRoaming profile {r['profile']}, valid bracket mask {r['brackets']:#x}, current trigger/delta "
                f"{r['currentTrigger']}/{r['currentDelta']}, last trigger/delta {r['trigger']}/{r['delta']}."
                f" Scans {r['scans']}, selections {r['selected']}, no match {r['noMatch']}, "
                f"reassociation frames submitted {r['submitted']}. Successes {r['success']}, rollbacks {r['rollback']}, "
                f"failures {r['failed']}, last duration {r['elapsedMs']} ms.")
    wcl = result.get("wclProbe")
    if wcl:
        rate = f"{wcl['txMbps']} Mbps" if wcl["txMbps"] else "no valid value yet"
        msg += (f"\nSystem traffic queries {wcl['trafficQueries']}. TX rate samples {wcl['txSamples']}, current rate {rate}."
                f"\nSystem aggregation limits {wcl['limit10']+wcl['limit11']}, requests to stop aggregation "
                f"{wcl['limit01']+wcl['limit11']}, current window limit {wcl['window'] or 'negotiated value'}."
                f"\nOnline ARP and GARP frames submitted to the adapter {wcl['arpQueued']} and {wcl['garpQueued']} respectively.")
        if wcl["version"] >= 2:
            msg += (f"\nScans accepted with a separate probe address {wcl['scanAliases']}. Hot channel queries {wcl['hotReads']}, "
                    f"wildcard reassociation requests {wcl['roamAny']}, directed requests {wcl['roamDirected']}.")
            if wcl["settingValid"]:
                power = "on" if wcl["powerApplied"] else "off"
                msg += (f"\nLast confirmed RTS threshold for this connection {wcl['rtsApplied']}, dynamic power saving {power}."
                        f" Configuration changes since boot {wcl['settingChanges']}.")
        if wcl["version"] >= 3:
            msg += (f"\nSET 443 requests accepted for 12/32 and 6/2347 respectively {wcl['qosTight']} and {wcl['qosRestored']}."
                    f" Since device boot, RTS changes to 32 and 2347 {wcl['rtsTight']} and {wcl['rtsRestored']}, "
                    f"dynamic power saving enabled {wcl['powerOn']}, disabled {wcl['powerOff']}.")
        if wcl["version"] >= 4:
            msg += (f"\nAccepted requests for RTS {wcl['rtsRequested']}, dynamic power saving {wcl['powerRequested']}, "
                    f"long-frame attempts {wcl['longRequested']}. Real-time mode {wcl['realtimeActive']}, "
                    f"combined long-frame attempts {wcl['longAttempts']}, 0 selects the default.")
            for option, label in (("rts", "RTS"), ("power", "dynamic power saving")):
                count = wcl[option+"Replies"]
                if count:
                    msg += (f"\nReplies since boot {count} for {label}, latest target "
                            f"{label} {wcl[option+'ReplyTarget']}, status 0x{wcl[option+'Status']:08x}")
                else:
                    msg += f"\nNo reply with a status code received for {label} this boot"
                msg += ", rejected and no longer sent." if wcl[option+"Refused"] else "."
        elif wcl["linkRefused"]:
            msg += "\nFirmware rejected optional configuration. Withdrew RTS and dynamic power saving settings."
    scan = result.get("scanProbe")
    if scan and scan["started"]:
        msg += (f"\nConnected scan slices accepted {scan['started']}, completed {scan['completed']}, canceled {scan['cancelled']}, "
                f"timed out {scan['expired']}, failed {scan['failed']}. Confirmed returns {scan['returned']}, "
                f"longest submission to return {scan['awayMaxUs']} us."
                f"\nReturn notifications submitted {scan['wakeSent']}, local TX successes {scan['wakeOk']}, "
                f"failures {scan['wakeFailed']}. Longest return to result {scan['wakeMaxUs']} us.")
        if scan["intervals"]:
            msg += (f"\nInter-slice service intervals {scan['intervals']}, shortest {scan['minHomeUs']} us, "
                    f"intervals with TX {scan['txIntervals']}. Frames submitted {scan['homeTx']}, received {scan['homeRx']}.")
    if scan and scan.get("version", 1) >= 2 and (scan["beacons"] or scan["probeResponses"]):
        msg += f"\nScan beacons {scan['beacons']}, probe responses {scan['probeResponses']}."
    radio = result.get("radioProbe")
    if radio:
        labels = (("first", "First slice of this connection"), ("expired", "Latest timeout since device boot"))
        if radio["first"] == radio["expired"]:
            labels = (("first", "First slice of this connection (Latest timeout since device boot)"),)
        for tag, label in labels:
            row = radio[tag]
            if not row:
                continue
            phases = [("enterUs", 0, "backend entry"), ("sentUs", 1, "command submitted"), ("terminalUs", 384, "cancel"),
                      ("eventUs", 2, "scan complete event"), ("drainUs", 4, "drain"), ("homeUs", 8, "return"),
                      ("wakeUs", 16, "PM0 submitted"), ("ackUs", 32, "PM0 local completion")]
            steps = [f"{text} {row[k]}" for k, bit, text in phases if not bit or row["flags"] & bit]
            msg += (f"\n{label} #{row['serial']}, home channel {row['home']}, scan channel {row['channel']}."
                    + " Offsets from slice scheduling (us) " + ", ".join(steps) + ".")
            if "waitUs" in row and not row["cursor"]:
                msg += (f" Home service remaining at acceptance {row['initialHomeUs']} us, "
                        f"total wait from acceptance to scheduling {row['waitUs']} us.")
            if row["flags"] & 2 and row["enterUs"] <= row["ageUs"] < 0xffffffff:
                msg += f" Binding to completion event {row['ageUs']-row['enterUs']+row['eventUs']} us."
            if "pathUs" in row and row["flags"] & 8:
                msg += f" Return RX path setup {row['pathUs']} us, channel switch {row['switchUs']} us."
            if "holdUs" in row and row["flags"] & 8:
                msg += f" Return timing register write took {row['holdUs']} us."
            if row.get("checked"):
                prefix = row["inReadyPrefix"]
                note = ("Completion event already processed" if row["flags"] & 2 else "Matching event still pending")
                if prefix is not None:
                    note = f"Completion event at RX{row['eventLane']} position {row['eventRank']}, " + (
                        "queued at sample time" if prefix else "beyond consecutive entries ready at sample time")
                msg += (f" At cancellation, RX0/RX2/RX4 had {row['ready0']}/{row['ready2']}/{row['ready4']} consecutive ready entries."
                        f" {note}. Drain waits {row['drainWaits']}.")
    d = result.get("duplexProbe")
    if d:
        msg += (f"\nSince device boot, infrastructure TX peak in flight {d['dataPeak']}, limit reached {d['yields']}, "
                f"TX resumed {d['resumes']}. Encrypted group frames decrypted by hardware {d['hwGroup']}, "
                f"ciphertext received {d['rawGroup']}, software authentication succeeded {d['rawOpened']}, "
                f"security mode or entry mismatches {d['groupIgnored']}. Forwarded to frontend {d['groupInput']}, including ARP {d['groupArp']}.")
    if p:
        kind = ("unapplied", "factory", "other")[p["applied"]]
        msg += (f"\nFirmware completion notifications queued {n['firmwarePosts']}, forwarded {n['firmwareReceived']}, "
                f"permanent address reads {p['hwReads']}, after forwarding began {p['hwAfter49']}, errors {p['hwErrors']}."
                f"\nCurrent address type {kind}. Factory address set {p['setFactory']}, other address set {p['setOther']}, "
                f"rejected {p['setRejected']}. Joins accepted using factory address {p['joinFactory']}, other address {p['joinOther']}."
                f"\nLink up {n['linkUps']}, down {n['linkDowns']}, publication failures {n['linkErrors']}.")
        if p["checked"]:
            msg += (f" Mismatches/checks since latest authorization for source address {p['badSource']}/{p['checked']}, "
                    f"ARP {p['badSha']}/{p['arp']}, DHCP {p['badChaddr']}/{p['dhcp']}.")
    if "link" in result:
        link = result["link"]
        def describe(m):
            if "errno" in m:
                return f"error {m['errno']}"
            state = "invalid" if not m["valid"] else "up" if m["active"] else "down"
            return f"entries {m['count']}, {state}"
        active = ("missing" if link["missing"] else "unknown") if link["active"] is None else str(link["active"])
        msg += f"\nMEDIA {describe(link['media'])}, XMEDIA {describe(link['xmedia'])}, Link.Active {active}."
    return msg


def connection_summary(result):
    n, b = result.get("front"), result.get("board")
    state = result["state"]
    msg = LABELS[state]
    if result.get("faultResult") and b and state in ("recovering", "isolated", "startup-failed"):
        msg += f" Boot {b['faultBoot']}, {result['faultStep']} / {result['faultResult']}"
    if not n:
        if result.get("step"):
            msg += (f"  Device {result['step']} / {result.get('device') or 'unknown'}, "
                    f"interface {result.get('native') or 'not created'} / {result.get('publish') or 'unpublished'}")
        return msg
    if state == "linked":
        security = "WPA2-Personal" if n["protection"] == 2 else "open network"
        assigned = "address matches lease and DHCP ACK received on this connection" if result.get("dhcpLease") else (
            "IPv4 address assigned" if result.get("ipv4") else "no usable IPv4 address yet")
        activity = "bidirectional IP traffic observed" if result.get("twoWayIP") else "no bidirectional IP traffic yet"
        return (f"{security}, channel {n['channel']}, {assigned}, {activity}."
                f" DHCP this connection TX {n['dhcpTx']} RX {n['dhcpRx']}, matching ACKs {n['dhcpAck']}."
                f" ARP TX {n['arpTx']} RX {n['arpRx']}."
                f" Other IPv4 TX {n['tx4']} RX {n['rx4']}, IPv6 TX {n['tx6']} RX {n['rx6']}."
                f" Group key updates {b['renewals']}{link_summary(n, result.get('unsupported', ()))}.")
    if state == "joining":
        phases = ("waiting for or locating an AP", "authenticating", "associating", "waiting for authorization or first beacon", "waiting for system notification")
        if b["phase"] < len(phases):
            msg += ", " + phases[b["phase"]]
    if state == "disconnected" and n["version"] >= 2:
        msg += (f". Driver ready notifications queued {n['readyPosts']}, down notifications {n['downPosts']}, "
                f"received by interface {n['availabilityReceived']}")
        if n["latencyCalls"] or n["associateCalls"] or n["addressCode"]:
            msg += (f". Low-latency queries {n['latencyCalls']}, address settings {n['addressCalls']}, "
                    f"join requests {n['associateCalls']}, accepted {n['joins']}")
            for label, field in (("low-latency query", "latencyCode"), ("address setting", "addressCode"),
                                 ("join request", "associateCode")):
                if n[field]:
                    msg += f", last {label} returned 0x{n[field]:08x}"
        msg += link_summary(n, result.get("unsupported", ()))
    elif state == "disconnected" and 54 in result.get("unsupported", ()) and not n["joins"]:
        msg += ". Driver rejected the low-latency query and has not accepted a join request yet"
    if state == "disconnected" and n["lastCause"]:
        i = n["lastCause"]
        msg += f". Last disconnect reason {CAUSE[i] if i<len(CAUSE) else i}, status {n['lastStatus']}"
    if state == "disconnected" and (n["unsupported"] or n["invalid"]):
        msg += f". Unsupported configurations rejected {n['unsupported']}, invalid format {n['invalid']}"
    return msg + f". Scans completed {n['completed']}, authorizations {n['connects']}, device boots {b['boots']}."


# Summarize one observation session. Never combine logs from different runs or builds into a single pass.
ITEMS = {
    "open": "Open network with an IPv4 address and bidirectional IPv4 traffic",
    "personal": "WPA2 with an IPv4 address and bidirectional IPv4 traffic",
    "lease": "WPA2 DHCP ACK matches the system lease for this connection",
    "retry": "WPA2 reconnected with bidirectional IP traffic after handshake timeout or key failure",
    "switch": "Bidirectional IP traffic before and after switching APs",
    "renewal": "Bidirectional traffic resumed after group key update on the same connection",
    "low": "Bidirectional IP traffic on 2.4 GHz",
    "high": "Bidirectional IP traffic on 5 GHz",
    "power": "Reconnected with bidirectional IP traffic after cycling Wi-Fi",
    "wake": "Reconnected with bidirectional IP traffic after wake from sleep",
}


class Coverage:
    def __init__(self):
        self.seen = set()
        self.first = self.last = None
        self.after_key = None
        self.failed = self.changed = self.exchanged = False

    def update(self, result):
        n = result.get("front")
        if not n:
            return
        if self.first is None:
            self.first = n
        if result["state"] == "disconnected" and n["lastCause"] in (10, 11):
            self.failed = True
        if result["state"] != "linked":
            return
        b = result["board"]
        prev = self.last
        session = n["session"]
        personal = n["protection"] == 2
        if not prev or prev[0] != session:
            # Compare adjacent authorizations only. A missed switch leaves previous traffic unknown.
            self.changed = bool(prev and n["connects"] == prev[1]+1 and n["switched"] and self.exchanged)
            self.exchanged = False
            self.after_key = None
        elif personal and b["renewals"] > prev[2]:
            # This snapshot can include traffic before rekeying. Use it as the baseline for both directions on this connection.
            self.after_key = n
        self.last = (session, n["connects"], b["renewals"])
        if not result["twoWayIP"]:
            return
        self.exchanged = True
        self.seen.add("low" if n["channel"] <= 13 else "high")
        if self.changed:
            self.seen.add("switch")
        if result["ipv4"] and n["tx4"] and n["rx4"]:
            self.seen.add("personal" if personal else "open")
            if personal and result["dhcpLease"]:
                self.seen.add("lease")
        if personal and self.failed:
            self.seen.add("retry")
        if personal and self.after_key and any(
                n["tx"+v] > self.after_key["tx"+v] and n["rx"+v] > self.after_key["rx"+v]
                for v in ("4", "6")):
            self.seen.add("renewal")
        if n["connects"] > self.first["connects"]:
            for name, before, after in (("wake", "sleeps", "wakes"), ("power", "off", "on")):
                if n[before] > self.first[before] and n[after] > self.first[after]:
                    self.seen.add(name)

    def report(self, candidate):
        return dict(candidate=candidate, observed=[k for k in ITEMS if k in self.seen],
                    pending=[k for k in ITEMS if k not in self.seen])

    def display(self):
        for label, present in (("Observed", True), ("Not observed yet", False)):
            names = [v for k, v in ITEMS.items() if (k in self.seen) == present]
            if names:
                print(label + "  " + ", ".join(names))
        print("Results cover this observation session only. Manually check password errors, Wi-Fi traffic routing and Bluetooth behavior.")


def key(result):
    wcl = result.get("wclProbe", {})
    # Record key policy changes as events. Sample rates, packet counts and inter-scan power changes once per second.
    changes = tuple(wcl.get(k) for k in (
        "linkRefused", "rtsRefused", "powerRefused", "rtsStatus", "powerStatus",
        "window", "txDisabled", "realtimeActive", "rejected", "roamLocked",
        "limit00", "limit01", "limit10", "limit11", "qosTight", "qosRestored", "roamBlocked",
        "roamDirected", "roamAny", "realtimeOn", "realtimeOff", "btVersions", "btClasses", "btIndices"))
    # Distinguish a first zero-status reply from no result. Subsequent replies contribute to per-second counts.
    a = result.get("discovery", {})
    changes += tuple(a.get(k) for k in ("stage","createStatus","manager","linked","bound","enabled","mode",
                                        "slots","primary","seenLo","seenHi","acceptedLo","acceptedHi","badOwner",
                                        "identityOnStatus","identityOffStatus","identityFailed","dataUp","contextStatus"))
    changes += tuple(bool(a.get(k)) for k in DIRECT_COUNTERS)
    changes += tuple(bool(result.get("mtDirectProbe",{}).get(k)) for k in MTK_DIRECT_COUNTS.split())
    if "monitorProbe" in result:
        m=result["monitorProbe"]
        changes += (bool(m["available"]), bool(m["different"]))
    changes += tuple(bool(a.get(k)) for k in ("starts","ends","sent","rxPosted","aligned","failed","postFailed",
                                                  "identityOnReplies","identityOffReplies",
                                                  "rxPadded","zeroModes","psfResumed","advertisers","parentAccepted",
                                                  "unpaired","alignRejected","longGaps","syncedStarts"))
    changes += (bool(wcl.get("rtsReplies")), bool(wcl.get("powerReplies")), result.get("dynamicPowerDisabled"))
    n, b = result.get("front", {}), result.get("board", {})
    t = result.get("traffic", {})
    p = result.get("addressProbe", {})
    d = result.get("duplexProbe", {})
    scan = result.get("scanProbe", {})
    hw = result.get("hardware", {})
    radio = result.get("radioProbe", {})
    ba = result.get("baProbe", {})
    raw = result.get("mtBaProbe", {})
    # Report the first edge, the first useful work and anomalies. Keep regular subsequent edges in the sample file.
    return (result["state"], changes, result.get("link"), hw.get("irqActive"), bool(hw.get("irqEdges")),
            b.get("htMcs"), b.get("phyMode"), b.get("widthMHz"), b.get("centerChannel"), b.get("streams"),
            b.get("txBa"), b.get("rxBa"), b.get("txExpired"),
            ba.get("actions"), ba.get("txOk"), ba.get("txFail"), bool(ba.get("singles")),
            raw.get("requests"), raw.get("responses"), raw.get("deletes"),
            bool(hw.get("irqProgress")), hw.get("wrongPeer"), d.get("groupArp"), bool(d.get("rawOpened")),
            bool(d.get("yields")), bool(d.get("resumes")),
            scan.get("expired"), scan.get("failed"), scan.get("wakeFailed"),
            radio.get("first", {}).get("flags"), radio.get("expired", {}).get("flags"),
            bool(scan.get("intervals")), bool(scan.get("txIntervals")),
            p.get("applied"), p.get("hwReads"), p.get("hwAfter49"),
            p.get("hwErrors"), p.get("setFactory"), p.get("setOther"), p.get("setRejected"),
            p.get("joinFactory"), p.get("joinOther"),
            bool(p.get("checked")), bool(p.get("arp")), bool(p.get("dhcp")),
            bool(p.get("badSource")), bool(p.get("badSha")), bool(p.get("badChaddr")),
            n.get("session"), n.get("lastCause"), n.get("joins"), n.get("wakes"),
            n.get("failures"), n.get("off"), b.get("renewals"), b.get("boots"), b.get("keyErrors"),
            b.get("phase"), b.get("failures"), n.get("postErrors"), n.get("invalid"), n.get("unsupported"),
            n.get("readyPosts"), n.get("downPosts"), n.get("availabilityReceived"), n.get("latencyCalls"),
            n.get("firmwarePosts"), n.get("firmwareReceived"), n.get("linkUps"), n.get("linkDowns"),
            n.get("linkPending"), n.get("linkErrors"),
            n.get("addressCalls"), n.get("associateCalls"), 54 in result.get("unsupported", ()),
            n.get("enumCalls"), n.get("fastLaneCalls"), n.get("linkDoneCalls"), 164 in result.get("unsupported", ()),
            n.get("scanFailures"), t.get("addressErrors"), t.get("flags"), n.get("dhcpAck"),
            t.get("pauses"), t.get("signals"), t.get("resumes"), t.get("paused"), t.get("awaiting"),
            t.get("starts"), t.get("stops"), t.get("busy"), t.get("outputErrors"),
            t.get("pushes"), t.get("refused"), t.get("malformed"), bool(t.get("dequeued")),
            bool(n.get("dhcpTx")), bool(n.get("dhcpRx")), bool(n.get("completed")),
            bool(n.get("arpTx")), bool(n.get("arpRx")),
            result.get("dhcpLease"), result.get("ipv4"), result.get("twoWayIP"))


class Intervals:
    """Record deltas within a single connection. The observer timestamps samples. Probe histograms measure driver latency separately."""
    fields = {
        "front": "scans completed cancelled scanFailures btProfiles btActive btChain btExtended btNss tx4 rx4 tx6 rx6 arpTx arpRx",
        "board": ("send receive good dataFailed drops filtered renewals keyErrors "
                  "txRequest txGranted txRefused txExpired rxRequest rxGranted rxRefused "
                  "txQos txEligible rxQos rxWindow rxDiscarded rxDetails rxAmpdu rxHt20 "
                  "rxVht rxWide40 rxWide80 rxTwoStream rxHe"),
        "traffic": "dequeued accepted pauses signals resumes pushes busy refused dropped inputErrors outputErrors",
        "hardware": ("irqEdges irqRuns irqProgress irqBudget irqAgain irqNoEdge irqSpurious wrongPeer noPair "
                     "received returned issued returns timeouts accepted busy success failed late"),
        "discovery": ("creates activity addresses refused badOwner starts ends postFailed stale rxPosted rxRefused "
                      "visits ready missed busy offHome revoked returns psf mi sent failed rx rxRejected aligned drops "
                      "identityOnReplies identityOffReplies identityFailed rxPadded zeroModes psfResumed "
                      "advertisers parentAccepted unpaired alignRejected longGaps syncedStarts " + " ".join(DIRECT_COUNTERS)),
        "wakeProbe": "runs timers device output immediate timedRx samples under100 under500 under1000 under2000 slow",
        "wclProbe": ("ht vht he rateQueries rateReplies txSamples trafficQueries legacyPower pm qos realtime rejected "
                     "limit00 limit10 limit01 limit11 scanDefaults scanPrivate arp garp arpStop garpStop wnm "
                     "arpRead arpSkipped arpQueued garpQueued btInvalid chainOff chainOn "
                     "hotReads bssLists lockCalls unlockCalls roamAny roamDirected roamBlocked "
                     "ies ieRejected privateOn privateOff scanAliases roamLegacy roamProfiles ulOfdma "
                     "latencyStats osFlags bgMotion bgNetworks bgScan bgParams bgCache settingChanges "
                     "txVideo txVoice rxVideo rxVoice realtimeOn realtimeOff qosTight qosRestored "
                     "rtsTight rtsRestored powerOn powerOff rtsReplies powerReplies"),
        "roam": "profiles scans selected noMatch submitted success rollback failed",
        "queueProbe": " ".join(k for k in QUEUE[1:-1] if not k.endswith("MaxUs")),
        "scanProbe": " ".join(k for k in SCAN[1:-1] if not k.endswith("MaxUs") and k != "minHomeUs"),
        "duplexProbe": "yields resumes hwGroup rawGroup rawOpened",
        # Compute deltas within a boot and connection. Exclude last-frame fields and TID bitmaps from counter arithmetic.
        "baProbe": "txOk txFail singles actions security denied rejected full requests responses deletes unmatched",
        "mtBaProbe": "actions malformed protectedCount cipherDrops requests responses deletes",
        "mtDirectProbe": MTK_DIRECT_COUNTS,
    }

    def __init__(self):
        self.last = None

    def sample(self, result, now_ms):
        if result["state"] == "updating":
            return None
        independent = (result.get("mode") == "discovery" and result["state"] == "disconnected"
                       and "dataUp" in result.get("discovery", {}))
        if not result.get("mode") or (result["state"] != "linked" and not independent):
            self.last = None
            return None
        n, b = result["front"], result["board"]
        identity = dict(candidate=result["candidate"], mode=result["mode"], boot=b["boots"],
                        session=n["session"], channel=n["channel"])
        if "dynamicPowerDisabled" in result:
            identity["dynamicPowerDisabled"] = result["dynamicPowerDisabled"]
        counters = {name: {k: result[name][k] for k in keys.split() if k in result[name]}
                    for name, keys in self.fields.items() if name in result}
        if independent:
            identity["independent"] = True
            counters = {k:counters[k] for k in ("discovery","mtDirectProbe") if k in counters}
        last = self.last
        if last and last[0] == identity and last[1] == b["generation"]:
            return None
        radio = result.get("radioProbe")
        marker = (radio["link"], radio["tick"]) if radio else None
        self.last = (identity, b["generation"], now_ms, counters, marker)
        if (not last or last[0] != identity or now_ms <= last[2] or b["generation"] < last[1]
                or counters.keys() != last[3].keys()):
            return None
        interval = dict(identity, generation=b["generation"], elapsedMs=now_ms - last[2])
        for name, values in counters.items():
            previous = last[3].get(name, {})
            if values.keys() != previous.keys() or any(v < previous[k] for k, v in values.items()):
                return None
            interval[name] = {k: v - previous[k] for k, v in values.items()}
        # Instantaneous levels and switches have no deltas. A peak cannot represent latency for the current second.
        a = result.get("discovery", {})
        levels = {k:a[k] for k in DIRECT_LEVELS if k in a}
        if "mtDirectProbe" in result:
            levels["mtDirectLast"] = {k:v for k,v in result["mtDirectProbe"].items() if k.startswith("last")}
        if independent:
            interval["levels"] = {k: a[k] for k in ("dataUp","channel","lastChannel","mode","contextStatus")}
            interval["levels"].update(levels)
            return interval
        interval["levels"] = {k: result["traffic"][k] for k in ("depth", "paused", "awaiting")
                              if k in result["traffic"]}
        if "dataUp" in a:
            interval["levels"].update(dataUp=a["dataUp"],directChannel=a["channel"],contextStatus=a["contextStatus"])
            interval["levels"].update(levels)
        interval["levels"].update({k: b[k] for k in ("wmm", "htMcs", "htMcs2", "phyMode", "widthMHz",
                                                     "centerChannel", "streams", "vhtRxMcs", "vhtTxMcs",
                                                     "txBa", "rxBa") if k in b})
        if "baProbe" in result:
            interval["levels"]["txMask"] = result["baProbe"]["txMask"]
        if "roam" in result:
            interval["roam"] = result["roam"]
        wcl = result.get("wclProbe", {})
        interval["levels"].update({k: wcl[k] for k in (
            "txMbps", "window", "txDisabled", "linkRefused", "realtimeActive", "powerRequested",
            "rtsRequested", "longAttempts", "roamLocked", "settingValid", "powerApplied",
            "rtsApplied", "rtsRefused", "powerRefused", "rtsReplies", "powerReplies", "rtsStatus", "powerStatus",
            "rtsReplyTarget", "powerReplyTarget", "longRequested",
            "btVersions", "btClasses", "btIndices", "awayMs", "restMs", "activeMs", "passiveMs")
                                   if k in wcl})
        if "pending" in result.get("hardware", {}):
            interval["levels"]["pending"] = result["hardware"]["pending"]
        if radio:
            if not last[4] or marker[0] != last[4][0]:
                return None
            # Read the current bucket after it closes. Report blind spots when the sample interval exceeds ring capacity.
            span = (marker[1]-last[4][1]) % 2**32
            if span >= 2**31:
                return None
            interval["radio"] = dict(link=marker[0], untilTick=marker[1], clock=radio.get("clock"),
                                     unobserved=max(0, span-39),
                                     bins=[v for v in radio["bins"] if 0 < (marker[1]-v["tick"]) % 2**32 <= span])
        return interval


class TimingJournal:
    """Write once per publication generation. Event 43 and home returns can update a previously recorded window under the same serial."""
    def __init__(self):
        self.last=None
        self.rows={}
        self.hardware={}
        self.capture=time.monotonic_ns()
        self.awdl=None
        self.chain={}

    def startup(self,entry,result):
        # Merge first-packet evidence only within this request 143 lifetime. Preserve gaps left by ring overwrites.
        changed={}
        for e in entry.get("cacheEdge",[]):
            key=e["boot"],e["session"],e["lifetime"]
            if e["kind"]=="add":
                self.chain[key]=dict(boot=key[0],session=key[1],lifetime=key[2],index=e["index"],
                                     addUs=e["atUs"],key=e["key"])
                if len(self.chain)>32:
                    self.chain.pop(next(iter(self.chain)))
            chain=self.chain.get(key)
            if not chain or e["key"]!=chain["key"]:
                continue
            if e["kind"]=="posted" and not e["flags"]:
                chain["posted51Us"]=e["atUs"]
            changed[key]=chain
        step=result.get("stepProbe",{})
        packets=entry.get("packet",[])+step.get("flight",[])
        for p in sorted(packets,key=lambda row:row["pullUs"]):
            key=p["boot"],p["session"],p["lifetime"]
            c=self.chain.get(key)
            if not c or c.get("packet",p["id"])!=p["id"] or c.get("submitUs"):
                continue
            c.update(packet=p["id"],pullUs=p["pullUs"])
            if p["submitUs"]:
                c["submitUs"]=p["submitUs"]
            changed[key]=c
        for row in entry.get("decision",[]):
            if row["event"] not in ("admission","offSlot"):
                continue
            for key,c in self.chain.items():
                if key[:2]!=(row["boot"],row["session"]) or "pullUs" not in c:
                    continue
                if not c["pullUs"]<=row["atUs"]<=c.get("submitUs",row["atUs"]):
                    continue
                bit=1<<c["index"]
                if row["event"]=="offSlot" and row["flags"]&bit and "blockedUs" not in c:
                    c.update(blockedUs=row["atUs"],blockReason=row.get("blockReason"))
                    changed[key]=c
                if row.get("eligible",0)&bit and "eligibleUs" not in c:
                    c["eligibleUs"]=row["atUs"]
                    changed[key]=c
        entry["startup"]=[dict(c) for c in changed.values()]

    def sample(self,result):
        probe=result.get("clockProbe")
        clock=probe or result.get("echoProbe")
        if not clock or result["state"]=="updating":
            return None
        marker=(result.get("board",{}).get("boots"),clock["generation"],clock["stampUs"])
        if self.last==marker:
            return None
        if self.last and (marker[0]!=self.last[0] or marker[2]<self.last[2]):
            self.rows.clear()
            self.chain.clear()
            self.awdl=None
        self.last=marker
        entry=dict(candidate=result["candidate"],observedMs=time.time_ns()//1000000,
                   state=result["state"],boots=marker[0],unobserved={},monitor=result.get("monitorProbe",{}),
                   generation=marker[1],stampUs=marker[2])
        if "dynamicPowerDisabled" in result:
            entry["dynamicPowerDisabled"]=result["dynamicPowerDisabled"]
        entry.update({k:v for k,v in (probe or {}).items() if k not in ("change","sample","slot")})
        if "eligible" in entry["monitor"]:
            entry["station"]=result.get("front",{}).get("session")
        def updates(store,source,key,count):
            total=source[count]
            previous,old=store.get(key,(None,{}))
            rows={r["serial"]:r for r in source[key]}
            # The first sample and counter resets establish baselines. Compute overwrite gaps only between comparable snapshots.
            comparable=previous is not None and total>=previous
            entry["unobserved"][key]=max(0,total-previous-len(rows)) if comparable else None
            if not comparable:
                old={}
            store[key]=(total,rows)
            # TX_FREE and event 43 may update existing serials on the next sample.
            return [row for i,row in rows.items() if old.get(i)!=row]

        for key,count in (("change","changes"),("sample","samples"),("slot","slots"),("frame","local")):
            source=result.get("mtAirProbe") if key=="frame" else probe
            if source is None:
                continue
            if key=="frame":
                entry["air"]={k:v for k,v in source.items() if k!="frame"}
            entry[key]=updates(self.rows,source,key,count)
        v=result.get("mtVisit")
        if v is not None:
            # Board logs survive adapter recovery. Keep each PM0 event under its original boot.
            entry["capture"]=self.capture
            entry["visit"]={k:n for k,n in v.items() if k not in ("mark","tx","rx")}
            for key,count in (("mark","marks"),("tx","txCount"),("rx","rxCount")):
                entry[key]=updates(self.hardware,v,key,count)
        for name,fields in STEP_FIELDS.items():
            if name not in result:
                continue
            source=result[name]
            entry["capture"]=self.capture
            entry[name]={k:v for k,v in source.items() if k not in fields}
            for key,total in fields.items():
                if key in ("rxOpen","guard","scanPart","homeTx","homeRx","mtTail","mtMiss","afReject") and total not in source:
                    continue
                entry[key]=updates(self.hardware,source,key,total)
        if "evidenceProbe" in entry:
            totals=entry["evidenceProbe"]
            # Evaluate announcement visibility independently of the Apple election decision. Preserve missing evidence.
            seen={(r["boot"],r["session"],r["sample"]):r for r in result.get("sequenceProbe",{}).get("sequence",[])}
            entry["afCandidate"]=[dict(row) for row in entry["afCandidate"]]
            for r in entry["afCandidate"]:
                row=seen.get((r["boot"],r["session"],r["sample"]))
                # Leave source records unchanged in the delta cache.
                if row:
                    r.update(cached=bool(row["flags"]&2),sameRoot=bool(row["flags"]&64),
                             clockPaired=bool(row["flags"]&512))
                r["handoffUs"]=r["submitUs"]-r["receivedUs"]
            self.startup(entry,result)
            current={k:totals[k] for k in ("sent","sentBytes","confirmed","confirmedBytes","delivered","deliveredBytes","posted")}
            if totals.get("awdl0"):
                current.update(totals["awdl0"])
            if self.awdl:
                entry["awdlDelta"]={k:v-self.awdl[k] for k,v in current.items() if k in self.awdl and v>=self.awdl[k]}
            self.awdl=current
        monitor=dict(entry["monitor"])
        if "rate" in monitor:
            monitor["rate"]=updates(self.hardware,monitor,"rate","samples")
        for key,total,_,_,_ in AF_LAYOUT:
            if key in monitor:
                monitor[key]=updates(self.hardware,monitor,key,total)
        entry["monitor"]=monitor
        a=result.get("discovery",{})
        entry["direct"]={k:a[k] for k in ("enabled","mode","plan","step","cacheAdds","cacheUpdates","cacheDeletes",
            "starts","ends","rxPosted","dataRx","dataAck","dataRetry","dataMiss","rxTransition","rxWrongChannel",
            "awayRequests","awayStarted","awayHome","awayPmFailed") if k in a}
        return entry


def check(directory, local_only=False, watch=False, on_timing=None):
    report = candidate(directory)
    if local_only:
        print("Local test package and inputs verified without accessing hardware.")
        if "dynamic_power_disabled" in report:
            print(power_description(report["dynamic_power_disabled"]))
        return
    listing = loading(report)
    path = directory / "observation.json"
    history = directory / "events.jsonl"
    previous = None
    intervals = Intervals()
    journal = TimingJournal()
    modes=None
    coverage = Coverage()
    if watch:
        print("Monitoring the current Wi-Fi interface in read-only mode. Press Control-C to stop. Network and driver settings stay unchanged.", flush=True)
    try:
        while True:
            result = observe(report, listing)
            if result["state"] in ("different-package", "other-driver", "not-loaded"):
                raise ValueError(summary(result) + ". This session will not write field records.")
            if watch and "evidenceProbe" in result:
                result["evidenceProbe"]["awdl0"]=awdl_counters()
            evidence=journal.sample(result) if watch else None
            if evidence and "evidenceProbe" in result:
                if modes is None:
                    modes=ModeWatch()
                changes=modes.sample()
                evidence["modeChanges"]=changes
                result["evidenceProbe"]["lastModeSeen"]=modes.mode
                result["evidenceProbe"]["modeLogAvailable"]=changes is not None
            if "mtVisit" in result:
                # Write raw per-frame evidence once to timing.jsonl. The status file and terminal show the last item of each ring.
                v=result["mtVisit"].copy()
                for k in ("mark","tx","rx"):
                    v[k]=v[k][-1:]
                result=dict(result,mtVisit=v)
            for name,fields in STEP_FIELDS.items():
                if name in result:
                    result[name]={k:(v[-1:] if k in fields else v) for k,v in result[name].items()}
            save(path, result)
            if not watch:
                print(json.dumps(result, ensure_ascii=False))
            if watch:
                coverage.update(result)
                if evidence:
                    with (directory / "timing.jsonl").open("a") as log:
                        log.write(json.dumps(evidence,separators=(",",":"))+"\n")
                    if on_timing and ("visit" in evidence or "afPost" in evidence["monitor"]):
                        on_timing(evidence)
                sample = intervals.sample(result, time.monotonic_ns() // 1000000)
                if sample:
                    with (directory / "intervals.jsonl").open("a") as log:
                        log.write(json.dumps(dict(sample, observed=int(time.time())))+"\n")
            current = key(result), frozenset(coverage.seen)
            if current != previous:
                print(summary(result), flush=True)
                if watch:
                    save(directory / "summary.json", coverage.report(result["candidate"]))
                    with history.open("a") as log:
                        log.write(json.dumps(dict(result, observed=int(time.time())), ensure_ascii=False)+"\n")
            previous = current
            if not watch or result["state"] in ("unbound", "isolated", "gate-fault", "native-fault"):
                break
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
    finally:
        if modes is not None:
            modes.close()
    if previous is not None:
        if watch:
            coverage.display()
        print("Latest check saved in", path.name, "(changes in events.jsonl, summary in summary.json)" if watch else "")

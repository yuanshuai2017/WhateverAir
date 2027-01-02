#include "board.hpp"

namespace wa::intel::be200 {

namespace {
const char *bootReason(bz::BootStatus s) {
    switch (s) {
        case bz::BootStatus::Ok: return "ok";
        case bz::BootStatus::InvalidInput: return "invalid-input";
        case bz::BootStatus::PciUnavailable: return "pci-unavailable";
        case bz::BootStatus::WrongDevice: return "wrong-device";
        case bz::BootStatus::BarMapFailed: return "bar-map-failed";
        case bz::BootStatus::OwnershipTimeout: return "ownership-timeout";
        case bz::BootStatus::WrongHardwareId: return "wrong-hardware-id";
        case bz::BootStatus::RfKill: return "rfkill";
        case bz::BootStatus::ActivateTimeout: return "activate-timeout";
        case bz::BootStatus::DmaAllocFailed: return "dma-alloc-failed";
        case bz::BootStatus::IoFailed: return "io-failed";
        case bz::BootStatus::AliveInvalid: return "alive-invalid";
        case bz::BootStatus::AliveFailed: return "alive-failed";
    }
    return "unknown";
}
} // namespace

Runtime *Board::start(Radio &radio, Host &host, BlockAckPolicy owners, BlockAckPolicy directOwners) {
    if (current || radio.blocked) return nullptr;
    auto &summary = radio.metrics;
    const bool first = summary.boots == 0;
    if (!control.apply(first ? Step::Init : Step::Resume, first ? 1 : 0)) {
        radio.blocked = true;
        summary.isolated = 1;
        faultStep = where = "session";
        faultResult = detail = "control";
        ++summary.failures;
        return nullptr;
    }
    ++summary.boots;

    bz::BootImages images{};
    if (!loadEmbeddedUcode(ucode, images)) {
        faultStep = where = "firmware";
        faultResult = detail = "ucode-parse";
        ++summary.failures;
        return nullptr;
    }

    PnvmChunks pnvm{};
    pnvm.embeddedBlob = images.embeddedPnvm;
    pnvm.embeddedBlobLen = images.embeddedPnvmLen;
    pnvm.resolve = &resolveEmbeddedPnvm;

    current = new (Placement{memory}) Machine(pci, dma, radio, control, ids, host, auth, &io, useMsix);
    auto &m = *current;
    m.session.restoreStats(summary.station);
    if (lastMcc != 0u) m.setResumeMcc(lastMcc, lastMccSource);

    where = "boot";
    const bool kicked = m.start(images, pnvm, 512, owners, directOwners);
    const bool ready = kicked && m.waitBootReady(4000);
    if (ready) {
        if (first) __builtin_memcpy(radio.address, m.bootState().info().macAddress, 6);
        if (__builtin_memcmp(radio.address, m.bootState().info().macAddress, 6)) {
            where = "address";
            detail = "address-changed";
        } else {
            summary.online = 1;
            where = "running";
            detail = "ok";
            refresh(radio);
            return &m.session;
        }
    } else {
        const auto err = m.bootState().info().lastError;
        if (kicked && err == bz::BootStatus::Ok) {
            // Capture UMAC/LMAC SRAM assert tables before Boot::stop() issues BZ SW reset.
            m.captureFwError();
        }
        const bool fwAssert = m.fwError().umacErrValid != 0 || m.fwError().lmacErrValid != 0;
        if (err != bz::BootStatus::Ok) {
            where = "boot";
            detail = bootReason(err);
        } else if (!m.aliveIrqObserved()) {
            where = "alive-irq";
            detail = fwAssert ? "fw-assert" : "timeout";
        } else if (!m.bootState().info().alive) {
            where = "alive-ntfy";
            detail = fwAssert ? "fw-assert" : "timeout";
        } else if (!m.pnvmState().isReady()) {
            where = "pnvm";
            detail = fwAssert ? "fw-assert" : (m.pnvmState().status() ? "pnvm-status" : "pnvm-timeout");
        } else if (m.bootStage() == BootPhase::WaitInitExtRsp) {
            where = "init-ext-cfg";
            detail = fwAssert ? "fw-assert" : (m.isFaulted() ? "failed" : "timeout");
        } else if (m.bootStage() == BootPhase::WaitPhyCfgRsp) {
            where = "phy-cfg";
            detail = fwAssert ? "fw-assert" : (m.isFaulted() ? "failed" : "timeout");
        } else if (!m.initCompleteObserved()) {
            where = "init-complete";
            detail = fwAssert ? "fw-assert" : (m.isFaulted() ? "failed" : "timeout");
        } else if (!m.fwConfigSentObserved()) {
            where = "fw-config";
            detail = fwAssert ? "fw-assert" : (m.isFaulted() ? "failed" : "timeout");
        } else if (m.bootStage() == BootPhase::WaitLinkOpenRsp) {
            where = "mld";
            detail = fwAssert ? "fw-assert" : (m.isFaulted() ? "link-open-failed" : "link-open-timeout");
        } else if (m.bootStage() == BootPhase::WaitMacPowerRsp) {
            where = "mld";
            detail = fwAssert ? "fw-assert" : (m.isFaulted() ? "mac-power-failed" : "mac-power-timeout");
        } else {
            where = "mld";
            detail = fwAssert ? "fw-assert" : (m.isFaulted() ? "mac-open-failed" : "mac-open-timeout");
        }
    }
    stop(radio, Cause::Hardware);
    return nullptr;
}

bool Board::stop(Radio &radio, Cause why) {
    if (!current) return !radio.blocked;
    auto &m = *current;
    auto &summary = radio.metrics;
    const bool failed = why == Cause::Hardware;
    if (failed) {
        ++summary.failures;
        if (summary.online) {
            where = "runtime";
            detail = m.faultTag() ? m.faultTag() : "runtime-exit";
        }
        faultStep = where;
        faultResult = detail;
        summary.faultBoot = summary.boots;
    }
    summary.online = 0;
    summary.exit = uint8_t(why);
    // Capture pre-shutdown hardware trace before Machine::shutdown() resets boot/PNVM/ring state.
    snapshot(m);
    const bool safe = m.shutdown(why);
    ++summary.stops;
    m.session.snapshot(radio.metrics);
    radio.metrics.link.txBudget = m.stationDepth(Ac::BestEffort);
    hardware.generation = radio.metrics.generation = radio.publication;
    if (!safe) {
        radio.blocked = true;
        summary.isolated = 1;
    }
    current->~Machine();
    current = nullptr;
    erase(memory, sizeof(memory));
    return safe;
}

void Board::snapshot(const Machine &m) {
    auto &s = hardware;
    const auto &b = m.bootState().info();
    s.error = uint32_t(b.lastError);
    s.hwRev = b.hwRev;
    s.hwRfId = b.hwRfId;
    s.aliveIrq = m.aliveIrqObserved() ? 1u : 0u;
    s.alive = b.alive ? 1u : 0u;
    s.pnvmReady = m.pnvmState().isReady() ? 1u : 0u;
    s.pnvmStatus = m.pnvmState().status();
    s.initComplete = m.initCompleteObserved() ? 1u : 0u;
    s.ready = m.isReady() ? 1u : 0u;
    s.faulted = m.isFaulted() ? 1u : 0u;
    s.irqActive = m.isIrqActive() ? 1u : 0u;
    s.irqEdges = m.irqEdges();
    s.cmdPending = m.cmdState().pending();
    s.txPending = m.totalTxPending();
    s.rxReadIdx = m.rxState().readIndex();
    s.associated = m.mldState().isAssociated() ? 1u : 0u;
    s.scanning = m.scanState().isRunning() ? 1u : 0u;
#ifdef WA_AWDL
    s.awdlActive = m.isAwdlActive() ? 1u : 0u;
#else
    s.awdlActive = 0u;
#endif
    s.csrInt = m.lastCsrIntValue();
    s.gpCntrl = m.lastGpCntrlValue();
    s.useMsix = m.isMsix() ? 1u : 0u;
    s.bootPhase = uint32_t(m.bootStage());
    s.lastRxCmd = m.lastRxCmdValue();
    s.lastCmdStatus = m.lastCmdStatusValue();
    s.fhInt = m.lastFhIntValue();
    s.funcScratch = m.lastFuncScratchValue();
    s.skuId0 = b.aliveInfo.skuId[0];
    const auto &fw = m.fwError();
    if (fw.umacErrValid || fw.lmacErrValid) lastFaultFwErr = fw;
    if (m.confirmedMccValue() != 0u) {
        lastMcc = m.confirmedMccValue();
        lastMccSource = m.confirmedMccSourceValue();
    }
    const auto &efw = (fw.umacErrValid || fw.lmacErrValid) ? fw : lastFaultFwErr;
    s.umacErrValid = efw.umacErrValid;
    s.umacErrId = efw.umacErrId;
    s.umacBlink1 = efw.umacBlink1;
    s.umacBlink2 = efw.umacBlink2;
    s.umacIlink2 = efw.umacIlink2;
    s.umacData1 = efw.umacData1;
    s.umacData2 = efw.umacData2;
    s.umacData3 = efw.umacData3;
    s.umacCmdHeader = efw.umacCmdHeader;
    s.umacNicIsrPref = efw.umacNicIsrPref;
    s.lmacErrValid = efw.lmacErrValid;
    s.lmacErrId = efw.lmacErrId;
    s.lmacHwStatus0 = efw.lmacHwStatus0;
    s.lmacBlink2 = efw.lmacBlink2;
    s.lmacData1 = efw.lmacData1;
    s.lmacData2 = efw.lmacData2;
}

} // namespace wa::intel::be200

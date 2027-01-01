#include "machine.hpp"

namespace wa::intel::be200 {

#ifdef WA_AWDL
namespace {
// BE200 virtual BSS_STA MCC requires no host PM1/PM0 handshake; reserve 5 ms return margin when linked.
constexpr uint64_t linkedReturnReserveUs = 5000;
constexpr uint64_t minUsableVisitUs = 4000;

uint64_t visitStopAt(ChannelSpec home, const VisitPlan &p) {
    if (!p.channel.valid() || p.channel.widthMHz > 80 || p.until() <= p.start) return 0;
    if (!home.primary) return p.until();
    if (p.returnBy <= p.start || p.returnBy - p.start <= linkedReturnReserveUs) return 0;
    const uint64_t back = p.returnBy - linkedReturnReserveUs;
    return back < p.end ? back : p.end;
}
} // namespace
#endif

void Machine::rxEntry(void *ctx, const bz::RxMessage &msg) {
    static_cast<Machine *>(ctx)->handleRx(msg);
}

bool Machine::start(const bz::BootImages &images, const PnvmChunks &pnvmData, uint32_t rxEntries,
                    BlockAckPolicy owners, BlockAckPolicy directOwners) {
    if (ready || faulted) return false;
    rxClock = {};
    scanHome = {};
    pnvmChunks = pnvmData;
    phyConfig = images.phyConfig;
    calibFlowTrigger = images.calibFlowTrigger;
    calibEventTrigger = images.calibEventTrigger;
    fragmentedPnvm = images.fragmentedPnvm;
    rxRestocked = false;
    aliveIrqSeen = false;
    initCompleteSeen = false;
    fwConfigSent = false;
    bootPhase = BootPhase::Idle;
    bootCmdSeq = 0;
    lastCsrInt = 0;
    lastGpCntrl = 0;
    lastRxCmd = 0;
    lastCmdStatus = 0;
    lastFhInt = 0;
    lastFuncScratch = 0;
    umacErrAddr = images.umacErrAddr;
    lmac1ErrAddr = images.lmacErrAddr;
    lmac2ErrAddr = 0;
    fwErr = {};
    fwErrCaptured = false;
    syncCmdWaiting = false;
    syncCmdDone = false;

    const bool queuesOk = cmdRing.init() && rxRing.init(rxEntries) &&
                          txQueue.init() && dataTxQueue.init()
#ifdef WA_AWDL
                          && directAuxQueue.init() && directTxQueue.init()
#endif
        ;
    if (!queuesOk) {
#ifdef WA_AWDL
        directTxQueue.reset();
        directAuxQueue.reset();
#endif
        dataTxQueue.reset();
        txQueue.reset();
        rxRing.reset();
        cmdRing.reset();
        return false;
    }

    bz::RingAddrs rings{};
    rings.cmdQueueDma = cmdRing.dmaAddr();
    rings.cmdQueueEntries = bz::CommandRing::capacity;
    rings.freeRbdDma = rxRing.freeBdDma();
    rings.usedRbdDma = rxRing.usedBdDma();
    rings.rbStatusDma = rxRing.rbStatusDma();
    rings.rxRingEntries = rxRing.size();

    if (io) {
        io->master(true);
        masterEnabled = true;
    }

    // Verified against Linux pcie/rx.c:1199-1209: do NOT restock RX ring before ALIVE IRQ fires!
    if (boot.start(images, rings, useMsix) != bz::BootStatus::Ok ||
        !card.identify(description(owners, directOwners))) {
        boot.stop();
        if (io && masterEnabled) {
            io->master(false);
            masterEnabled = false;
        }
#ifdef WA_AWDL
        directTxQueue.reset();
        directAuxQueue.reset();
#endif
        dataTxQueue.reset();
        txQueue.reset();
        rxRing.reset();
        cmdRing.reset();
        return false;
    }

    bootPhase = BootPhase::WaitAliveIrq;
    __builtin_memcpy(card.address, boot.info().macAddress, 6);
    session.initialAddress(boot.info().macAddress);
    return true;
}

bool Machine::sendSyncCmd(uint8_t grp, uint8_t op, const void *req, uint16_t reqLen,
                          void *rspOut, uint32_t rspCap, uint32_t &rspLenOut,
                          unsigned timeoutMs) {
    rspLenOut = 0;
    if (faulted || syncCmdWaiting || !rxRestocked) return false;
    uint16_t seq = 0;
    if (!cmdRing.submit(pci, grp, op, bz::mld_cmd::wireVersion,
                        static_cast<const uint8_t *>(req), reqLen, seq)) {
        return false;
    }
    syncCmdWaiting = true;
    syncCmdDone = false;
    syncCmdSeq = seq;
    syncRspLen = 0;

    for (unsigned attempt = 0; attempt <= timeoutMs; ++attempt) {
        if (!poll(polledUs)) {
            syncCmdWaiting = false;
            return false;
        }
        if (syncCmdDone) {
            const uint32_t copyLen = syncRspLen < rspCap ? syncRspLen : rspCap;
            if (rspOut && copyLen) __builtin_memcpy(rspOut, syncRspBuf, copyLen);
            rspLenOut = syncRspLen;
            syncCmdWaiting = false;
            return true;
        }
        if (attempt < timeoutMs) pci.sleepMs(1);
    }
    syncCmdWaiting = false;
    return false;
}

bool Machine::waitCmdAck(uint16_t seq, unsigned timeoutMs) {
    if (faulted || syncCmdWaiting || !rxRestocked) return false;
    syncCmdWaiting = true;
    syncCmdDone = false;
    syncCmdSeq = seq;
    syncRspLen = 0;

    for (unsigned attempt = 0; attempt <= timeoutMs; ++attempt) {
        if (!poll(polledUs)) {
            syncCmdWaiting = false;
            return false;
        }
        if (syncCmdDone) {
            const bool ok = (syncRspLen < sizeof(uint32_t)) || (lastCmdStatus == 0);
            syncCmdWaiting = false;
            return ok;
        }
        if (attempt < timeoutMs) pci.sleepMs(1);
    }
    syncCmdWaiting = false;
    return false;
}

bool Machine::allocFwTxQueue(bz::TxQueue &q, uint32_t staMask, uint8_t tid) {
    if (q.isActive()) return true;
    bz::ScdQueueCfgCmd cmd{};
    cmd.operation = bz::scd_queue_op::add;
    cmd.u.add.staMask = staMask;
    cmd.u.add.tid = tid;
    cmd.u.add.flags = 0u;
    cmd.u.add.cbSize = bz::encodeTfdCbSize(bz::TxQueue::capacity);
    cmd.u.add.bcDramAddr = q.bcTblDma();
    cmd.u.add.tfdqDramAddr = q.dmaAddr();

    bz::TxQueueCfgRsp rsp{};
    uint32_t rspLen = 0;
    if (!sendSyncCmd(bz::mld_cmd::grpDataPath, bz::mld_cmd::scdQueueConfig,
                     &cmd, sizeof(cmd), &rsp, sizeof(rsp), rspLen) ||
        rspLen < sizeof(rsp) || rsp.queueNumber == 0) {
        return false;
    }
    q.activate(rsp.queueNumber, rsp.writePointer);
    return true;
}

bool Machine::freeFwTxQueue(bz::TxQueue &q, uint32_t staMask, uint8_t tid) {
    if (!q.isActive()) return true;
    bz::ScdQueueCfgCmd cmd{};
    cmd.operation = bz::scd_queue_op::remove;
    cmd.u.remove.staMask = staMask;
    cmd.u.remove.tid = tid;
    uint32_t rspLen = 0;
    const bool ok = !faulted && sendSyncCmd(bz::mld_cmd::grpDataPath, bz::mld_cmd::scdQueueConfig,
                                            &cmd, sizeof(cmd), nullptr, 0, rspLen);
    q.deactivate();
    return ok;
}

bool Machine::awaitingBootRsp() const {
    switch (bootPhase) {
        case BootPhase::WaitInitExtRsp:
        case BootPhase::WaitPhyCfgRsp:
        case BootPhase::WaitMccRsp:
        case BootPhase::WaitTxAntRsp:
        case BootPhase::WaitSocCfgRsp:
        case BootPhase::WaitScanCfgRsp:
        case BootPhase::WaitPowerRsp:
        case BootPhase::WaitMacOpenRsp:
            return true;
        default:
            return false;
    }
}

bool Machine::submitBootStep(BootPhase nextPhase) {
    const uint32_t validTxAnt = ((phyConfig >> 16) & 0xfu) ? ((phyConfig >> 16) & 0xfu) : 3u;
    const uint32_t validRxAnt = ((phyConfig >> 20) & 0xfu) ? ((phyConfig >> 20) & 0xfu) : 3u;
    uint16_t seq = 0;
    bool ok = false;

    // Verified against Linux mld/fw.c:295-318,443-565: submit each init/config command
    // strictly sequentially after the previous command's response is acknowledged.
    switch (nextPhase) {
        case BootPhase::WaitInitExtRsp: {
            bz::InitExtendedCfgCmd extCfg{1u << 2}; // BIT(IWL_INIT_PHY) per fw/api/alive.h:120
            ok = cmdRing.submit(pci, bz::mld_cmd::grpSystem, bz::mld_cmd::initExtendedCfg,
                                bz::mld_cmd::wireVersion, reinterpret_cast<const uint8_t *>(&extCfg),
                                sizeof(extCfg), seq);
            break;
        }
        case BootPhase::WaitPhyCfgRsp: {
            bz::PhyCfgCmdV3 phyCfg{phyConfig, calibFlowTrigger, calibEventTrigger, {0, 0, 0, 0}};
            ok = cmdRing.submit(pci, bz::mld_cmd::grpLegacy, bz::mld_cmd::phyConfig,
                                bz::mld_cmd::wireVersion, reinterpret_cast<const uint8_t *>(&phyCfg),
                                sizeof(phyCfg), seq);
            break;
        }
        case BootPhase::WaitMccRsp: {
            bz::MccUpdateCmd mcc{};
            mcc.mcc = uint16_t((uint16_t('Z') << 8) | uint16_t('Z')); // 0x5a5a
            mcc.sourceId = 0x10u; // MCC_SOURCE_GET_CURRENT
            ok = cmdRing.submit(pci, bz::mld_cmd::grpLegacy, bz::mld_cmd::mccUpdate,
                                bz::mld_cmd::wireVersion, reinterpret_cast<const uint8_t *>(&mcc),
                                sizeof(mcc), seq);
            break;
        }
        case BootPhase::WaitTxAntRsp: {
            bz::TxAntCfgCmd ant{validTxAnt};
            ok = cmdRing.submit(pci, bz::mld_cmd::grpLegacy, bz::mld_cmd::txAntConfig,
                                bz::mld_cmd::wireVersion, reinterpret_cast<const uint8_t *>(&ant),
                                sizeof(ant), seq);
            break;
        }
        case BootPhase::WaitSocCfgRsp: {
            // Verified against Linux cfg/bz.c:83-90 (iwl_gl_mac_cfg) & fw/init.c:75-97:
            // discrete BE200 sets DISCRETE (BIT 0) | LOW_LATENCY (BIT 1) and xtal_latency = 12000.
            // Per Linux commit 64f55156f7ad / 1d5e595f384a, skip RFH_QUEUE_CONFIG_CMD when only
            // single default RX queue 0 (non-split 4 KiB RBs) is configured in ContextInfoV2.
            bz::SocConfigCmd soc{3u, 12000u};
            ok = cmdRing.submit(pci, bz::mld_cmd::grpSystem, bz::mld_cmd::socConfig,
                                bz::mld_cmd::wireVersion, reinterpret_cast<const uint8_t *>(&soc),
                                sizeof(soc), seq);
            break;
        }
        case BootPhase::WaitScanCfgRsp: {
            bz::ScanConfigV5 scanCfg{0, 0, 0, 0, validTxAnt, validRxAnt};
            ok = cmdRing.submit(pci, bz::scan_cmd::grpLong, bz::scan_cmd::scanCfg,
                                bz::mld_cmd::wireVersion, reinterpret_cast<const uint8_t *>(&scanCfg),
                                sizeof(scanCfg), seq);
            break;
        }
        case BootPhase::WaitPowerRsp: {
            bz::DevicePowerCmd power{0u, 0u}; // CAM mode, legacy group 0x00 (NOT grpLong 0x01)
            ok = cmdRing.submit(pci, bz::mld_cmd::grpLegacy, bz::mld_cmd::powerTable,
                                bz::mld_cmd::wireVersion, reinterpret_cast<const uint8_t *>(&power),
                                sizeof(power), seq);
            break;
        }
        case BootPhase::WaitMacOpenRsp:
            ok = mld.openStationMac(session.stationAddress(), seq);
            break;
        default:
            return false;
    }
    if (!ok) return false;
    bootCmdSeq = seq;
    bootPhase = nextPhase;
    return true;
}

bool Machine::waitBootReady(unsigned timeoutMs) {
    for (unsigned ms = 0; ms < timeoutMs; ++ms) {
        if (!poll(0)) return false;
        if (ready) return true;
        pci.sleepMs(1);
    }
    return ready && !faulted;
}

bool Machine::updateRegion(const Region &next) {
    if (!ready || faulted || scanner.isRunning() || !next.count) return false;
    return true;
}

bool Machine::subscribe(Signal signal) {
    if (!io || irqActive || !ready || faulted) return false;
    const int idx = pci.messageInterrupt();
    if (idx < 0 || !io->bind(idx)) return false;
    irqBase = irqObserved = io->interrupts();
    if (!io->interruptGate().open(signal)) {
        io->unbind();
        return false;
    }
    bool ok = false;
    if (useMsix) {
        ok = bz::writeUmacPrph(pci, bz::csr::uregChick, bz::csr::uregChickMsixEnable) &&
             pci.write32(bz::csr::msixRxIvarAdReg, 0x00000080u);
        for (uint32_t off = 0; ok && off < 48u; off += 4u) {
            ok = pci.write32(bz::csr::msixIvarAdReg + off, bz::csr::msixNonAutoClearWord);
        }
        ok = ok &&
             pci.write32(bz::csr::msixFhIntMaskAd, ~bz::csr::msixFhInitMask) &&
             pci.write32(bz::csr::msixHwIntMaskAd, ~bz::csr::msixHwInitMask);
    } else {
        ok = bz::writeUmacPrph(pci, bz::csr::uregChick, bz::csr::uregChickMsiEnable) &&
             pci.write32(bz::csr::intMask, bz::csr::intInitMaskBz);
    }
    if (!ok) {
        io->interruptGate().close();
        while (!io->interruptGate().quiet()) io->delayUs(1);
        io->unbind();
        return false;
    }
    irqActive = true;
    return true;
}

void Machine::handleRx(const bz::RxMessage &msg) {
    if (faulted) return;
    if (!(msg.notification && msg.groupId == bz::cmdGroupLegacy &&
          msg.cmd == bz::data_cmd::rxMpduCmd)) {
        lastRxCmd = (uint32_t(msg.groupId) << 24) | (uint32_t(msg.cmd) << 16) | msg.sequence;
    }

    if (syncCmdWaiting && !msg.notification && msg.sequence == syncCmdSeq) {
        const uint32_t copyLen =
            msg.payloadLen < sizeof(syncRspBuf) ? msg.payloadLen : uint32_t(sizeof(syncRspBuf));
        if (msg.payload && copyLen) __builtin_memcpy(syncRspBuf, msg.payload, copyLen);
        syncRspLen = msg.payloadLen;
        lastCmdStatus = 0;
        if (msg.payload && msg.payloadLen >= sizeof(uint32_t)) {
            __builtin_memcpy(&lastCmdStatus, msg.payload, sizeof(lastCmdStatus));
        }
        syncCmdDone = true;
        cmdRing.acknowledge(msg.sequence);
        return;
    }

    if (msg.notification && msg.groupId == bz::cmdGroupLegacy && msg.cmd == bz::cmdAliveNtfy) {
        if (boot.completeAlive(msg.payload, msg.payloadLen) != bz::BootStatus::Ok) {
            faulted = true;
            return;
        }
        if (boot.info().macValid) {
            __builtin_memcpy(card.address, boot.info().macAddress, 6);
            session.initialAddress(boot.info().macAddress);
        }
        const auto &aliveInfo = boot.info().aliveInfo;
        if (aliveInfo.umacErrAddr) umacErrAddr = aliveInfo.umacErrAddr;
        if (aliveInfo.lmac1ErrAddr) lmac1ErrAddr = aliveInfo.lmac1ErrAddr;
        if (aliveInfo.lmac2ErrAddr) lmac2ErrAddr = aliveInfo.lmac2ErrAddr;
        // Verified against Linux pcie/trans-gen2.c:404: enable full interrupt masks once ALIVE succeeds.
        const bool irqEnableOk = useMsix
            ? (pci.write32(bz::csr::msixFhIntMaskAd, ~bz::csr::msixFhInitMask) &&
               pci.write32(bz::csr::msixHwIntMaskAd, ~bz::csr::msixHwInitMask))
            : pci.write32(bz::csr::intMask, bz::csr::intInitMaskBz);
        if (!irqEnableOk) {
            faulted = true;
            return;
        }
        PnvmChunks selected = pnvmChunks;
        if (!selected.chunk0 && selected.resolve) {
            const uint16_t macType = bz::csr::hwRevType(boot.info().hwRev);
            const uint16_t rfId = bz::csr::hwRfidType(boot.info().hwRfId);
            if (!selected.resolve(boot.info().aliveInfo.skuId, macType, rfId, selected)) {
                faulted = true;
                return;
            }
        }
        if (!pnvm.stageAndKick(pci, boot, selected.chunk0, selected.len0,
                               selected.chunk1, selected.len1, fragmentedPnvm)) {
            faulted = true;
            return;
        }
        bootPhase = BootPhase::WaitPnvm;
        return;
    }

    if (msg.notification && msg.groupId == bz::cmdGroupRegNvm &&
        msg.cmd == bz::cmdPnvmInitCompleteNtfy) {
        if (!pnvm.completeNotification(msg)) {
            faulted = true;
            return;
        }
        if (!submitBootStep(BootPhase::WaitInitExtRsp)) faulted = true;
        return;
    }

    if (msg.notification && msg.groupId == bz::mld_cmd::grpLegacy &&
        msg.cmd == bz::mld_cmd::initCompleteNotif) {
        if (initCompleteSeen) return;
        initCompleteSeen = true;
        if (bootPhase == BootPhase::WaitInitComplete && !submitBootStep(BootPhase::WaitMccRsp)) {
            faulted = true;
        }
        return;
    }

    if (!msg.notification && awaitingBootRsp() && msg.sequence == bootCmdSeq) {
        cmdRing.acknowledge(msg.sequence);
        lastCmdStatus = 0;
        if (msg.payload && msg.payloadLen >= sizeof(uint32_t)) {
            __builtin_memcpy(&lastCmdStatus, msg.payload, sizeof(lastCmdStatus));
        }
        switch (bootPhase) {
            case BootPhase::WaitInitExtRsp:
                if (!submitBootStep(BootPhase::WaitPhyCfgRsp)) faulted = true;
                return;
            case BootPhase::WaitPhyCfgRsp:
                if (initCompleteSeen) {
                    if (!submitBootStep(BootPhase::WaitMccRsp)) faulted = true;
                } else {
                    bootPhase = BootPhase::WaitInitComplete;
                }
                return;
            case BootPhase::WaitMccRsp:
                if (!submitBootStep(BootPhase::WaitTxAntRsp)) faulted = true;
                return;
            case BootPhase::WaitTxAntRsp:
                if (!submitBootStep(BootPhase::WaitSocCfgRsp)) faulted = true;
                return;
            case BootPhase::WaitSocCfgRsp:
                if (!submitBootStep(BootPhase::WaitScanCfgRsp)) faulted = true;
                return;
            case BootPhase::WaitScanCfgRsp:
                if (!submitBootStep(BootPhase::WaitPowerRsp)) faulted = true;
                return;
            case BootPhase::WaitPowerRsp:
                fwConfigSent = true;
                if (!submitBootStep(BootPhase::WaitMacOpenRsp)) faulted = true;
                return;
            case BootPhase::WaitMacOpenRsp:
                if (lastCmdStatus != 0) {
                    faulted = true;
                    return;
                }
                bootPhase = BootPhase::Ready;
                ready = true;
                return;
            default:
                return;
        }
    }

    if (msg.groupId == bz::cmdGroupLegacy && msg.cmd == bz::data_cmd::txCmd) {
        Ticket ticket{};
        TxResult result = TxResult::Failed;
        if (txQueue.complete(msg, ticket, result) || dataTxQueue.complete(msg, ticket, result)) {
            session.completed(ticket, result);
            return;
        }
#ifdef WA_AWDL
        if (directAuxQueue.complete(msg, ticket, result) ||
            directTxQueue.complete(msg, ticket, result)) {
            session.completed(ticket, result);
            return;
        }
#endif
        return;
    }

    if (msg.notification && msg.groupId == bz::scan_cmd::grpLegacy &&
        msg.cmd == bz::scan_cmd::scanCompleteUmac) {
        uint64_t ownerId = 0;
        bool aborted = false;
        if (scanner.completeNotification(msg, ownerId, aborted)) {
            const ChannelSpec home = scanHome;
            scanHome = {};
            const bool ok =
                session.finished(ownerId, aborted ? Result::Cancelled : Result::Complete) &&
                session.returned(ownerId, home);
            if (!ok) faulted = true;
        }
        return;
    }

    if (msg.notification && msg.groupId == bz::cmdGroupLegacy &&
        msg.cmd == bz::data_cmd::rxMpduCmd) {
        bz::DecodedRxMpdu decoded{};
        if (!bz::decodeRxMpdu(msg.payload, msg.payloadLen, watch.observed(polledUs), rxClock,
                              decoded)) {
            return;
        }
        if (decoded.cipherRejected) {
            ++session.ignored;
            return;
        }

        const uint8_t *framePtr = decoded.frame;
        unsigned frameLen = decoded.frameLen;
        if (decoded.ccmpDecrypted || decoded.padLen) {
            // Strip hardware-retained 8-byte CCMP ExtIV and/or 2-byte post-header DWORD pad
            // (Linux mld/rx.c:2262-2271) so shared wa_wifi_read sees MAC header + contiguous body.
            const unsigned hdrAndIv = unsigned(decoded.macHdrLen) + unsigned(decoded.ccmpIvLen);
            if (decoded.macHdrLen == 0 || hdrAndIv > decoded.frameLen) {
                ++session.ignored;
                return;
            }
            const unsigned outLen = unsigned(decoded.frameLen) - unsigned(decoded.ccmpIvLen);
            if (outLen > sizeof(rxPlainBuf)) {
                ++session.ignored;
                return;
            }
            const unsigned srcBodyOff = hdrAndIv + unsigned(decoded.padLen);
            const unsigned bodyLen = outLen - unsigned(decoded.macHdrLen);
            __builtin_memcpy(rxPlainBuf, decoded.frame, decoded.macHdrLen);
            if (bodyLen) {
                __builtin_memcpy(rxPlainBuf + decoded.macHdrLen, decoded.frame + srcBodyOff, bodyLen);
            }
            framePtr = rxPlainBuf;
            frameLen = outLen;
        }

        Reception rx{framePtr, frameLen, {decoded.band, decoded.channel}, decoded.signalDbm,
                     scanner.isRunning() ? scanner.owner() : 0};
        rx.format = {RxFormat::Unknown, false, decoded.phyMode, decoded.widthMHz, decoded.streams};
        if (decoded.ccmpDecrypted) {
            rx.security = {decoded.ccmpPn, 1, decoded.ccmpKeyId, 1, 0, {}};
        }
#if defined(WA_AWDL) || defined(WA_EVENT_PROBE)
        rx.moment = decoded.moment;
#endif
        session.receive(rx);
        return;
    }

    if (!msg.notification) {
        lastCmdStatus = 0;
        if (msg.payload && msg.payloadLen >= sizeof(uint32_t)) {
            __builtin_memcpy(&lastCmdStatus, msg.payload, sizeof(lastCmdStatus));
        }
        cmdRing.acknowledge(msg.sequence);
    }
}

bool Machine::prepare(Flow, const Profile &ap, ChannelSpec target) {
    if (!ready || faulted || target != ap.channel) return false;
#ifdef WA_AWDL
    if (awdl.hasLink() && !leaveAwdlChannel()) return false;
#endif
    if (!mld.prepare(ap, target)) return false;
    if (!allocFwTxQueue(txQueue, 1u << 0, bz::txq_tid::mgmt) ||
        !allocFwTxQueue(dataTxQueue, 1u << 0, bz::txq_tid::be)) {
        freeFwTxQueue(dataTxQueue, 1u << 0, bz::txq_tid::be);
        freeFwTxQueue(txQueue, 1u << 0, bz::txq_tid::mgmt);
        mld.clear();
        return false;
    }
    return true;
}

bool Machine::bind(uint16_t aid, const Wmm &params, const LinkPhy &phy) {
    if (!ready || faulted) return false;
    return mld.bind(aid, params, phy);
}

bool Machine::contention(const Wmm &params) {
    if (!ready || faulted) return false;
    return mld.updateContention(params);
}

bool Machine::install(bool group, uint8_t slot, const uint8_t *key) {
    if (!ready || faulted) return false;
    return mld.installKey(group, slot, key);
}

Offer Machine::send(Ticket t, uint64_t, ChannelSpec ch, const uint8_t *bytes, unsigned n) {
    if (!ready || faulted) return Offer::Fault;
    if (!bytes || n < 10u || n > bz::TxQueue::maxFrameBytes) return Offer::Drop;

    const bool encrypted = (bytes[1] & 0x40u) != 0u;
    uint16_t flags = encrypted ? 0u : bz::tx_flags::encryptDis;
    uint32_t rate = 0;

    const bool isData = (bytes[0] & 0x0cu) == 0x08u;
    const bool isQosData = (bytes[0] & 0x8cu) == 0x88u;
    if (!isData || t.kind != Kind::Network || !mld.isAssociated()) {
        flags |= bz::tx_flags::highPri;
    }
    if (!isData || !mld.isAssociated()) {
        flags |= bz::tx_flags::cmdRate;
        rate = ((ch.band == 2) ? bz::rate_v2::modCck : bz::rate_v2::modOfdm) | bz::rate_v2::antAb;
    }
    bz::TxQueue &q = (isQosData && mld.isAssociated() && dataTxQueue.isActive()) ? dataTxQueue : txQueue;
    return q.submit(pci, t, bytes, uint16_t(n), rate, flags, 0);
}

bool Machine::clear() {
    if (!empty()) return false;
#ifdef WA_AWDL
    // Tear down AWDL LINK 3 (and its TVQM queue) before station PHY 0 is removed.
    if (awdl.hasLink() && !leaveAwdlChannel()) return false;
#endif
    // Remove dynamic TVQM queues BEFORE MldController::clear() sends STA_REMOVE(0).
    const bool qDataOk = freeFwTxQueue(dataTxQueue, 1u << 0, bz::txq_tid::be);
    const bool qMgmtOk = freeFwTxQueue(txQueue, 1u << 0, bz::txq_tid::mgmt);
    return mld.clear() && qDataOk && qMgmtOk;
}

bool Machine::changeAddress(const MacAddress &previous, const MacAddress &next) {
    if (!ready || faulted || !empty() || scanner.isRunning() || mld.hasLink()) {
        return false;
    }
    if (!(mld.stationMac() == previous)) return false;
    uint16_t rmSeq = 0;
    uint16_t addSeq = 0;
    if (!mld.removeStationMac(rmSeq) || !waitCmdAck(rmSeq)) {
        faulted = true;
        return false;
    }
    if (!mld.openStationMac(next, addSeq) || !waitCmdAck(addSeq)) {
        faulted = true;
        return false;
    }
    return true;
}

void Machine::captureFwError() {
    if (fwErrCaptured) return;
    fwErrCaptured = true;

    // Verified against Linux fw/dump.c & fw/error-dump.h:
    // UMAC table dwords: [0]=valid, [1]=error_id, [2]=blink1, [3]=blink2, [6..8]=data1..3.
    if (umacErrAddr) {
        uint32_t u[9]{};
        if (bz::readSram32(pci, umacErrAddr, u, 9)) {
            fwErr.umacErrValid = u[0];
            fwErr.umacErrId = u[1];
            fwErr.umacBlink1 = u[2];
            fwErr.umacBlink2 = u[3];
            fwErr.umacData1 = u[6];
            fwErr.umacData2 = u[7];
            fwErr.umacData3 = u[8];
        }
    }

    // LMAC table dwords: [0]=valid, [1]=error_id, [2]=trm_hw_status0, [4]=blink2, [7..8]=data1..2.
    uint32_t l[9]{};
    bool lmacRead = lmac1ErrAddr && bz::readSram32(pci, lmac1ErrAddr, l, 9);
    if ((!lmacRead || l[0] == 0) && lmac2ErrAddr) {
        uint32_t l2[9]{};
        if (bz::readSram32(pci, lmac2ErrAddr, l2, 9) && l2[0] != 0) {
            __builtin_memcpy(l, l2, sizeof(l));
            lmacRead = true;
        }
    }
    if (lmacRead) {
        fwErr.lmacErrValid = l[0];
        fwErr.lmacErrId = l[1];
        fwErr.lmacHwStatus0 = l[2];
        fwErr.lmacBlink2 = l[4];
        fwErr.lmacData1 = l[7];
        fwErr.lmacData2 = l[8];
    }
}

bool Machine::poll(uint64_t now) {
    polledUs = now;
    if (faulted) return false;
    if (!ready) {
        pci.read32(bz::csr::gpCntrl, lastGpCntrl);
        pci.read32(bz::csr::funcScratch, lastFuncScratch);
    }

    // Verified against Linux pcie/rx.c:1199-1209: wait for hardware ALIVE IRQ BIT(0)
    // before restocking the RX ring for the first time.
    if (!rxRestocked) {
        uint32_t status = 0;
        const uint32_t causeReg = useMsix ? bz::csr::msixHwIntCausesAd : bz::csr::intStatus;
        const uint32_t aliveBit = useMsix ? bz::csr::msixHwAliveBit : bz::csr::intBitAlive;
        const uint32_t errMask = useMsix
            ? (bz::csr::msixHwSwErrBzBit | bz::csr::msixHwErrBit | bz::csr::msixHwTopFatalBit)
            : (bz::csr::intBitSwErrBz | bz::csr::intBitHwErr);
        if (!pci.read32(causeReg, status)) {
            faulted = true;
            return false;
        }
        if (status) lastCsrInt |= status;
        if (status & errMask) {
            pci.write32(causeReg, status);
            captureFwError();
            faulted = true;
            return false;
        }
        if ((status & aliveBit) == 0) return !faulted;
        if (!pci.write32(causeReg, status) || !rxRing.restockAll(pci)) {
            faulted = true;
            return false;
        }
        aliveIrqSeen = true;
        rxRestocked = true;
        bootPhase = BootPhase::WaitAliveNtfy;
    } else {
        if (irqActive && io) irqObserved = io->interrupts();
        if (useMsix) {
            uint32_t fh = 0, hw = 0;
            if (!pci.read32(bz::csr::msixFhIntCausesAd, fh) ||
                !pci.read32(bz::csr::msixHwIntCausesAd, hw)) {
                faulted = true;
                return false;
            }
            if (fh) lastFhInt |= fh;
            if (hw) lastCsrInt |= hw;
            if (fh) pci.write32(bz::csr::msixFhIntCausesAd, fh);
            if (hw) pci.write32(bz::csr::msixHwIntCausesAd, hw);
            if ((hw & (bz::csr::msixHwSwErrBzBit | bz::csr::msixHwErrBit |
                       bz::csr::msixHwTopFatalBit)) ||
                (fh & bz::csr::msixFhErrBit)) {
                captureFwError();
                faulted = true;
                return false;
            }
        } else {
            uint32_t bits = 0;
            if (!pci.read32(bz::csr::intStatus, bits)) {
                faulted = true;
                return false;
            }
            if (bits) {
                lastCsrInt |= bits;
                pci.write32(bz::csr::intStatus, bits);
            }
            // Verified against Linux iwl-csr.h:637 & live BE200 silicon: BZ SW_ERR is BIT(5),
            // while pre-BZ BIT(25) fires harmlessly during boot and must not abort polling.
            if (bits & (bz::csr::intBitSwErrBz | bz::csr::intBitHwErr)) {
                captureFwError();
                faulted = true;
                return false;
            }
            if (bits) {
                // Verified against Linux pcie/rx.c:2165-2168: clear FH RX interrupt status bits.
                uint32_t fh = 0;
                if (pci.read32(bz::csr::fhIntStatus, fh) && fh) lastFhInt |= fh;
                if ((bits & (bz::csr::intBitFhRx | bz::csr::intBitSwRx)) ||
                    (fh & bz::csr::fhIntRxMask)) {
                    pci.write32(bz::csr::fhIntStatus, bz::csr::fhIntRxMask);
                }
            }
        }
    }

    const int delivered = rxRing.poll(pci, &Machine::rxEntry, this);
    if (delivered < 0) {
        faulted = true;
        return false;
    }
    return !faulted;
}

bool Machine::progress(uint64_t now) {
    if (faulted) return false;
#ifdef WA_AWDL
    if (directVisit.id) return progressVisit(now);
#else
    (void)now;
#endif
    return true;
}

Submission Machine::startScan(const ScanWork &work) {
    if (!ready || faulted) return Submission::Fault;
    if (work.home.primary && !card.region.permits(work.home)) return Submission::Refused;
#ifdef WA_AWDL
    if (awdl.hasLink() && !leaveAwdlChannel()) return Submission::Fault;
#endif
    uint16_t seq = 0;
    const Submission sub =
        scanner.start(work.id, work.plan, card.region, session.stationAddress(), seq);
    if (sub == Submission::Accepted) scanHome = work.home;
    return sub;
}

bool Machine::cancelScan(uint64_t id) {
    if (!scanner.isRunning() || scanner.owner() != id) return true;
    uint16_t seq = 0;
    return scanner.cancel(seq);
}

#ifdef WA_AWDL
bool Machine::leaveAwdlChannel() {
    const bool qOk = freeFwTxQueue(directTxQueue, 1u << bz::awdl_id::primaryStaId, bz::txq_tid::be);
    return awdl.leaveChannel() && qOk;
}

bool Machine::installAuxSta(const MacAddress &) {
    if (auxStaInstalled) return true;
    // Verified against Linux mld/sta.c:1072-1082,1207-1212: AUX_STA_CMD sets only sta_id and
    // lmac_id=0 (zeroed mac_addr), and its TVQM TXQ uses tid = IWL_MAX_TID_COUNT (8).
    bz::AuxStaCmd aux{};
    aux.staId = bz::awdl_id::auxStaId;
    aux.lmacId = 0u;
    uint32_t rspLen = 0;
    if (!sendSyncCmd(bz::mld_cmd::grpMacConf, bz::mld_cmd::auxSta,
                     &aux, sizeof(aux), nullptr, 0, rspLen)) {
        return false;
    }
    auxStaInstalled = true;
    if (!allocFwTxQueue(directAuxQueue, 1u << bz::awdl_id::auxStaId, bz::txq_tid::aux)) {
        removeAuxSta();
        return false;
    }
    return true;
}

bool Machine::removeAuxSta() {
    const bool qOk =
        freeFwTxQueue(directAuxQueue, 1u << bz::awdl_id::auxStaId, bz::txq_tid::aux);
    if (!auxStaInstalled) return qOk;
    bz::RemoveStaCmd rm{bz::awdl_id::auxStaId};
    uint32_t rspLen = 0;
    const bool rmOk = !faulted && sendSyncCmd(bz::mld_cmd::grpMacConf, bz::mld_cmd::staRemove,
                                              &rm, sizeof(rm), nullptr, 0, rspLen);
    auxStaInstalled = false;
    return qOk && rmOk;
}

bool Machine::acceptsVisit(ChannelSpec home, const VisitPlan &plan, bool) const {
    const uint64_t stop = visitStopAt(home, plan);
    return stop > plan.start && (stop - plan.start) >= minUsableVisitUs;
}

SettingResult Machine::identity(const MacAddress &local, bool on) {
    if (!ready || faulted || directVisit.id || scanner.isRunning() ||
        local == session.stationAddress()) {
        return {Setting::Refused};
    }
    if (on) {
        uint16_t macSeq = 0;
        const SettingResult res = awdl.setIdentity(local, true, &macSeq);
        if (res.state != Setting::Applied) return res;
        if (!waitCmdAck(macSeq) || !installAuxSta(local)) {
            uint16_t rmSeq = 0;
            if (!faulted && awdl.setIdentity(local, false, &rmSeq).state == Setting::Applied) {
                waitCmdAck(rmSeq);
            }
            return {Setting::Fault};
        }
        return res;
    }
    if (!directAuxQueue.empty() || !directTxQueue.empty()) return {Setting::Refused};
    if (awdl.hasLink() && !leaveAwdlChannel()) return {Setting::Fault};
    if (!removeAuxSta()) return {Setting::Fault};
    uint16_t rmSeq = 0;
    const SettingResult res = awdl.setIdentity(local, false, &rmSeq);
    if (res.state == Setting::Applied && !waitCmdAck(rmSeq)) return {Setting::Fault};
    return res;
}

Submission Machine::begin(const VisitRequest &request) {
    if (!ready || faulted) return Submission::Fault;
    const uint64_t now = watch.observed(polledUs);
    const uint64_t stop = visitStopAt(request.home, request.plan);
    const bool linked = request.home.primary != 0;
    if (directVisit.id || !request.id || !request.plan.scope.valid() || !awdl.hasIdentity() ||
        scanner.isRunning() || request.home != session.station().home() ||
        !permits(request.plan.channel, false) || stop <= now || (stop - now) < minUsableVisitUs ||
        (linked && (!session.online() || !permits(request.home, false) ||
                    request.plan.channel.primary == request.home.primary))) {
        return Submission::Refused;
    }
    directVisit = request;
    stopUs = stop;
    visitTuned = {};
    visitReturning = false;
    visitRestored = false;
    return Submission::Accepted;
}

bool Machine::recall(uint64_t id) {
    if (!id || id != directVisit.id) return false;
    if (!visitRestored) visitReturning = true;
    return true;
}

void Machine::closed(uint64_t id) {
    if (id != directVisit.id) return;
    directVisit = {};
    stopUs = 0;
    visitTuned = {};
    visitReturning = false;
    visitRestored = false;
}

bool Machine::finishVisit() {
    if (!directAuxQueue.empty() || !directTxQueue.empty()) return true;
    const ChannelSpec home = directVisit.home;
    const ChannelSpec listening = home.primary ? ChannelSpec{} : visitTuned;
    if (home.primary && awdl.hasLink()) {
        // Returning from off-home MCC excursion: release TVQM queue + PHY 2 / LINK 3 / STA 10.
        if (!leaveAwdlChannel()) {
            faulted = true;
            return false;
        }
    }
    visitTuned = {};
    visitRestored = true;
    return session.returnedVisit(directVisit.id, home, listening);
}

bool Machine::progressVisit(uint64_t now) {
    if (visitRestored) return true;
    const uint64_t stamp = watch.observed(now);
    if (visitReturning || stamp >= stopUs || session.station().needsHome()) {
        return finishVisit();
    }
    if (visitTuned.primary) return true;

    const ChannelSpec target = directVisit.plan.channel;
    const bool reuseStandalone = !directVisit.home.primary && directVisit.retained == target &&
                                 awdl.hasLink() && awdl.channel() == target;
    if (!reuseStandalone) {
        if (!directAuxQueue.empty() || !directTxQueue.empty()) return true;
        if (directTxQueue.isActive() &&
            !freeFwTxQueue(directTxQueue, 1u << bz::awdl_id::primaryStaId, bz::txq_tid::be)) {
            faulted = true;
            return false;
        }
        if (!awdl.tune(target, directVisit.home)) {
            faulted = true;
            return false;
        }
    }
    visitTuned = target;
    const uint64_t applied = watch.observed(now);
    if (applied >= stopUs || !session.readyVisit(directVisit.id, visitTuned, applied, stopUs)) {
        return finishVisit();
    }
    return true;
}

PeerReply Machine::bindPeer(const PeerIdentity &peer) {
    if (!ready || faulted || scanner.isRunning()) return PeerResult::Refused;
    return awdl.bindPeer(peer);
}

PeerReply Machine::releasePeer(const PeerIdentity &peer) {
    if (!ready || faulted) return PeerResult::Fault;
    const bool directEmpty = directAuxQueue.empty() && directTxQueue.empty();
    const bool isActive = awdl.hasActiveSta() &&
                          awdl.activeFlow().owner == peer.flow.owner &&
                          awdl.activeFlow().path == peer.flow.path;
    if (isActive) {
        if (!directEmpty) return PeerResult::Pending;
        if (!freeFwTxQueue(directTxQueue, 1u << bz::awdl_id::primaryStaId, bz::txq_tid::be)) {
            return PeerResult::Fault;
        }
    }
    return awdl.releasePeer(peer, directEmpty);
}

bool Machine::peerReady(const PeerIdentity &peer, ChannelSpec window, const LinkPhy &phy) const {
    const ChannelSpec actual = directVisit.id ? visitTuned : session.station().home();
    return ready && !faulted && !visitReturning && !scanner.isRunning() && actual.primary &&
           actual == window && directTxQueue.isActive() && awdl.peerReady(peer, window, phy);
}

PeerReply Machine::preparePeer(const PeerIdentity &peer, ChannelSpec window, const LinkPhy &phy) {
    if (!ready || faulted || scanner.isRunning()) return PeerResult::Refused;
    const ChannelSpec actual = directVisit.id ? visitTuned : session.station().home();
    if (!actual.primary || actual != window || visitReturning) return PeerResult::Pending;
    const bool directEmpty = directAuxQueue.empty() && directTxQueue.empty();
    const bool sameActivePeer = awdl.hasActiveSta() &&
                                awdl.activeFlow().owner == peer.flow.owner &&
                                awdl.activeFlow().path == peer.flow.path;
    const bool willRemoveSta =
        awdl.hasActiveSta() && (!awdl.hasLink() || awdl.channel() != window || !sameActivePeer);
    if (willRemoveSta) {
        if (!directEmpty) return PeerResult::Pending;
        if (!freeFwTxQueue(directTxQueue, 1u << bz::awdl_id::primaryStaId, bz::txq_tid::be)) {
            return PeerResult::Fault;
        }
    }
    const PeerReply reply = awdl.preparePeer(peer, window, session.station().home(), phy, directEmpty);
    if (reply.result == PeerResult::Applied && awdl.hasActiveSta() && !directTxQueue.isActive()) {
        if (!allocFwTxQueue(directTxQueue, 1u << bz::awdl_id::primaryStaId, bz::txq_tid::be)) {
            return PeerResult::Fault;
        }
    }
    return reply;
}

Offer Machine::transmitDirect(Ticket task, uint64_t deadline, ChannelSpec where,
                              const uint8_t *bytes, unsigned n) {
    if (!ready || faulted) return Offer::Fault;
    const ChannelSpec current = directVisit.id ? visitTuned : session.station().home();
    const uint8_t use = (task.kind == Kind::Network || task.kind == Kind::Action) ? VisitScope::data :
                        task.kind == Kind::Announcement ? VisitScope::announce :
                        task.kind == Kind::UnicastMI ? VisitScope::indication : VisitScope::group;
    if (!bytes || n < 10u || n > bz::TxQueue::maxFrameBytes || !awdl.hasIdentity() ||
        scanner.isRunning() || visitReturning || current != where) {
        return Offer::Drop;
    }
    if (directVisit.id) {
        if (!directVisit.plan.scope.allows(use)) return Offer::Drop;
        if (task.kind != Kind::Network && task.kind != Kind::Action &&
            task.owner != directVisit.plan.scope.session) {
            return Offer::Drop;
        }
        if (deadline > stopUs) deadline = stopUs;
    } else if (!session.online()) {
        return Offer::Drop;
    }

    const uint64_t now = watch.observed(polledUs);
    if (now >= deadline) return Offer::Busy;

    // On same-channel home operation, lazily bind virtual BSS_STA LINK 3 to Station PHY 0.
    if (!directVisit.id && (!awdl.hasLink() || awdl.channel() != where)) {
        if (directTxQueue.isActive() &&
            !freeFwTxQueue(directTxQueue, 1u << bz::awdl_id::primaryStaId, bz::txq_tid::be)) {
            return Offer::Fault;
        }
        if (!awdl.tune(where, where)) return Offer::Fault;
    }

    // All AWDL frames are unencrypted; announcements/MIs/multicast use internal AUX STA 11
    // (TID 15, explicit basic rate), while active STA 10 unicast data uses peer TVQM queue + TLC v6.
    uint16_t flags = bz::tx_flags::encryptDis;
    uint32_t rate = 0;
    const bool tlcData = task.kind == Kind::Network && awdl.hasActiveSta() &&
                         directTxQueue.isActive() &&
                         awdl.activeFlow().owner == task.owner &&
                         awdl.activeFlow().path.peer == task.path.peer;
    if (!tlcData) {
        flags |= bz::tx_flags::highPri | bz::tx_flags::cmdRate;
        rate = ((where.band == 2) ? bz::rate_v2::modCck : bz::rate_v2::modOfdm) | bz::rate_v2::antAb;
        return directAuxQueue.submit(pci, task, bytes, uint16_t(n), rate, flags, 0);
    }
    return directTxQueue.submit(pci, task, bytes, uint16_t(n), rate, flags, 0);
}
#endif

bool Machine::shutdown(Cause reason) {
    const bool stopping = session.stop(reason);
    bool irqStopped = true;
    if (irqActive && io) {
        auto &gate = io->interruptGate();
        gate.close();
        if (useMsix) {
            pci.write32(bz::csr::msixFhIntMaskAd, 0xffffffffu);
            pci.write32(bz::csr::msixHwIntMaskAd, 0xffffffffu);
        } else {
            pci.write32(bz::csr::intMask, 0);
        }
        while (!gate.quiet()) io->delayUs(1);
        irqStopped = io->unbind();
        irqActive = false;
    }
    scanner.reset();
#ifdef WA_AWDL
    bool awdlClosed = true;
    if (ready && !faulted) {
        awdlClosed = freeFwTxQueue(directTxQueue, 1u << bz::awdl_id::primaryStaId, bz::txq_tid::be) &&
                     awdlClosed;
        awdlClosed = removeAuxSta() && awdlClosed;
        awdlClosed = awdl.close() && awdlClosed;
    }
#else
    const bool awdlClosed = true;
#endif
    bool closed = true;
    if (ready && !faulted) {
        closed = freeFwTxQueue(dataTxQueue, 1u << 0, bz::txq_tid::be) && closed;
        closed = freeFwTxQueue(txQueue, 1u << 0, bz::txq_tid::mgmt) && closed;
        closed = mld.closeStationMac() && closed;
    }
    pnvm.reset();
    // Quiesce hardware and verify PCIe Transactions Pending == 0 BEFORE closing IOPCIDevice
    // and freeing DMA (DmaTransfer::drained() requires an open IOPCIDevice).
    const bool quiesced = boot.quiesce();
    bool dmaDrained = true;
    if (io && masterEnabled) {
        io->master(false);
        masterEnabled = false;
        dmaDrained = io->drained();
    }
    const bool stopped = quiesced && boot.release();
#ifdef WA_AWDL
    directTxQueue.reset();
    directAuxQueue.reset();
    auxStaInstalled = false;
    directVisit = {};
    stopUs = 0;
    visitTuned = {};
    visitReturning = false;
    visitRestored = false;
#endif
    dataTxQueue.reset();
    txQueue.reset();
    rxRing.reset();
    cmdRing.reset();
    ready = false;
    rxRestocked = false;
    aliveIrqSeen = false;
    initCompleteSeen = false;
    fwConfigSent = false;
    bootPhase = BootPhase::Idle;
    bootCmdSeq = 0;
    syncCmdWaiting = false;
    scanHome = {};
    return stopping && irqStopped && awdlClosed && closed && stopped && dmaDrained &&
           session.quiet();
}

} // namespace wa::intel::be200

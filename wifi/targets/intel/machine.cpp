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

    const bool queuesOk = cmdRing.init() && rxRing.init(rxEntries) && txQueue.init()
#ifdef WA_AWDL
                          && directTxQueue.init()
#endif
        ;
    if (!queuesOk) {
#ifdef WA_AWDL
        directTxQueue.reset();
#endif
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

    if (boot.start(images, rings) != bz::BootStatus::Ok || !rxRing.restockAll(pci) ||
        !card.identify(description(owners, directOwners))) {
        boot.stop();
        if (io && masterEnabled) {
            io->master(false);
            masterEnabled = false;
        }
#ifdef WA_AWDL
        directTxQueue.reset();
#endif
        txQueue.reset();
        rxRing.reset();
        cmdRing.reset();
        return false;
    }

    __builtin_memcpy(card.address, boot.info().macAddress, 6);
    session.initialAddress(boot.info().macAddress);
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
        for (uint32_t off = 0; ok && off < 32u; off += 4u) {
            ok = pci.write32(bz::csr::msixIvarAdReg + off, bz::csr::msixNonAutoClearWord);
        }
        ok = ok &&
             pci.write32(bz::csr::msixFhIntMaskAd, ~bz::csr::msixFhInitMask) &&
             pci.write32(bz::csr::msixHwIntMaskAd, ~bz::csr::msixHwInitMask);
    } else {
        ok = bz::writeUmacPrph(pci, bz::csr::uregChick, bz::csr::uregChickMsiEnable) &&
             pci.write32(bz::csr::intMask, bz::csr::intInitMask);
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

    if (msg.notification && msg.groupId == bz::cmdGroupLegacy && msg.cmd == bz::cmdAliveNtfy) {
        if (boot.completeAlive(msg.payload, msg.payloadLen) != bz::BootStatus::Ok) {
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
                               selected.chunk1, selected.len1)) {
            faulted = true;
        }
        return;
    }

    if (msg.notification && msg.groupId == bz::cmdGroupRegNvm &&
        msg.cmd == bz::cmdPnvmInitCompleteNtfy) {
        uint16_t seq = 0;
        if (!pnvm.completeNotification(msg) ||
            !mld.openStationMac(session.stationAddress(), seq)) {
            faulted = true;
            return;
        }
        ready = true;
        return;
    }

    if (!msg.notification && msg.groupId == bz::cmdGroupLegacy &&
        msg.cmd == bz::data_cmd::txCmd) {
        Ticket ticket{};
        TxResult result = TxResult::Failed;
        if (txQueue.complete(msg, ticket, result)) {
            session.completed(ticket, result);
            return;
        }
#ifdef WA_AWDL
        if (directTxQueue.complete(msg, ticket, result)) {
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
        if (decoded.ccmpDecrypted) {
            // Strip the 8-byte CCMP ExtIV retained by BE200 hardware so shared wa_wifi_read sees
            // MAC header immediately followed by LLC/SNAP + plaintext body.
            const unsigned bodyOff = unsigned(decoded.macHdrLen) + unsigned(decoded.ccmpIvLen);
            if (bodyOff > decoded.frameLen ||
                decoded.frameLen - decoded.ccmpIvLen > sizeof(rxPlainBuf)) {
                ++session.ignored;
                return;
            }
            __builtin_memcpy(rxPlainBuf, decoded.frame, decoded.macHdrLen);
            const unsigned bodyLen = decoded.frameLen - bodyOff;
            if (bodyLen) {
                __builtin_memcpy(rxPlainBuf + decoded.macHdrLen, decoded.frame + bodyOff, bodyLen);
            }
            framePtr = rxPlainBuf;
            frameLen = decoded.frameLen - decoded.ccmpIvLen;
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
        cmdRing.acknowledge(msg.sequence);
    }
}

bool Machine::prepare(Flow, const Profile &ap, ChannelSpec target) {
    if (!ready || faulted || target != ap.channel) return false;
#ifdef WA_AWDL
    if (awdl.hasLink() && !awdl.leaveChannel()) return false;
#endif
    return mld.prepare(ap, target);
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
    if (!isData || t.kind != Kind::Network || !mld.isAssociated()) {
        flags |= bz::tx_flags::highPri;
    }
    if (!isData || !mld.isAssociated()) {
        flags |= bz::tx_flags::cmdRate;
        rate = ((ch.band == 2) ? bz::rate_v2::modCck : bz::rate_v2::modOfdm) | bz::rate_v2::antAb;
    }
    return txQueue.submit(pci, t, bytes, uint16_t(n), rate, flags, 0);
}

bool Machine::clear() {
    if (!empty()) return false;
#ifdef WA_AWDL
    // Tear down AWDL LINK 3 before station PHY 0 is removed so no link references a deleted PHY.
    if (awdl.hasLink() && !awdl.leaveChannel()) return false;
#endif
    return mld.clear();
}

bool Machine::changeAddress(const MacAddress &previous, const MacAddress &next) {
    if (!ready || faulted || !empty() || scanner.isRunning() || mld.hasLink()) {
        return false;
    }
    if (!(mld.stationMac() == previous)) return false;
    uint16_t rmSeq = 0;
    uint16_t addSeq = 0;
    return mld.changeStationMac(next, rmSeq, addSeq);
}

bool Machine::poll(uint64_t now) {
    polledUs = now;
    if (faulted) return false;
    if (irqActive && io) {
        irqObserved = io->interrupts();
        if (useMsix) {
            uint32_t fh = 0, hw = 0;
            if (!pci.read32(bz::csr::msixFhIntCausesAd, fh) ||
                !pci.read32(bz::csr::msixHwIntCausesAd, hw)) {
                faulted = true;
                return false;
            }
            if (fh) pci.write32(bz::csr::msixFhIntCausesAd, fh);
            if (hw) pci.write32(bz::csr::msixHwIntCausesAd, hw);
        } else {
            uint32_t bits = 0;
            if (!pci.read32(bz::csr::intStatus, bits)) {
                faulted = true;
                return false;
            }
            if (bits) pci.write32(bz::csr::intStatus, bits);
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
    if (awdl.hasLink() && !awdl.leaveChannel()) return Submission::Fault;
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
bool Machine::acceptsVisit(ChannelSpec home, const VisitPlan &plan, bool) const {
    const uint64_t stop = visitStopAt(home, plan);
    return stop > plan.start && (stop - plan.start) >= minUsableVisitUs;
}

SettingResult Machine::identity(const MacAddress &local, bool on) {
    if (!ready || faulted || directVisit.id || scanner.isRunning() ||
        local == session.stationAddress()) {
        return {Setting::Refused};
    }
    return awdl.setIdentity(local, on);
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
    if (!directTxQueue.empty()) return true;
    const ChannelSpec home = directVisit.home;
    const ChannelSpec listening = home.primary ? ChannelSpec{} : visitTuned;
    if (home.primary && awdl.hasLink()) {
        // Returning from off-home MCC excursion: release PHY 2 / LINK 3 / STA 10 so station PHY 0 owns the air.
        if (!awdl.leaveChannel()) {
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
        if (!directTxQueue.empty()) return true;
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
    return awdl.releasePeer(peer, directTxQueue.empty());
}

bool Machine::peerReady(const PeerIdentity &peer, ChannelSpec window, const LinkPhy &phy) const {
    const ChannelSpec actual = directVisit.id ? visitTuned : session.station().home();
    return ready && !faulted && !visitReturning && !scanner.isRunning() && actual.primary &&
           actual == window && awdl.peerReady(peer, window, phy);
}

PeerReply Machine::preparePeer(const PeerIdentity &peer, ChannelSpec window, const LinkPhy &phy) {
    if (!ready || faulted || scanner.isRunning()) return PeerResult::Refused;
    const ChannelSpec actual = directVisit.id ? visitTuned : session.station().home();
    if (!actual.primary || actual != window || visitReturning) return PeerResult::Pending;
    return awdl.preparePeer(peer, window, session.station().home(), phy, directTxQueue.empty());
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
        if (!awdl.tune(where, where)) return Offer::Fault;
    }

    // All AWDL frames are unencrypted; control/announcements/MIs/multicast use explicit basic rate,
    // while active STA 10 unicast data uses firmware TLC v6 (HE80/VHT80/HT).
    uint16_t flags = bz::tx_flags::encryptDis;
    uint32_t rate = 0;
    const bool tlcData = task.kind == Kind::Network && awdl.hasActiveSta() &&
                         awdl.activeFlow().owner == task.owner &&
                         awdl.activeFlow().path.peer == task.path.peer;
    if (!tlcData) {
        flags |= bz::tx_flags::highPri | bz::tx_flags::cmdRate;
        rate = ((where.band == 2) ? bz::rate_v2::modCck : bz::rate_v2::modOfdm) | bz::rate_v2::antAb;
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
    const bool awdlClosed = (!ready || faulted) ? true : awdl.close();
#else
    const bool awdlClosed = true;
#endif
    const bool closed = (!ready || faulted) ? true : mld.closeStationMac();
    pnvm.reset();
    const bool stopped = boot.stop();
    bool dmaDrained = true;
    if (io && masterEnabled) {
        io->master(false);
        masterEnabled = false;
        dmaDrained = io->drained();
    }
#ifdef WA_AWDL
    directTxQueue.reset();
    directVisit = {};
    stopUs = 0;
    visitTuned = {};
    visitReturning = false;
    visitRestored = false;
#endif
    txQueue.reset();
    rxRing.reset();
    cmdRing.reset();
    ready = false;
    scanHome = {};
    return stopping && irqStopped && awdlClosed && closed && stopped && dmaDrained &&
           session.quiet();
}

} // namespace wa::intel::be200

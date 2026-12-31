#include "machine.hpp"

namespace wa::intel::be200 {

void Machine::rxEntry(void *ctx, const bz::RxMessage &msg) {
    static_cast<Machine *>(ctx)->handleRx(msg);
}

bool Machine::start(const bz::BootImages &images, const PnvmChunks &pnvmData, uint32_t rxEntries,
                    BlockAckPolicy owners, BlockAckPolicy directOwners) {
    if (ready || faulted) return false;
    rxClock = {};
    scanHome = {};
    pnvmChunks = pnvmData;

    if (!cmdRing.init() || !rxRing.init(rxEntries) || !txQueue.init()) {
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

    if (boot.start(images, rings) != bz::BootStatus::Ok || !rxRing.restockAll(pci) ||
        !card.identify(description(owners, directOwners))) {
        boot.stop();
        txQueue.reset();
        rxRing.reset();
        cmdRing.reset();
        return false;
    }

    __builtin_memcpy(card.address, boot.info().macAddress, 6);
    session.initialAddress(boot.info().macAddress);
    return true;
}

void Machine::handleRx(const bz::RxMessage &msg) {
    if (faulted) return;

    if (msg.notification && msg.groupId == bz::cmdGroupLegacy && msg.cmd == bz::cmdAliveNtfy) {
        if (boot.completeAlive(msg.payload, msg.payloadLen) != bz::BootStatus::Ok ||
            !pnvm.stageAndKick(pci, boot, pnvmChunks.chunk0, pnvmChunks.len0,
                               pnvmChunks.chunk1, pnvmChunks.len1)) {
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
        }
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
    if (!txQueue.empty()) return false;
    return mld.clear();
}

bool Machine::changeAddress(const MacAddress &previous, const MacAddress &next) {
    if (!ready || faulted || !txQueue.empty() || scanner.isRunning() || mld.hasLink()) {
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
    const int delivered = rxRing.poll(pci, &Machine::rxEntry, this);
    if (delivered < 0) {
        faulted = true;
        return false;
    }
    return !faulted;
}

Submission Machine::startScan(const ScanWork &work) {
    if (!ready || faulted) return Submission::Fault;
    if (work.home.primary && !card.region.permits(work.home)) return Submission::Refused;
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

bool Machine::shutdown(Cause reason) {
    const bool stopping = session.stop(reason);
    scanner.reset();
    const bool closed = (!ready || faulted) ? true : mld.closeStationMac();
    pnvm.reset();
    const bool stopped = boot.stop();
    txQueue.reset();
    rxRing.reset();
    cmdRing.reset();
    ready = false;
    scanHome = {};
    return stopping && closed && stopped && session.quiet();
}

} // namespace wa::intel::be200

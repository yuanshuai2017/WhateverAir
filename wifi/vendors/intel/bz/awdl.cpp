#include "awdl.hpp"

namespace wa::intel::bz {

namespace {
bool samePhy(const LinkPhy &a, const LinkPhy &b) {
    return a.channel == b.channel && a.mode == b.mode && a.streams == b.streams &&
           a.peerRxNss == b.peerRxNss && a.htMcs[0] == b.htMcs[0] && a.htMcs[1] == b.htMcs[1] &&
           a.vhtTxMcs == b.vhtTxMcs && a.heTxMcs == b.heTxMcs;
}

uint8_t encodeTlcWidth(uint8_t widthMHz) {
    switch (widthMHz) {
        case 20: return tlc_cw::mhz20;
        case 40: return tlc_cw::mhz40;
        case 80: return tlc_cw::mhz80;
        case 160: return tlc_cw::mhz160;
        default: return tlc_cw::mhz20;
    }
}

uint32_t mcsMaskFromVhtCode(uint16_t map, unsigned nssIdx) {
    const unsigned code = (unsigned(map) >> (nssIdx * 2u)) & 3u;
    if (code == 0u) return 0xffu;   // MCS 0..7
    if (code == 1u) return 0x1ffu;  // MCS 0..8
    if (code == 2u) return 0x3ffu;  // MCS 0..9
    return 0u;
}

uint32_t mcsMaskFromHeCode(uint16_t map, unsigned nssIdx) {
    const unsigned code = (unsigned(map) >> (nssIdx * 2u)) & 3u;
    if (code == 0u) return 0xffu;   // MCS 0..7
    if (code == 1u) return 0x3ffu;  // MCS 0..9
    if (code == 2u) return 0xfffu;  // MCS 0..11
    return 0u;
}

void fillAwdlAcQos(AcQos (&ac)[5]) {
    // BZ FW order: 0=BK, 1=BE, 2=VI, 3=VO, 4=BE fallback; fifosMask = BIT(txf).
    static constexpr struct { uint16_t cwMin, cwMax, txop; uint8_t aifsn; } defs[4] = {
        {15, 1023, 0, 7},     // AC_BK
        {15, 1023, 0, 3},     // AC_BE
        {7, 15, 3008, 2},     // AC_VI
        {3, 7, 1504, 2},      // AC_VO
    };
    for (unsigned i = 0; i < 4; ++i) {
        ac[i].cwMin = defs[i].cwMin;
        ac[i].cwMax = defs[i].cwMax;
        ac[i].aifsn = defs[i].aifsn;
        ac[i].fifosMask = uint8_t(1u << i);
        ac[i].edcaTxop = defs[i].txop;
    }
    ac[4] = ac[1];
}
} // namespace

bool AwdlController::sendMac(CtxtAction action, uint16_t &seq) {
    // Verified against Linux mld/iface.c:251-254,453-463:
    // - Adding a MAC context with is_assoc=1 is forbidden in BE200 FW (UMAC assert 0x2010312a).
    // - REMOVE sends only id_and_color + action.
    MacConfigCmd req{};
    req.idAndColor = awdl_id::macId;
    req.action = uint32_t(action);
    if (action != CtxtAction::Remove) {
        req.macType = mac_type::bssSta;
        __builtin_memcpy(req.localMldAddr, localMac.bytes, 6);
        req.filterFlags = mac_filter::acceptControlAndMgmt | mac_filter::acceptGrp |
                          mac_filter::acceptBeacon | mac_filter::acceptBcastProbeResp;
        req.wifiGen.heSupport = 1;
    }
    return cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::macConfig, mld_cmd::wireVersion,
                      reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq);
}

bool AwdlController::sendPhy(CtxtAction action, ChannelSpec ch, uint16_t &seq) {
    PhyContextCmd req{};
    req.idAndColor = awdl_id::ownPhyId;
    req.action = uint32_t(action);
    if (action != CtxtAction::Remove) {
        if (!encodeChannelInfo(ch, req.ci)) return false;
        // Verified against Linux mld/phy.c:141-171: lmac_id=0 and secondary_ctrl_chnl_loc = ctrl_pos ^ 4.
        req.lmacId = 0u;
        req.secondaryCtrlChnlLoc = uint8_t(req.ci.ctrlPos ^ 0x4u);
    }
    return cmd.submit(pci, mld_cmd::grpLegacy, mld_cmd::phyContext, mld_cmd::wireVersion,
                      reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq);
}

bool AwdlController::sendLink(CtxtAction action, bool active, uint32_t phyId, ChannelSpec ch, uint16_t &seq) {
    // Verified against Linux mld/link.c:59-84,469-545: ADD creates inactive link (phyId=0xffffffff),
    // MODIFY activates/deactivates, REMOVE carries only link_id + phyId=0xffffffff.
    LinkConfigCmd req{};
    req.action = uint32_t(action);
    req.linkId = awdl_id::linkId;
    if (action == CtxtAction::Remove) {
        req.phyId = 0xffffffffu;
    } else if (action == CtxtAction::Add) {
        req.macId = awdl_id::macId;
        req.phyId = 0xffffffffu;
        __builtin_memcpy(req.localLinkAddr, localMac.bytes, 6);
    } else {
        req.macId = awdl_id::macId;
        req.phyId = active ? phyId : 0xffffffffu;
        __builtin_memcpy(req.localLinkAddr, localMac.bytes, 6);
        req.active = active ? 1u : 0u;
        req.modifyMask = link_modify::active;
        if (active) {
            req.modifyMask |= link_modify::ratesInfo | link_modify::qosParams | link_modify::beaconTiming;
            req.cckRates = (ch.band == 2) ? 0x0fu : 0u;
            req.ofdmRates = 0xffu;
            req.shortSlot = 0x10u;
            req.qosFlags = 0x01u;
            fillAwdlAcQos(req.ac);
            req.bi = 100u;
            req.dtimInterval = 1u;
            __builtin_memcpy(req.refBssidAddr, bssid.bytes, 6);
            __builtin_memcpy(req.ibssBssidAddr, bssid.bytes, 6);
        }
    }
    return cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::linkConfig, mld_cmd::wireVersion,
                      reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq);
}

bool AwdlController::sendSta(const MacAddress &remote, const LinkPhy &phy, uint16_t &seq) {
    StaCfgCmd req{};
    req.staId = awdl_id::primaryStaId;
    req.linkMask = 1u << awdl_id::linkId;
    __builtin_memcpy(req.peerMldAddress, remote.bytes, 6);
    __builtin_memcpy(req.peerLinkAddress, remote.bytes, 6);
    req.stationType = sta_type::link;
    req.assocId = 1u;
    req.mimo = (phy.active() && phy.streams >= 2) ? 1u : 0u;
    req.ackEnabled = 1u;
    req.txAmpduSpacing = 4u; // 2 us spacing
    req.txAmpduMaxSize = phy.he() ? 7u : (phy.vht() ? 6u : 3u);
    return cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::staConfig, mld_cmd::wireVersion,
                      reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq);
}

bool AwdlController::sendTlc(const LinkPhy &phy, uint16_t &seq) {
    const ChannelSpec op = phy.channel ? phy.operating() : activeChannel;
    if (!op.valid()) return false;

    TlcConfigCmdV6 req{};
    req.staMask = 1u << awdl_id::primaryStaId;
    req.phyId = activePhyId;
    req.maxChWidth = encodeTlcWidth(op.widthMHz);
    req.chains = (phy.active() && phy.streams >= 2) ? tlc_chains::chainAb : tlc_chains::chainA;
    req.nonHtRates = (op.band == 2) ? 0x0fffu : 0x0ff0u;
    req.maxMpduLen = awdl_id::maxMpduLen;

    if (phy.mode == PhyMode::He) {
        req.mode = tlc_mode::he;
        req.flags = tlc_flags::ldpc | tlc_flags::stbc;
        req.htRates[0][0] = mcsMaskFromHeCode(phy.heTxMcs, 0);
        if (phy.streams >= 2) req.htRates[1][0] = mcsMaskFromHeCode(phy.heTxMcs, 1);
    } else if (phy.mode == PhyMode::Vht) {
        req.mode = tlc_mode::vht;
        req.flags = tlc_flags::ldpc | tlc_flags::stbc;
        req.sgiChWidthSupp = uint8_t((1u << tlc_cw::mhz20) | (1u << tlc_cw::mhz40) | (1u << tlc_cw::mhz80));
        req.htRates[0][0] = mcsMaskFromVhtCode(phy.vhtTxMcs, 0);
        if (phy.streams >= 2) req.htRates[1][0] = mcsMaskFromVhtCode(phy.vhtTxMcs, 1);
    } else if (phy.mode == PhyMode::Ht) {
        req.mode = tlc_mode::ht;
        req.flags = tlc_flags::ldpc;
        req.sgiChWidthSupp = uint8_t((1u << tlc_cw::mhz20) | (1u << tlc_cw::mhz40));
        req.htRates[0][0] = phy.htMcs[0];
        if (phy.streams >= 2) req.htRates[1][0] = phy.htMcs[1];
    } else {
        req.mode = tlc_mode::nonHt;
    }

    return cmd.submit(pci, awdl_cmd::grpDataPath, awdl_cmd::tlcConfig, mld_cmd::wireVersion,
                      reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq);
}

bool AwdlController::clearStaAndBa() {
    uint16_t seq = 0;
    for (uint8_t tid = 0; tid < 8; ++tid) {
        if ((rxBaMask & (1u << tid)) == 0) continue;
        RxBaidCfgCmdV2 req{};
        req.action = rx_baid_action::remove;
        req.u.remove.staIdMask = 1u << awdl_id::primaryStaId;
        req.u.remove.tid = tid;
        if (!cmd.submit(pci, awdl_cmd::grpDataPath, awdl_cmd::rxBaidConfig,
                        mld_cmd::wireVersion, reinterpret_cast<const uint8_t *>(&req),
                        sizeof(req), seq)) {
            return false;
        }
        rxBaMask &= uint8_t(~(1u << tid));
    }
    txBaMask = 0;

    if (staInstalled) {
        RemoveStaCmd rm{awdl_id::primaryStaId};
        if (!cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::staRemove, mld_cmd::wireVersion,
                        reinterpret_cast<const uint8_t *>(&rm), sizeof(rm), seq)) {
            return false;
        }
        staInstalled = false;
    }
    activePeerFlow = {};
    activePeerRemote = {};
    activePeerPhy = {};
    return true;
}

int AwdlController::findSlot(const PeerIdentity &p) const {
    if (!p.flow.valid() || p.flow.path.interface != Interface::Direct ||
        p.flow.path.peer == 0 || p.flow.path.peer > Counters::peers) {
        return -1;
    }
    return int(p.flow.path.peer - 1u);
}

bool AwdlController::emptyPeers() const {
    for (const auto &s : peers) {
        if (s.bound) return false;
    }
    return true;
}

SettingResult AwdlController::setIdentity(const MacAddress &mac, bool on, uint16_t *outSeq) {
    if (!mac.valid()) return {Setting::Refused};
    if (on) {
        if (macInstalled || !emptyPeers() || linkInstalled) return {Setting::Refused};
        localMac = mac;
        uint16_t seq = 0;
        if (!sendMac(CtxtAction::Add, seq)) {
            localMac = {};
            return {Setting::Fault};
        }
        if (outSeq) *outSeq = seq;
        macInstalled = true;
        return {Setting::Applied, true, 0};
    }
    if (!macInstalled || !(mac == localMac) || !emptyPeers()) return {Setting::Refused};
    if (linkInstalled && !leaveChannel()) return {Setting::Fault};
    uint16_t seq = 0;
    if (!sendMac(CtxtAction::Remove, seq)) return {Setting::Fault};
    if (outSeq) *outSeq = seq;
    macInstalled = false;
    localMac = {};
    return {Setting::Applied, true, 0};
}

bool AwdlController::tune(ChannelSpec target, ChannelSpec stationHome) {
    if (!macInstalled || !target.valid() || target.widthMHz > 80) return false;

    const bool shareHomePhy = stationHome.valid() && stationHome == target;
    const uint32_t desiredPhyId = shareHomePhy ? 0u : awdl_id::ownPhyId;

    // Fast path: already tuned to the exact channel & PHY assignment.
    if (linkInstalled && activeChannel == target && activePhyId == desiredPhyId) {
        return true;
    }

    uint16_t seq = 0;
    // Switching PHY ownership or channel invalidates active peer STA 10 first.
    if (staInstalled && !clearStaAndBa()) return false;

    // If PHY assignment changes (shared PHY 0 <-> own PHY 2), deactivate and remove LINK 3 before re-adding.
    if (linkInstalled && activePhyId != desiredPhyId) {
        if (!sendLink(CtxtAction::Modify, false, activePhyId, activeChannel, seq) ||
            !sendLink(CtxtAction::Remove, false, activePhyId, activeChannel, seq)) {
            return false;
        }
        linkInstalled = false;
        if (ownPhyInstalled && shareHomePhy) {
            if (!sendPhy(CtxtAction::Remove, activeChannel, seq)) return false;
            ownPhyInstalled = false;
        }
    }

    if (!shareHomePhy) {
        if (!ownPhyInstalled) {
            if (!sendPhy(CtxtAction::Add, target, seq)) return false;
            ownPhyInstalled = true;
        } else if (activeChannel != target) {
            if (!sendPhy(CtxtAction::Modify, target, seq)) return false;
        }
    }

    if (!linkInstalled) {
        if (!sendLink(CtxtAction::Add, false, desiredPhyId, target, seq)) return false;
        linkInstalled = true;
    }
    if (!sendLink(CtxtAction::Modify, true, desiredPhyId, target, seq)) return false;

    activePhyId = desiredPhyId;
    activeChannel = target;
    return true;
}

bool AwdlController::leaveChannel() {
    if (!clearStaAndBa()) return false;
    uint16_t seq = 0;
    if (linkInstalled) {
        if (!sendLink(CtxtAction::Modify, false, activePhyId, activeChannel, seq) ||
            !sendLink(CtxtAction::Remove, false, activePhyId, activeChannel, seq)) {
            return false;
        }
        linkInstalled = false;
    }
    if (ownPhyInstalled) {
        if (!sendPhy(CtxtAction::Remove, activeChannel, seq)) return false;
        ownPhyInstalled = false;
    }
    activeChannel = {};
    activePhyId = awdl_id::ownPhyId;
    return true;
}

bool AwdlController::close() {
    if (!leaveChannel()) return false;
    for (auto &s : peers) s = {};
    if (!macInstalled) return true;
    uint16_t seq = 0;
    if (!sendMac(CtxtAction::Remove, seq)) return false;
    macInstalled = false;
    localMac = {};
    return true;
}

PeerReply AwdlController::bindPeer(const PeerIdentity &peer) {
    const int idx = findSlot(peer);
    if (idx < 0 || !macInstalled || !peer.remote.valid() || peer.remote == localMac ||
        !peer.network.valid()) {
        return PeerResult::Refused;
    }
    auto &slot = peers[idx];
    if (slot.bound && (slot.flow.owner != peer.flow.owner || !(slot.remote == peer.remote))) {
        return PeerResult::Refused;
    }
    slot.flow = peer.flow;
    slot.remote = peer.remote;
    slot.network = peer.network;
    slot.bound = true;
    // Record AWDL cluster BSSID for LINK 3 programming without evicting active primary STA 10.
    bssid = peer.network;
    return {PeerResult::Applied, false, 0, ScanRetention::Detach, PeerScope::Station, false};
}

PeerReply AwdlController::releasePeer(const PeerIdentity &peer, bool txEmpty) {
    const int idx = findSlot(peer);
    if (idx < 0) return PeerResult::Refused;
    auto &slot = peers[idx];
    if (!slot.bound) {
        return {PeerResult::Applied, false, 0, ScanRetention::Detach, PeerScope::Station, false};
    }

    const bool isActive = staInstalled && activePeerFlow.owner == peer.flow.owner &&
                          activePeerFlow.path == peer.flow.path;
    if (isActive) {
        if (!txEmpty) return PeerResult::Pending;
        if (!clearStaAndBa()) return PeerResult::Fault;
    }
    slot = {};
    return {PeerResult::Applied, isActive, 0, ScanRetention::Detach, PeerScope::Station, false};
}

PeerReply AwdlController::preparePeer(const PeerIdentity &peer, ChannelSpec window,
                                      ChannelSpec stationHome, const LinkPhy &phy, bool txEmpty) {
    const int idx = findSlot(peer);
    if (idx < 0 || !macInstalled || !window.valid() || window.widthMHz > 80) {
        return PeerResult::Refused;
    }
    auto &slot = peers[idx];
    if (!slot.bound || slot.flow.owner != peer.flow.owner || !(slot.remote == peer.remote)) {
        return PeerResult::Refused;
    }
    const LinkPhy resolved = phy.channel ? phy : LinkPhy::legacy(window);
    const ChannelSpec op = resolved.operating();
    if (!op.valid() || op.primary != window.primary || op.band != window.band ||
        op.widthMHz > window.widthMHz) {
        return PeerResult::Refused;
    }

    bssid = peer.network;
    if (!linkInstalled || activeChannel != window) {
        if (!txEmpty) return PeerResult::Pending;
        if (!tune(window, stationHome)) return PeerResult::Fault;
    }

    slot.phy = resolved;

    const bool sameActivePeer = staInstalled && activePeerFlow.owner == peer.flow.owner &&
                                activePeerFlow.path == peer.flow.path &&
                                activePeerRemote == peer.remote;
    if (sameActivePeer && samePhy(activePeerPhy, resolved)) {
        return {PeerResult::Applied, false, 0, ScanRetention::Detach, PeerScope::Station, false};
    }

    // Drain in-flight direct TX frames before modifying or replacing primary STA 10 (AWDLFix66).
    if (!txEmpty) return PeerResult::Pending;

    if (staInstalled && !sameActivePeer) {
        if (!clearStaAndBa()) return PeerResult::Fault;
    }

    uint16_t seq = 0;
    if (!sendSta(peer.remote, resolved, seq) || !sendTlc(resolved, seq)) {
        return PeerResult::Fault;
    }

    const bool reset = !sameActivePeer;
    staInstalled = true;
    activePeerFlow = peer.flow;
    activePeerRemote = peer.remote;
    activePeerPhy = resolved;
    return {PeerResult::Applied, true, 0, ScanRetention::Detach, PeerScope::Station, reset};
}

bool AwdlController::peerReady(const PeerIdentity &peer, ChannelSpec window,
                               const LinkPhy &phy) const {
    if (!macInstalled || !linkInstalled || !staInstalled || activeChannel != window) {
        return false;
    }
    const LinkPhy resolved = phy.channel ? phy : LinkPhy::legacy(window);
    return activePeerFlow.owner == peer.flow.owner && activePeerFlow.path == peer.flow.path &&
           activePeerRemote == peer.remote && samePhy(activePeerPhy, resolved);
}

Setting AwdlController::agreement(const Agreement &a, bool enable) {
    if (a.flow.path.interface != Interface::Direct || a.flow.path.tid >= 8) {
        return Setting::Refused;
    }
    const uint8_t bit = uint8_t(1u << a.flow.path.tid);
    const bool matchesActive = staInstalled && activePeerFlow.owner == a.flow.owner &&
                               activePeerFlow.path.peer == a.flow.path.peer;

    if (!enable) {
        if (!matchesActive) return Setting::Applied;
        if (a.transmit) {
            txBaMask &= uint8_t(~bit);
            return Setting::Applied;
        }
        if ((rxBaMask & bit) != 0) {
            RxBaidCfgCmdV2 req{};
            req.action = rx_baid_action::remove;
            req.u.remove.staIdMask = 1u << awdl_id::primaryStaId;
            req.u.remove.tid = a.flow.path.tid;
            uint16_t seq = 0;
            if (!cmd.submit(pci, awdl_cmd::grpDataPath, awdl_cmd::rxBaidConfig,
                            mld_cmd::wireVersion, reinterpret_cast<const uint8_t *>(&req),
                            sizeof(req), seq)) {
                return Setting::Fault;
            }
            rxBaMask &= uint8_t(~bit);
        }
        return Setting::Applied;
    }

    if (!matchesActive || !a.valid()) return Setting::Refused;
    if (a.transmit) {
        txBaMask |= bit;
        return Setting::Applied;
    }

    RxBaidCfgCmdV2 req{};
    req.action = rx_baid_action::add;
    req.u.alloc.staIdMask = 1u << awdl_id::primaryStaId;
    req.u.alloc.tid = a.flow.path.tid;
    req.u.alloc.ssn = a.head;
    req.u.alloc.winSize = a.width;
    uint16_t seq = 0;
    if (!cmd.submit(pci, awdl_cmd::grpDataPath, awdl_cmd::rxBaidConfig, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq)) {
        return Setting::Fault;
    }
    rxBaMask |= bit;
    return Setting::Applied;
}

} // namespace wa::intel::bz

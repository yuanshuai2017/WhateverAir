#include "mld.hpp"

namespace wa::intel::bz {

namespace {
uint8_t encodeWidth(uint8_t widthMHz) {
    switch (widthMHz) {
        case 20: return phy_width::mhz20;
        case 40: return phy_width::mhz40;
        case 80: return phy_width::mhz80;
        case 160: return phy_width::mhz160;
        default: return 0xff;
    }
}

void fillDefaultAcQos(AcQos (&ac)[5], const Wmm *wmm) {
    // WhateverAir Wmm::ac[] is in wire ACI order (0=BE, 1=BK, 2=VI, 3=VO).
    // Intel FW LinkConfigCmd::ac[] uses enum iwl_ac (0=AC_BK, 1=AC_BE, 2=AC_VI, 3=AC_VO)
    // and BZ EDCA TX FIFOs (0=BK, 1=BE, 2=VI, 3=VO) with fifosMask = BIT(txf).
    static constexpr uint8_t fwToWireAc[4] = {1, 0, 2, 3};
    for (unsigned fwAc = 0; fwAc < 4; ++fwAc) {
        const unsigned wireAc = fwToWireAc[fwAc];
        ac[fwAc].fifosMask = uint8_t(1u << fwAc);
        if (wmm && wmm->active && wmm->ac[wireAc].cwMax) {
            const auto &p = wmm->ac[wireAc];
            ac[fwAc].cwMin = p.cwMin;
            ac[fwAc].cwMax = p.cwMax;
            ac[fwAc].aifsn = p.aifs;
            ac[fwAc].edcaTxop = uint16_t(p.txop * 32u);
        } else {
            ac[fwAc].cwMin = 15;
            ac[fwAc].cwMax = 1023;
            ac[fwAc].aifsn = 2;
            ac[fwAc].edcaTxop = 0;
        }
    }
    ac[4] = ac[1]; // AC_BE default for 5th slot
}
} // namespace

bool encodeChannelInfo(ChannelSpec spec, FwChannelInfo &out) {
    out = {};
    if (!spec.valid()) return false;
    if (spec.band != 2 && spec.band != 5) return false;
    const uint8_t width = encodeWidth(spec.widthMHz);
    if (width == 0xff) return false;

    out.band = (spec.band == 2) ? phy_band::ghz24 : phy_band::ghz5;
    out.width = width;
    // Verified against Linux mld/phy.c:146: ci.channel is ALWAYS the primary channel number.
    out.channel = spec.primary;

    if (spec.widthMHz == 20) {
        if (spec.primary != spec.center) return false;
        out.ctrlPos = 0;
        return true;
    }

    const int diff = int(spec.primary) - int(spec.center);
    if (diff == 0) return false;
    const bool above = diff > 0;
    const unsigned absDiff = unsigned(above ? diff : -diff);
    if ((absDiff % 4u) != 2u) return false;
    const unsigned dist = (absDiff - 2u) / 4u;
    const unsigned maxDist = spec.widthMHz / 40u;
    if (dist >= maxDist || dist > 3u) return false;

    out.ctrlPos = uint8_t((above ? 0x4u : 0u) | (dist & 0x3u));
    return true;
}

bool MldController::sendMac(CtxtAction action, bool isAssoc, uint16_t aid, bool heEnabled, uint16_t &seq) {
    MacConfigCmd req{};
    req.idAndColor = 0;
    req.action = uint32_t(action);
    if (action != CtxtAction::Remove) {
        // Verified against Linux mld/iface.c:251-265,453-463: REMOVE carries only id+action;
        // ADD never sets is_assoc=1.
        req.macType = mac_type::bssSta;
        __builtin_memcpy(req.localMldAddr, localMac.bytes, 6);
        req.filterFlags = mac_filter::acceptGrp | mac_filter::acceptBeacon;
        req.wifiGen.heSupport = heEnabled ? 1 : 0;
        if (action != CtxtAction::Add) {
            req.client.isAssoc = isAssoc ? 1 : 0;
            req.client.assocId = isAssoc ? aid : 0;
        }
    }
    return cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::macConfig, mld_cmd::wireVersion,
                      reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq);
}

bool MldController::sendPhy(CtxtAction action, ChannelSpec ch, uint16_t &seq) {
    PhyContextCmd req{};
    req.idAndColor = 0;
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

bool MldController::sendLink(CtxtAction action, bool active, const Wmm *wmm, uint16_t &seq) {
    // Verified against Linux mld/link.c:59-84,469-545:
    // - ADD creates an inactive link with phy_id = FW_CTXT_ID_INVALID (0xffffffff) and modify_mask = 0.
    // - MODIFY binds phy_id = 0 and activates/deactivates via modify_mask.
    // - REMOVE sends only link_id + phy_id = 0xffffffff after deactivation.
    LinkConfigCmd req{};
    req.action = uint32_t(action);
    req.linkId = 0;
    if (action == CtxtAction::Remove) {
        req.phyId = 0xffffffffu;
    } else if (action == CtxtAction::Add) {
        req.macId = 0;
        req.phyId = 0xffffffffu;
        __builtin_memcpy(req.localLinkAddr, localMac.bytes, 6);
    } else {
        req.macId = 0;
        req.phyId = active ? 0u : 0xffffffffu;
        __builtin_memcpy(req.localLinkAddr, localMac.bytes, 6);
        req.active = active ? 1u : 0u;
        req.modifyMask = link_modify::active;
        if (active) {
            req.modifyMask |= link_modify::ratesInfo | link_modify::qosParams | link_modify::beaconTiming;
            req.cckRates = (activeChannel.band == 2) ? 0x0fu : 0u;
            req.ofdmRates = 0xffu;
            req.shortSlot = shortSlot ? 0x10u : 0u;
            req.qosFlags = (wmm && wmm->active) ? 0x01u : 0u;
            fillDefaultAcQos(req.ac, wmm);
            req.bi = beaconInterval ? beaconInterval : 100u;
            req.dtimInterval = dtimPeriod ? dtimPeriod : 1u;
        }
    }
    return cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::linkConfig, mld_cmd::wireVersion,
                      reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq);
}

bool MldController::sendSta(const MacAddress &bssid, uint16_t aid, const LinkPhy &phy, uint16_t &seq) {
    StaCfgCmd req{};
    req.staId = 0;
    req.linkMask = 1u << 0;
    __builtin_memcpy(req.peerMldAddress, bssid.bytes, 6);
    __builtin_memcpy(req.peerLinkAddress, bssid.bytes, 6);
    req.stationType = sta_type::link;
    req.assocId = aid;
    req.mimo = (phy.active() && phy.streams >= 2) ? 1u : 0u;
    req.ackEnabled = 1u;
    req.txAmpduSpacing = 4u;  // 2 us minimum spacing
    req.txAmpduMaxSize = phy.he() ? 7u : (phy.vht() ? 6u : 3u);
    return cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::staConfig, mld_cmd::wireVersion,
                      reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq);
}

bool MldController::openStationMac(const MacAddress &mac, uint16_t &outSeq) {
    if (macInstalled || !mac.valid()) return false;
    localMac = mac;
    if (!sendMac(CtxtAction::Add, false, 0, false, outSeq)) {
        localMac = {};
        return false;
    }
    macInstalled = true;
    return true;
}

bool MldController::removeStationMac(uint16_t &outSeq) {
    if (!macInstalled || phyInstalled || linkInstalled || staInstalled) return false;
    if (!sendMac(CtxtAction::Remove, false, 0, false, outSeq)) return false;
    macInstalled = false;
    localMac = {};
    return true;
}

bool MldController::changeStationMac(const MacAddress &next, uint16_t &removeSeq, uint16_t &addSeq) {
    if (!macInstalled || phyInstalled || linkInstalled || staInstalled || !next.valid()) return false;
    if (!sendMac(CtxtAction::Remove, false, 0, false, removeSeq)) return false;
    macInstalled = false;
    const MacAddress prev = localMac;
    localMac = next;
    if (!sendMac(CtxtAction::Add, false, 0, false, addSeq)) {
        localMac = prev;
        return false;
    }
    macInstalled = true;
    return true;
}

bool MldController::prepare(const Profile &ap, ChannelSpec target) {
    if (!macInstalled || phyInstalled || linkInstalled || staInstalled || !target.valid()) return false;
    MacAddress bssid{};
    __builtin_memcpy(bssid.bytes, ap.bssid, 6);
    if (!bssid.valid()) return false;

    activeChannel = target;
    apBssid = bssid;
    beaconInterval = ap.interval ? ap.interval : 100u;
    dtimPeriod = ap.dtim ? ap.dtim : 1u;
    shortSlot = (ap.capability & 0x400u) != 0;

    uint16_t seq = 0;
    if (!sendPhy(CtxtAction::Add, target, seq)) return false;
    phyInstalled = true;

    if (!sendLink(CtxtAction::Add, false, nullptr, seq)) return false;
    linkInstalled = true;
    if (!sendLink(CtxtAction::Modify, true, nullptr, seq)) return false;

    if (!sendSta(apBssid, 0, LinkPhy::legacy(target), seq)) return false;
    staInstalled = true;
    return true;
}

bool MldController::bind(uint16_t aid, const Wmm &wmm, const LinkPhy &phy) {
    if (!macInstalled || !phyInstalled || !linkInstalled || !staInstalled || associated ||
        !aid || aid > 2007u) {
        return false;
    }
    const ChannelSpec op = phy.channel ? phy.operating() : activeChannel;
    if (!op.valid()) return false;

    uint16_t seq = 0;
    if (op != activeChannel) {
        if (!sendPhy(CtxtAction::Modify, op, seq)) return false;
        activeChannel = op;
    }
    if (!sendMac(CtxtAction::Modify, true, aid, phy.he(), seq)) return false;
    if (!sendLink(CtxtAction::Modify, true, &wmm, seq)) return false;
    if (!sendSta(apBssid, aid, phy, seq)) return false;

    assocId = aid;
    associated = true;
    return true;
}

bool MldController::updateContention(const Wmm &wmm) {
    if (!macInstalled || !linkInstalled || !associated) return false;
    uint16_t seq = 0;
    return sendLink(CtxtAction::Modify, true, &wmm, seq);
}

bool MldController::installKey(bool group, uint8_t slot, const uint8_t *key16) {
    if (!associated || !staInstalled || !key16) return false;
    if (group ? (slot > 3u) : (slot != 0u)) return false;

    SecKeyCmd req{};
    req.action = uint32_t(CtxtAction::Add);
    req.u.add.staMask = 1u << 0;
    req.u.add.keyId = slot;
    req.u.add.keyFlags = sec_key_flags::cipherCcmp |
                         (group ? (sec_key_flags::mcastKey | sec_key_flags::noTx) : 0u);
    __builtin_memcpy(req.u.add.key, key16, 16);

    uint16_t seq = 0;
    const bool ok = cmd.submit(pci, mld_cmd::grpDataPath, mld_cmd::secKey, mld_cmd::wireVersion,
                               reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq);
    erase(&req, sizeof(req));
    if (!ok) return false;
    if (group) gtkMask |= uint8_t(1u << slot);
    else ptkInstalled = true;
    return true;
}

bool MldController::clear() {
    if (!macInstalled) return true;
    uint16_t seq = 0;

    if (ptkInstalled) {
        SecKeyCmd req{};
        req.action = uint32_t(CtxtAction::Remove);
        req.u.remove.staMask = 1u << 0;
        req.u.remove.keyId = 0;
        req.u.remove.keyFlags = sec_key_flags::cipherCcmp;
        if (!cmd.submit(pci, mld_cmd::grpDataPath, mld_cmd::secKey, mld_cmd::wireVersion,
                        reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq)) {
            return false;
        }
        ptkInstalled = false;
    }
    for (uint8_t slot = 0; slot < 4u; ++slot) {
        if ((gtkMask & (1u << slot)) == 0) continue;
        SecKeyCmd req{};
        req.action = uint32_t(CtxtAction::Remove);
        req.u.remove.staMask = 1u << 0;
        req.u.remove.keyId = slot;
        req.u.remove.keyFlags = sec_key_flags::cipherCcmp | sec_key_flags::mcastKey | sec_key_flags::noTx;
        if (!cmd.submit(pci, mld_cmd::grpDataPath, mld_cmd::secKey, mld_cmd::wireVersion,
                        reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq)) {
            return false;
        }
        gtkMask &= uint8_t(~(1u << slot));
    }

    if (staInstalled) {
        RemoveStaCmd rm{0};
        if (!cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::staRemove, mld_cmd::wireVersion,
                        reinterpret_cast<const uint8_t *>(&rm), sizeof(rm), seq)) {
            return false;
        }
        staInstalled = false;
    }
    if (linkInstalled) {
        if (!sendLink(CtxtAction::Modify, false, nullptr, seq) ||
            !sendLink(CtxtAction::Remove, false, nullptr, seq)) {
            return false;
        }
        linkInstalled = false;
    }
    if (phyInstalled) {
        if (!sendPhy(CtxtAction::Remove, activeChannel, seq)) return false;
        phyInstalled = false;
    }
    // Keep MAC 0 resident across roams/disconnects per Linux iwlmld; only clear assoc state.
    if (associated || assocId != 0) {
        if (!sendMac(CtxtAction::Modify, false, 0, false, seq)) return false;
    }
    associated = false;
    assocId = 0;
    activeChannel = {};
    apBssid = {};
    return true;
}

bool MldController::closeStationMac() {
    if (!clear()) return false;
    if (!macInstalled) return true;
    uint16_t seq = 0;
    if (!sendMac(CtxtAction::Remove, false, 0, false, seq)) return false;
    macInstalled = false;
    localMac = {};
    return true;
}

} // namespace wa::intel::bz

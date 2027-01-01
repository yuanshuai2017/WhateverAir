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

bool buildTlcConfig(uint32_t staMask, uint32_t phyId, ChannelSpec fallbackCh, const LinkPhy &phy,
                    uint16_t maxMpduLen, TlcConfigCmdV6 &out) {
    out = {};
    const ChannelSpec op = phy.channel ? phy.operating() : fallbackCh;
    if (!op.valid() || !staMask) return false;

    out.staMask = staMask;
    out.phyId = phyId;
    out.maxChWidth = encodeTlcWidth(op.widthMHz);
    out.chains = (phy.active() && phy.streams >= 2) ? tlc_chains::chainAb : tlc_chains::chainA;
    out.nonHtRates = (op.band == 2) ? 0x0fffu : 0x0ff0u;
    out.maxMpduLen = maxMpduLen;

    if (phy.mode == PhyMode::He) {
        out.mode = tlc_mode::he;
        out.flags = tlc_flags::ldpc | tlc_flags::stbc;
        out.htRates[0][0] = mcsMaskFromHeCode(phy.heTxMcs, 0);
        if (phy.streams >= 2) out.htRates[1][0] = mcsMaskFromHeCode(phy.heTxMcs, 1);
    } else if (phy.mode == PhyMode::Vht) {
        out.mode = tlc_mode::vht;
        out.flags = tlc_flags::ldpc | tlc_flags::stbc;
        out.sgiChWidthSupp = uint8_t((1u << tlc_cw::mhz20) | (1u << tlc_cw::mhz40) | (1u << tlc_cw::mhz80));
        out.htRates[0][0] = mcsMaskFromVhtCode(phy.vhtTxMcs, 0);
        if (phy.streams >= 2) out.htRates[1][0] = mcsMaskFromVhtCode(phy.vhtTxMcs, 1);
    } else if (phy.mode == PhyMode::Ht) {
        out.mode = tlc_mode::ht;
        out.flags = tlc_flags::ldpc;
        out.sgiChWidthSupp = uint8_t((1u << tlc_cw::mhz20) | (1u << tlc_cw::mhz40));
        out.htRates[0][0] = phy.htMcs[0];
        if (phy.streams >= 2) out.htRates[1][0] = phy.htMcs[1];
    } else {
        out.mode = tlc_mode::nonHt;
    }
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
    if (!cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::macConfig, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq)) {
        return false;
    }
    lastSeq = seq;
    return true;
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
    if (!cmd.submit(pci, mld_cmd::grpLegacy, mld_cmd::phyContext, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq)) {
        return false;
    }
    lastSeq = seq;
    return true;
}

bool MldController::sendLink(CtxtAction action, bool active, uint32_t modifyMask,
                             const Wmm *wmm, bool tgn, bool heEnabled, uint16_t &seq) {
    // Verified against Linux fw/api/mac-cfg.h:496,642-657, mld/mac80211.c:1311-1337, mld/link.c:59-545:
    // - ADD creates an inactive link with phy_id = FW_CTXT_ID_INVALID (0xffffffff) and modify_mask = 0.
    // - phy_id can ONLY be bound while link is inactive and stays inactive (MODIFY active=0).
    // - short_slot is boolean 0/1; dtim_interval is bi * dtim_period; BEACON_TIMING only after assoc.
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
        req.phyId = 0u;
        __builtin_memcpy(req.localLinkAddr, localMac.bytes, 6);
        req.active = active ? 1u : 0u;
        req.modifyMask = modifyMask;
        req.cckRates = (activeChannel.band == 2) ? 0x0fu : 0u;
        req.ofdmRates = 0xffu;
        req.shortSlot = shortSlot ? 1u : 0u;
        req.qosFlags = ((wmm && wmm->active) ? qos_flags::updateEdca : 0u) |
                       (tgn ? qos_flags::tgn : 0u);
        fillDefaultAcQos(req.ac, wmm);
        req.bi = beaconInterval ? beaconInterval : 100u;
        req.dtimInterval = req.bi * (dtimPeriod ? dtimPeriod : 1u);
        if (heEnabled && (modifyMask & link_modify::heParams)) {
            req.flags |= link_flags::bssColorDis;
        }
    }
    if (!cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::linkConfig, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq)) {
        return false;
    }
    lastSeq = seq;
    return true;
}

bool MldController::sendSta(const MacAddress &bssid, uint16_t aid, const LinkPhy &phy,
                            bool mfp, uint16_t &seq) {
    // Verified against Linux mld/sta.c:480-555: mfp=1 while sta_state < AUTHORIZED (cleared after
    // PTK installation on non-MFP links); ack_enabled is set only for HE stations.
    StaCfgCmd req{};
    req.staId = 0;
    req.linkMask = 1u << 0;
    __builtin_memcpy(req.peerMldAddress, bssid.bytes, 6);
    __builtin_memcpy(req.peerLinkAddress, bssid.bytes, 6);
    req.stationType = sta_type::link;
    req.assocId = aid;
    req.mfp = mfp ? 1u : 0u;
    req.mimo = (phy.active() && phy.streams >= 2) ? 1u : 0u;
    req.ackEnabled = phy.he() ? 1u : 0u;
    req.txAmpduSpacing = 4u;  // 2 us minimum spacing
    req.txAmpduMaxSize = phy.he() ? 7u : (phy.vht() ? 6u : 3u);
    if (phy.he()) {
        // Per Linux mld/sta.c:289: initialize PPE thresholds to IWL_HE_PKT_EXT_NONE (7).
        __builtin_memset(&req.pktExt, 7, sizeof(req.pktExt));
    }
    if (!cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::staConfig, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq)) {
        return false;
    }
    lastSeq = seq;
    return true;
}

bool MldController::sendTlc(const LinkPhy &phy, uint16_t &seq) {
    TlcConfigCmdV6 req{};
    if (!buildTlcConfig(1u << 0, 0u, activeChannel, phy, 3839u, req)) return false;
    if (!cmd.submit(pci, mld_cmd::grpDataPath, mld_cmd::tlcConfig, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq)) {
        return false;
    }
    lastSeq = seq;
    return true;
}

bool MldController::sendSessionProt(CtxtAction action, uint32_t durationTu, uint16_t &seq) {
    // Verified against Linux mld/session-protect.c:55-60,188-199: link 0 fw_id = 0,
    // conf_id = SESSION_PROTECT_CONF_ASSOC (0); keeps unassociated BSS_STA on medium for Auth/Assoc.
    SessionProtCmd req{};
    req.idAndColor = 0u;
    req.action = uint32_t(action);
    req.confId = session_prot_conf::assoc;
    req.durationTu = (action == CtxtAction::Add) ? durationTu : 0u;
    if (!cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::sessionProtection, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq)) {
        return false;
    }
    lastSeq = seq;
    return true;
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
    activePhy = LinkPhy::legacy(target);
    apBssid = bssid;
    beaconInterval = ap.interval ? ap.interval : 100u;
    dtimPeriod = ap.dtim ? ap.dtim : 1u;
    shortSlot = (ap.capability & 0x400u) != 0;
    secureAp = (ap.protection != Protection::Open);
    linkTgn = false;

    uint16_t seq = 0;
    if (!sendPhy(CtxtAction::Add, target, seq)) return false;
    phyInstalled = true;

    // Step 1: ADD inactive link (phy_id = 0xffffffff); Step 2: bind PHY 0 while inactive;
    // Step 3: activate link (mld/mac80211.c:1311-1337).
    if (!sendLink(CtxtAction::Add, false, 0u, nullptr, false, false, seq)) return false;
    linkInstalled = true;
    if (!sendLink(CtxtAction::Modify, false, link_modify::ratesInfo, nullptr, false, false, seq)) return false;
    if (!sendLink(CtxtAction::Modify, true, link_modify::active, nullptr, false, false, seq)) return false;

    // Add STA 0 with mfp=1 (pre-authorized), initialize pre-assoc TLC v6 (mld/mac80211.c:1848),
    // and request session protection so firmware brings unassociated BSS_STA on medium!
    if (!sendSta(apBssid, 0, activePhy, true, seq)) return false;
    staInstalled = true;
    staMfp = true;
    if (!sendTlc(activePhy, seq)) return false;
    if (!sendSessionProt(CtxtAction::Add, 2000u, seq)) return false;
    sessionProtActive = true;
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
    const uint32_t linkMask = link_modify::ratesInfo | link_modify::qosParams |
                              link_modify::beaconTiming |
                              (phy.he() ? link_modify::heParams : 0u);
    if (!sendLink(CtxtAction::Modify, true, linkMask, &wmm, phy.active(), phy.he(), seq)) {
        return false;
    }
    // Open AP is authorized immediately at assoc; WPA2-Personal stays mfp=1 until PTK installs.
    const bool needMfp = secureAp;
    if (!sendSta(apBssid, aid, phy, needMfp, seq)) return false;
    if (!sendTlc(phy, seq)) return false;
    // Cancel session protection AFTER setting MAC isAssoc=1 to preserve presence on medium (mld/mac80211.c:1734).
    if (sessionProtActive) {
        if (!sendSessionProt(CtxtAction::Remove, 0u, seq)) return false;
        sessionProtActive = false;
    }

    assocId = aid;
    activePhy = phy;
    linkTgn = phy.active();
    staMfp = needMfp;
    associated = true;
    return true;
}

bool MldController::updateContention(const Wmm &wmm) {
    if (!macInstalled || !linkInstalled || !associated) return false;
    uint16_t seq = 0;
    return sendLink(CtxtAction::Modify, true, link_modify::qosParams, &wmm,
                    linkTgn, activePhy.he(), seq);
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
    lastSeq = seq;
    if (group) {
        gtkMask |= uint8_t(1u << slot);
    } else {
        ptkInstalled = true;
        // Clear pre-authorized sta.mfp once PTK installs on non-MFP WPA2 link (mld/sta.c:481).
        if (staMfp) {
            if (!sendSta(apBssid, assocId, activePhy, false, seq)) return false;
            staMfp = false;
        }
    }
    return true;
}

void MldController::onSessionProtNotif(const SessionProtNotif &notif) {
    if (notif.macLinkId == 0u && notif.confId == session_prot_conf::assoc &&
        (!notif.status || !notif.start)) {
        sessionProtActive = false;
    }
}

bool MldController::clear() {
    if (!macInstalled) return true;
    uint16_t seq = 0;

    if (sessionProtActive) {
        if (!sendSessionProt(CtxtAction::Remove, 0u, seq)) return false;
        sessionProtActive = false;
    }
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
        lastSeq = seq;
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
        lastSeq = seq;
        gtkMask &= uint8_t(~(1u << slot));
    }

    if (staInstalled) {
        RemoveStaCmd rm{0};
        if (!cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::staRemove, mld_cmd::wireVersion,
                        reinterpret_cast<const uint8_t *>(&rm), sizeof(rm), seq)) {
            return false;
        }
        lastSeq = seq;
        staInstalled = false;
    }
    if (linkInstalled) {
        if (!sendLink(CtxtAction::Modify, false, link_modify::active, nullptr, false, false, seq) ||
            !sendLink(CtxtAction::Remove, false, 0u, nullptr, false, false, seq)) {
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
    activePhy = {};
    apBssid = {};
    secureAp = false;
    staMfp = false;
    linkTgn = false;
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

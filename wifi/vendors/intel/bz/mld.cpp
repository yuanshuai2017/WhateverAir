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

// Verified against Linux mld/link.c:89-168 (iwl_mld_fill_rates):
// Profile::basicRates bits 0..3 = CCK 1/2/5.5/11M, bits 4..11 = OFDM 6/9/12/18/24/36/48/54M.
void fillLinkBasicRates(uint8_t band, uint16_t basicRates, uint32_t &outCck, uint32_t &outOfdm) {
    uint32_t cck = (band == 2) ? uint32_t(basicRates & 0x0fu) : 0u;
    uint32_t ofdm = uint32_t((basicRates >> 4) & 0xffu);

    unsigned lowestOfdm = 100u;
    for (unsigned i = 0; i < 8u; ++i) {
        if (ofdm & (1u << i)) { lowestOfdm = i; break; }
    }
    if (lowestOfdm > 4u) ofdm |= (1u << 4); // 24M mandatory
    if (lowestOfdm > 2u) ofdm |= (1u << 2); // 12M mandatory
    ofdm |= (1u << 0);                      // 6M mandatory

    if (band == 2) {
        unsigned lowestCck = 100u;
        for (unsigned i = 0; i < 4u; ++i) {
            if (cck & (1u << i)) { lowestCck = i; break; }
        }
        if (lowestCck > 3u) cck |= (1u << 3); // 11M
        if (lowestCck > 2u) cck |= (1u << 2); // 5.5M
        if (lowestCck > 1u) cck |= (1u << 1); // 2M
        cck |= (1u << 0);                     // 1M
    }

    outCck = cck;
    outOfdm = ofdm;
}

// Verified against Linux mld/sta.c:49-105 (iwl_mld_fill_ampdu_size_and_dens).
void fillAmpduSizeAndDens(const LinkPhy &phy, uint32_t &maxSize, uint32_t &spacing) {
    if (!phy.active()) {
        maxSize = 0;
        spacing = 0;
        return;
    }
    uint32_t aggSize = uint32_t(phy.htAmpdu & 0x03u);
    const uint32_t mpduDens = uint32_t((phy.htAmpdu >> 2) & 0x07u);
    if (phy.vht()) {
        aggSize = uint32_t((phy.vhtCap >> 23) & 0x07u);
    }
    if (phy.he()) {
        aggSize += uint32_t((phy.heMac[3] >> 3) & 0x03u);
    }
    if (aggSize > 9u) aggSize = 9u; // STA_FLG_MAX_AGG_SIZE_4M >> STA_FLG_MAX_AGG_SIZE_SHIFT
    maxSize = aggSize;
    spacing = mpduDens;
}

// Verified against Linux mld/sta.c:218-336 (iwl_mld_fill_pkt_ext from nominal packet padding).
void fillHePktExt(const LinkPhy &phy, HePktExtV2 &pktExt) {
    __builtin_memset(&pktExt, he_pkt_ext::none, sizeof(pktExt));
    if (!phy.he()) return;
    const uint8_t nomPad = uint8_t((phy.hePhy[9] >> 6) & 0x03u);
    uint8_t lowTh = he_pkt_ext::none;
    uint8_t highTh = he_pkt_ext::none;
    if (nomPad == 1u) {
        lowTh = he_pkt_ext::bpsk;
        highTh = he_pkt_ext::none;
    } else if (nomPad == 2u) {
        lowTh = he_pkt_ext::none;
        highTh = he_pkt_ext::bpsk;
    } else {
        return;
    }
    for (unsigned nss = 0; nss < 2u; ++nss) {
        for (unsigned bw = 0; bw < 5u; ++bw) {
            pktExt.qamTh[nss][bw][0] = lowTh;
            pktExt.qamTh[nss][bw][1] = highTh;
        }
    }
}

// Verified against Linux mld/sta.c:371-399 & fw/api/mac.h:548-554.
uint32_t computeHeHtcFlags(const LinkPhy &phy) {
    if (!phy.he()) return 0;
    uint32_t flags = 0;
    if (phy.heMac[0] & 0x01u) flags |= he_htc_flags::support;
    if (phy.heMac[2] & 0x08u) flags |= he_htc_flags::bsrSupp;
    if (phy.heMac[3] & 0x02u) flags |= he_htc_flags::omiSupp;
    if (phy.heMac[4] & 0x04u) flags |= he_htc_flags::bqrSupp;
    return flags;
}

// Verified against Linux mld/power.c:195-204 (POWER_KEEP_ALIVE_PERIOD_SEC = 25, >= 3 * DTIM).
uint16_t computeKeepAliveSec(uint16_t bi, uint8_t dtim) {
    const uint64_t us = 3ULL * uint64_t(bi ? bi : 100u) * uint64_t(dtim ? dtim : 1u) * 1024ULL;
    const uint64_t sec = (us + 999999ULL) / 1000000ULL;
    if (sec <= 25u) return 25u;
    return sec > 65535u ? 65535u : uint16_t(sec);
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
                    uint16_t maxMpduLen, TlcConfigCmdV6 &out, bool authorized) {
    out = {};
    const ChannelSpec op = phy.channel ? phy.operating() : fallbackCh;
    if (!op.valid() || !staMask) return false;

    // Verified against Linux mld/tlc.c:100-560:
    // - max_ch_width stays 20 MHz until STA is authorized, then upgrades to negotiated width.
    // - chains reflects the NIC's valid TX antennas (chainAb); peer NSS limits htRates[1].
    // - LDPC/STBC flags and SGI bitmask derive strictly from peer capabilities.
    const uint8_t fullCw = encodeTlcWidth(op.widthMHz);
    out.staMask = staMask;
    out.phyId = phyId;
    out.maxChWidth = authorized ? fullCw : tlc_cw::mhz20;
    out.chains = tlc_chains::chainAb;
    out.nonHtRates = (op.band == 2) ? 0x0fffu : 0x0ff0u;
    out.maxMpduLen = maxMpduLen;

    const uint8_t txNss = (phy.peerRxNss > 0) ? phy.peerRxNss : phy.streams;
    if (phy.mode == PhyMode::He) {
        out.mode = tlc_mode::he;
        uint16_t flags = 0;
        if ((phy.hePhy[2] & 0x08u) != 0 &&
            (out.maxChWidth <= tlc_cw::mhz80 || (phy.hePhy[7] & 0x08u) != 0)) {
            flags |= tlc_flags::stbc;
        }
        if ((phy.hePhy[1] & 0x20u) != 0) flags |= tlc_flags::ldpc;
        out.flags = flags;
        out.sgiChWidthSupp = 0;
        for (unsigned i = 0; i < txNss && i < 2u; ++i) {
            const uint32_t mcs = mcsMaskFromHeCode(phy.heTxMcs, i);
            out.htRates[i][0] = mcs;
            if (op.widthMHz == 160u) out.htRates[i][1] = mcs;
        }
    } else if (phy.mode == PhyMode::Vht) {
        out.mode = tlc_mode::vht;
        uint16_t flags = 0;
        if ((phy.vhtCap & 0x0700u) != 0) flags |= tlc_flags::stbc;
        if ((phy.vhtCap & 0x0010u) != 0) flags |= tlc_flags::ldpc;
        out.flags = flags;
        uint8_t sgi = 0;
        if (phy.htCap & 0x0020u) sgi |= uint8_t(1u << tlc_cw::mhz20);
        if (phy.htCap & 0x0040u) sgi |= uint8_t(1u << tlc_cw::mhz40);
        if (phy.vhtCap & 0x0020u) sgi |= uint8_t(1u << tlc_cw::mhz80);
        if (phy.vhtCap & 0x0040u) sgi |= uint8_t(1u << tlc_cw::mhz160);
        out.sgiChWidthSupp = sgi;
        for (unsigned i = 0; i < txNss && i < 2u; ++i) {
            uint32_t mcs = mcsMaskFromVhtCode(phy.vhtTxMcs, i);
            if (op.widthMHz == 20u) mcs &= ~(1u << 9); // VHT 20 MHz 1/2-SS forbids MCS 9
            out.htRates[i][0] = mcs;
            if (op.widthMHz == 160u) out.htRates[i][1] = mcs;
        }
    } else if (phy.mode == PhyMode::Ht) {
        out.mode = tlc_mode::ht;
        uint16_t flags = 0;
        if ((phy.htCap & 0x0300u) != 0) flags |= tlc_flags::stbc;
        if ((phy.htCap & 0x0001u) != 0) flags |= tlc_flags::ldpc;
        out.flags = flags;
        uint8_t sgi = 0;
        if (phy.htCap & 0x0020u) sgi |= uint8_t(1u << tlc_cw::mhz20);
        if (phy.htCap & 0x0040u) sgi |= uint8_t(1u << tlc_cw::mhz40);
        out.sgiChWidthSupp = sgi;
        out.htRates[0][0] = phy.htMcs[0];
        if (txNss >= 2u) out.htRates[1][0] = phy.htMcs[1];
    } else {
        out.mode = tlc_mode::nonHt;
    }
    return true;
}

bool MldController::sendMac(CtxtAction action, bool isAssoc, bool isAuth, uint16_t aid,
                            bool heEnabled, uint16_t &seq) {
    MacConfigCmd req{};
    req.idAndColor = 0;
    req.action = uint32_t(action);
    if (action != CtxtAction::Remove) {
        // Verified against Linux mld/iface.c:251-265,453-463: REMOVE carries only id+action;
        // ADD never sets is_assoc=1; unauthorized associated STA enables COEX_HIGH_PRIORITY_ENABLE.
        req.macType = mac_type::bssSta;
        __builtin_memcpy(req.localMldAddr, localMac.bytes, 6);
        req.filterFlags = mac_filter::acceptGrp | mac_filter::acceptBeacon;
        req.wifiGen.heSupport = heEnabled ? 1 : 0;
        if (action != CtxtAction::Add) {
            req.client.isAssoc = isAssoc ? 1 : 0;
            req.client.assocId = isAssoc ? aid : 0;
            if (isAssoc && !isAuth) {
                req.client.dataPolicy |= mac_data_policy::coexHighPriority;
            }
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
        // Verified against Linux mld/phy.c:141-171: lmac_id=0, SBB mirrors operating width/ctrl_pos,
        // and secondary_ctrl_chnl_loc = ctrl_pos ^ 4.
        req.lmacId = 0u;
        req.sbbBandwidth = req.ci.width;
        req.sbbCtrlChannelLoc = req.ci.ctrlPos;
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
                             const Wmm *wmm, const LinkPhy *phy, uint16_t &seq) {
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
        fillLinkBasicRates(activeChannel.band, basicRates, req.cckRates, req.ofdmRates);
        req.cckShortPreamble = (activeChannel.band == 2 && shortPreamble) ? 1u : 0u;
        req.shortSlot = shortSlot ? 1u : 0u;
        const bool tgn = phy ? phy->active() : linkTgn;
        req.qosFlags = ((wmm && wmm->active) ? qos_flags::updateEdca : 0u) |
                       (tgn ? qos_flags::tgn : 0u);
        fillDefaultAcQos(req.ac, wmm);
        req.bi = beaconInterval ? beaconInterval : 100u;
        req.dtimInterval = req.bi * (dtimPeriod ? dtimPeriod : 1u);
        if (phy && phy->he() && (modifyMask & link_modify::heParams)) {
            if (phy->heMac[5] & 0x04u) req.ulMuDataDisable = 1u;
            req.bssColor = phy->bssColorValue();
            if (!phy->bssColorEnabled()) req.flags |= link_flags::bssColorDis;
            req.frameTimeRtsTh = phy->heRtsThres;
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
                            bool mfp, bool wmm, uint16_t &seq) {
    // Verified against Linux mld/sta.c:480-555: mfp=1 while sta_state < AUTHORIZED (cleared after
    // PTK installation on non-MFP links); ack_enabled is gated on HE_MAC_CAP2_ACK_EN (0x04).
    StaCfgCmd req{};
    req.staId = 0;
    req.linkMask = 1u << 0;
    __builtin_memcpy(req.peerMldAddress, bssid.bytes, 6);
    __builtin_memcpy(req.peerLinkAddress, bssid.bytes, 6);
    req.stationType = sta_type::link;
    req.assocId = aid;
    req.mfp = mfp ? 1u : 0u;
    const uint8_t txNss = (phy.peerRxNss > 0) ? phy.peerRxNss : phy.streams;
    req.mimo = (phy.active() && txNss >= 2u) ? 1u : 0u;
    req.ackEnabled = (phy.he() && (phy.heMac[2] & 0x04u)) ? 1u : 0u;
    fillAmpduSizeAndDens(phy, req.txAmpduMaxSize, req.txAmpduSpacing);
    if (wmm) req.spLength = 128u;
    if (phy.he()) {
        fillHePktExt(phy, req.pktExt);
        req.htcFlags = computeHeHtcFlags(phy);
    }
    if (!cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::staConfig, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), seq)) {
        return false;
    }
    lastSeq = seq;
    return true;
}

bool MldController::sendTlc(const LinkPhy &phy, bool isAuth, uint16_t &seq) {
    TlcConfigCmdV6 req{};
    if (!buildTlcConfig(1u << 0, 0u, activeChannel, phy, 3839u, req, isAuth)) return false;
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
    if (macInstalled || linkInstalled || hasActiveConnection() || !mac.valid()) return false;
    localMac = mac;
    if (!sendMac(CtxtAction::Add, false, false, 0, false, outSeq)) {
        localMac = {};
        return false;
    }
    macInstalled = true;
    return true;
}

bool MldController::openDefaultLink(uint16_t &outSeq) {
    if (!macInstalled || linkInstalled || hasActiveConnection()) return false;
    if (!sendLink(CtxtAction::Add, false, 0u, nullptr, nullptr, outSeq)) return false;
    linkInstalled = true;
    return true;
}

bool MldController::sendMacPower(uint16_t &outSeq) {
    // Verified against Linux mld/power.c:160-258 & mld/constants.h:16-17:
    // MAC_PM_POWER_TABLE v3 in CAM mode (flags=0) with keep_alive >= 25s and 100ms timeouts.
    if (!macInstalled || !linkInstalled) return false;
    MacPowerCmd req{};
    req.idAndColor = 0u;
    req.flags = 0u;
    req.keepAliveSeconds = computeKeepAliveSec(beaconInterval, dtimPeriod);
    req.rxDataTimeout = 100000u;
    req.txDataTimeout = 100000u;
    if (!cmd.submit(pci, mld_cmd::grpLegacy, mld_cmd::macPmPowerTable, mld_cmd::wireVersion,
                    reinterpret_cast<const uint8_t *>(&req), sizeof(req), outSeq)) {
        return false;
    }
    lastSeq = outSeq;
    return true;
}

bool MldController::removeDefaultLink(uint16_t &outSeq) {
    if (!macInstalled || !linkInstalled || hasActiveConnection()) return false;
    if (!sendLink(CtxtAction::Remove, false, 0u, nullptr, nullptr, outSeq)) return false;
    linkInstalled = false;
    return true;
}

bool MldController::removeStationMac(uint16_t &outSeq) {
    if (!macInstalled || linkInstalled || hasActiveConnection()) return false;
    if (!sendMac(CtxtAction::Remove, false, false, 0, false, outSeq)) return false;
    macInstalled = false;
    localMac = {};
    return true;
}

bool MldController::changeStationMac(const MacAddress &next, uint16_t &removeSeq, uint16_t &addSeq) {
    if (!macInstalled || !linkInstalled || hasActiveConnection() || !next.valid()) return false;
    uint16_t linkSeq = 0;
    if (!removeDefaultLink(linkSeq)) return false;
    if (!sendMac(CtxtAction::Remove, false, false, 0, false, removeSeq)) return false;
    macInstalled = false;
    const MacAddress prev = localMac;
    localMac = next;
    if (!sendMac(CtxtAction::Add, false, false, 0, false, addSeq)) {
        localMac = prev;
        return false;
    }
    macInstalled = true;
    uint16_t pwrSeq = 0;
    if (!openDefaultLink(linkSeq) || !sendMacPower(pwrSeq)) return false;
    return true;
}

bool MldController::prepare(const Profile &ap, ChannelSpec target) {
    if (!macInstalled || !linkInstalled || hasActiveConnection() || !target.valid()) return false;
    MacAddress bssid{};
    __builtin_memcpy(bssid.bytes, ap.bssid, 6);
    if (!bssid.valid()) return false;

    activeChannel = target;
    activePhy = LinkPhy::legacy(target);
    apBssid = bssid;
    beaconInterval = ap.interval ? ap.interval : 100u;
    dtimPeriod = ap.dtim ? ap.dtim : 1u;
    basicRates = ap.basicRates;
    shortSlot = (ap.capability & 0x400u) != 0;
    shortPreamble = (ap.capability & 0x0020u) != 0;
    wmmActive = false;
    secureAp = (ap.protection != Protection::Open);
    authorized = false;
    linkTgn = false;

    uint16_t seq = 0;
    if (!sendPhy(CtxtAction::Add, target, seq)) return false;
    phyInstalled = true;

    // Default inactive LINK 0 is already resident (mld/mac80211.c:707); bind PHY 0 while
    // inactive, then activate LINK 0 (mld/mac80211.c:1311-1337).
    if (!sendLink(CtxtAction::Modify, false, link_modify::ratesInfo, nullptr, nullptr, seq)) return false;
    if (!sendLink(CtxtAction::Modify, true, link_modify::active, nullptr, nullptr, seq)) return false;
    linkActive = true;

    // Add STA 0 with mfp=1 (pre-authorized), initialize pre-assoc TLC v6 (mld/mac80211.c:1848),
    // and request session protection so firmware brings unassociated BSS_STA on medium!
    if (!sendSta(apBssid, 0, activePhy, true, false, seq)) return false;
    staInstalled = true;
    staMfp = true;
    if (!sendTlc(activePhy, false, seq)) return false;
    if (!sendSessionProt(CtxtAction::Add, 2000u, seq)) return false;
    sessionProtActive = true;
    return true;
}

bool MldController::bind(uint16_t aid, const Wmm &wmm, const LinkPhy &phy) {
    if (!macInstalled || !phyInstalled || !linkInstalled || !linkActive || !staInstalled ||
        associated || !aid || aid > 2007u) {
        return false;
    }
    const ChannelSpec op = phy.channel ? phy.operating() : activeChannel;
    if (!op.valid()) return false;

    // Open AP is authorized immediately at assoc; WPA2-Personal stays unauthorized until PTK installs.
    const bool isAuthNow = !secureAp;
    const bool needMfp = secureAp;

    uint16_t seq = 0;
    if (op != activeChannel) {
        if (!sendPhy(CtxtAction::Modify, op, seq)) return false;
        activeChannel = op;
    }
    if (!sendMac(CtxtAction::Modify, true, isAuthNow, aid, phy.he(), seq)) return false;
    const uint32_t linkMask = link_modify::ratesInfo | link_modify::qosParams |
                              link_modify::beaconTiming |
                              (phy.he() ? link_modify::heParams : 0u);
    if (!sendLink(CtxtAction::Modify, true, linkMask, &wmm, &phy, seq)) {
        return false;
    }
    if (!sendSta(apBssid, aid, phy, needMfp, wmm.active, seq)) return false;
    if (!sendTlc(phy, isAuthNow, seq)) return false;
    if (!sendMacPower(seq)) return false;
    // Cancel session protection AFTER setting MAC isAssoc=1 to preserve presence on medium (mld/mac80211.c:1734).
    if (sessionProtActive) {
        if (!sendSessionProt(CtxtAction::Remove, 0u, seq)) return false;
        sessionProtActive = false;
    }

    assocId = aid;
    activePhy = phy;
    wmmActive = wmm.active;
    linkTgn = phy.active();
    authorized = isAuthNow;
    staMfp = needMfp;
    associated = true;
    return true;
}

bool MldController::updateContention(const Wmm &wmm) {
    if (!macInstalled || !linkInstalled || !linkActive || !associated) return false;
    uint16_t seq = 0;
    wmmActive = wmm.active;
    return sendLink(CtxtAction::Modify, true, link_modify::qosParams, &wmm, &activePhy, seq);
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
        const bool newlyAuthorized = !authorized;
        authorized = true;
        // Verified against Linux mld/mac80211.c:1922-1934 (ASSOC -> AUTHORIZED):
        // 1. Clear COEX_HIGH_PRIORITY_ENABLE via MAC_CONFIG(MODIFY);
        // 2. Clear pre-authorized sta.mfp via STA_CONFIG;
        // 3. Upgrade TLC max_ch_width from 20 MHz -> full negotiated width.
        if (newlyAuthorized) {
            if (!sendMac(CtxtAction::Modify, true, true, assocId, activePhy.he(), seq)) return false;
        }
        if (staMfp) {
            if (!sendSta(apBssid, assocId, activePhy, false, wmmActive, seq)) return false;
            staMfp = false;
        }
        if (newlyAuthorized) {
            if (!sendTlc(activePhy, true, seq)) return false;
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

bool MldController::disassociate(bool *submitted) {
    if (submitted) *submitted = false;
    if (!macInstalled) return true;
    uint16_t seq = 0;
    bool sent = false;

    if (sessionProtActive) {
        if (!sendSessionProt(CtxtAction::Remove, 0u, seq)) return false;
        sessionProtActive = false;
        sent = true;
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
        sent = true;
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
        sent = true;
    }
    // Verified against Linux mld/mac80211.c:707 (IEEE80211_VIF_REMOVE_AP_AFTER_DISASSOC) &
    // live BE200 c110 UMAC assert 0x20103311: MAC 0 MUST transition to is_assoc=0, assoc_id=0
    // BEFORE removing Station TXQs, STA 0, LINK 0, or PHY 0.
    if (associated || assocId != 0) {
        if (!sendMac(CtxtAction::Modify, false, false, 0, false, seq)) return false;
        sent = true;
    }
    associated = false;
    authorized = false;
    assocId = 0;
    if (submitted) *submitted = sent;
    return true;
}

bool MldController::clear(bool *submitted) {
    if (submitted) *submitted = false;
    if (!macInstalled) return true;
    bool sent = false;
    if (!disassociate(&sent)) return false;
    uint16_t seq = 0;

    if (staInstalled) {
        RemoveStaCmd rm{0};
        if (!cmd.submit(pci, mld_cmd::grpMacConf, mld_cmd::staRemove, mld_cmd::wireVersion,
                        reinterpret_cast<const uint8_t *>(&rm), sizeof(rm), seq)) {
            return false;
        }
        lastSeq = seq;
        staInstalled = false;
        sent = true;
    }
    if (linkActive || phyInstalled) {
        if (linkActive) {
            if (!sendLink(CtxtAction::Modify, false, link_modify::active, nullptr, nullptr, seq)) {
                return false;
            }
            linkActive = false;
            sent = true;
        }
        if (linkInstalled) {
            if (!sendLink(CtxtAction::Remove, false, 0u, nullptr, nullptr, seq)) return false;
            linkInstalled = false;
            sent = true;
        }
        if (phyInstalled) {
            if (!sendPhy(CtxtAction::Remove, activeChannel, seq)) return false;
            phyInstalled = false;
            sent = true;
        }
        // Verified against Linux mld/mac80211.c:1391 (iwl_mld_unassign_vif_chanctx):
        // immediately re-add default inactive LINK 0 (phy_id=0xffffffff) so LINK 0 stays resident.
        if (!sendLink(CtxtAction::Add, false, 0u, nullptr, nullptr, seq)) return false;
        linkInstalled = true;
        sent = true;
    }
    activeChannel = {};
    activePhy = {};
    apBssid = {};
    beaconInterval = 100;
    dtimPeriod = 1;
    basicRates = 0;
    shortPreamble = false;
    wmmActive = false;
    secureAp = false;
    staMfp = false;
    linkTgn = false;
    if (submitted) *submitted = sent;
    return true;
}

bool MldController::closeStationMac(bool *submitted) {
    if (submitted) *submitted = false;
    bool sent = false;
    if (!clear(&sent)) return false;
    if (!macInstalled) {
        if (submitted) *submitted = sent;
        return true;
    }
    uint16_t seq = 0;
    // Verified against Linux mld/mac80211.c:767,780: remove default LINK 0 BEFORE removing MAC 0.
    if (linkInstalled) {
        if (!sendLink(CtxtAction::Remove, false, 0u, nullptr, nullptr, seq)) return false;
        linkInstalled = false;
        sent = true;
    }
    if (!sendMac(CtxtAction::Remove, false, false, 0, false, seq)) return false;
    macInstalled = false;
    localMac = {};
    if (submitted) *submitted = true;
    return true;
}

} // namespace wa::intel::bz

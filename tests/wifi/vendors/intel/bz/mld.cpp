// Independent simulated BE200 c110 firmware verifying MLD control command encodings, channel ctrl_pos,
// persistent MAC 0 across roams, Private MAC rotation, WPA2 CCMP keys, and negative guards.
#include "vendors/intel/bz/mld.hpp"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

using namespace wa::intel::bz;

namespace {

class SimDma final : public DmaAllocator {
    struct Slot { uint8_t *buf; uint64_t io; uint32_t size; bool live; };
    std::vector<Slot> slots;
    uint64_t nextIo = 0x50000000ULL;

public:
    ~SimDma() { for (auto &s : slots) ::free(s.buf); }
    DmaBlock allocate(uint32_t bytes, uint32_t align) override {
        if (!bytes) return {};
        const uint32_t a = align < 4096 ? 4096 : align;
        const uint64_t io = (nextIo + a - 1) & ~uint64_t(a - 1);
        auto *buf = static_cast<uint8_t *>(calloc(1, bytes));
        assert(buf != nullptr);
        nextIo = io + bytes + 4096;
        slots.push_back({buf, io, bytes, true});
        return {buf, io, bytes};
    }
    void free(DmaBlock &block) override {
        if (!block) return;
        for (auto &s : slots) {
            if (s.io == block.io && s.buf == block.cpu) {
                assert(s.live);
                s.live = false;
                block = {};
                return;
            }
        }
        assert(false);
    }
    unsigned liveCount() const {
        unsigned n = 0;
        for (const auto &s : slots) if (s.live) ++n;
        return n;
    }
    const uint8_t *lookup(uint64_t io, uint32_t minSize) const {
        for (const auto &s : slots) {
            if (s.live && io >= s.io && io - s.io <= s.size && minSize <= s.size - (io - s.io)) {
                return s.buf + (io - s.io);
            }
        }
        return nullptr;
    }
};

struct RecordedCmd {
    uint8_t groupId;
    uint8_t cmd;
    uint8_t version;
    uint16_t seq;
    std::vector<uint8_t> body;
};

class SimMldPci final : public wa::Pci {
    SimDma &dma;
    uint64_t cmdRingDma = 0;
    uint32_t lastWrite = 0;

public:
    std::vector<RecordedCmd> cmds;
    SimMldPci(SimDma &d) : dma(d) {}
    void attachRing(uint64_t addr) { cmdRingDma = addr; }

    bool open() override { return true; }
    bool close() override { return true; }
    uint32_t identity() override { return pci_id::be200Combined; }
    bool active() override { return true; }
    bool powered() override { return true; }
    uint16_t command() override { return 2; }
    void memory(bool) override {}
    uint64_t mapBar0() override { return 0x4000; }
    void unmap() override {}
    void sleepMs(unsigned) override {}
    int messageInterrupt() override { return 0; }
    bool checkDma32() override { return true; }
    bool read32(uint32_t, uint32_t &v) override { v = 0; return true; }

    bool write32(uint32_t offset, uint32_t value) override {
        if (offset == csr::hbusTargWrptr) {
            const uint32_t q = value >> csr::hbusWrptrQueueShift;
            const uint32_t nextWrite = value & 0xffffu;
            assert(q == 0);
            while (lastWrite != nextWrite) {
                const uint32_t slot = lastWrite & (CommandRing::capacity - 1u);
                const auto *tfdBytes = dma.lookup(cmdRingDma, CommandRing::capacity * sizeof(TfhTfd));
                assert(tfdBytes != nullptr);
                TfhTfd tfd{};
                memcpy(&tfd, tfdBytes + slot * sizeof(TfhTfd), sizeof(tfd));
                assert(tfd.numTbs >= 1 && tfd.numTbs <= 2);
                assert(tfd.tbs[0].len >= sizeof(CmdHeaderWide) && tfd.tbs[0].len <= 20u);
                std::vector<uint8_t> combined;
                for (uint16_t tb = 0; tb < tfd.numTbs; ++tb) {
                    const uint8_t *seg = dma.lookup(tfd.tbs[tb].addr, tfd.tbs[tb].len);
                    assert(seg != nullptr);
                    combined.insert(combined.end(), seg, seg + tfd.tbs[tb].len);
                }
                if (combined.size() > 20u) assert(tfd.numTbs == 2 && tfd.tbs[0].len == 20u);
                CmdHeaderWide wh{};
                memcpy(&wh, combined.data(), sizeof(wh));
                assert(sizeof(wh) + wh.length == combined.size());
                RecordedCmd rec{wh.groupId, wh.cmd, wh.version, wh.sequence, {}};
                rec.body.assign(combined.begin() + sizeof(wh), combined.end());
                cmds.push_back(rec);
                lastWrite = (lastWrite + 1u) & 0xffffu;
            }
        }
        return true;
    }
};

void testChannelEncoding() {
    FwChannelInfo ci{};
    // 2.4 GHz ch 6, 20 MHz.
    assert(encodeChannelInfo(wa::ChannelSpec(2, 6, 6, 20), ci));
    assert(ci.band == phy_band::ghz24 && ci.channel == 6 && ci.width == phy_width::mhz20 && ci.ctrlPos == 0);

    // 5 GHz ch 149, 80 MHz centered on 155 (channel MUST be primary 149 per mld/phy.c:146; ctrl_pos = 1).
    assert(encodeChannelInfo(wa::ChannelSpec(5, 149, 155, 80), ci));
    assert(ci.band == phy_band::ghz5 && ci.channel == 149 && ci.width == phy_width::mhz80 && ci.ctrlPos == 1);

    // 5 GHz ch 161, 80 MHz centered on 155 (channel MUST be primary 161; ctrl_pos = 0x4 | 1 = 5).
    assert(encodeChannelInfo(wa::ChannelSpec(5, 161, 155, 80), ci));
    assert(ci.band == phy_band::ghz5 && ci.channel == 161 && ci.width == phy_width::mhz80 && ci.ctrlPos == 5);

    // 5 GHz ch 36, 40 MHz centered on 38 (channel MUST be primary 36; ctrl_pos = 0).
    assert(encodeChannelInfo(wa::ChannelSpec(5, 36, 38, 40), ci));
    assert(ci.band == phy_band::ghz5 && ci.channel == 36 && ci.width == phy_width::mhz40 && ci.ctrlPos == 0);

    // 5 GHz ch 40, 40 MHz centered on 38 (channel MUST be primary 40; ctrl_pos = 4).
    assert(encodeChannelInfo(wa::ChannelSpec(5, 40, 38, 40), ci));
    assert(ci.band == phy_band::ghz5 && ci.channel == 40 && ci.width == phy_width::mhz40 && ci.ctrlPos == 4);

    // Invalid spec rejected.
    assert(!encodeChannelInfo(wa::ChannelSpec{}, ci));
}

void testStationLifecycleAndPersistentMac0() {
    SimDma dma;
    SimMldPci pci(dma);
    CommandRing ring(dma, 0);
    assert(ring.init());
    pci.attachRing(ring.dmaAddr());

    MldController mld(pci, ring);
    const wa::MacAddress mac1{{0x02, 0xbe, 0x20, 0x00, 0x00, 0x01}};
    uint16_t seq = 0;

    // 1. Open persistent MAC 0 + default inactive LINK 0 + MAC_PM_POWER_TABLE (Linux mld/mac80211.c:681-725).
    assert(mld.openStationMac(mac1, seq));
    assert(ring.acknowledge(seq));
    assert(mld.hasMac() && !mld.hasLink() && !mld.hasActiveConnection());
    assert(mld.openDefaultLink(seq));
    assert(ring.acknowledge(seq));
    assert(mld.hasMac() && mld.hasLink() && !mld.hasActiveConnection());
    assert(mld.sendMacPower(seq));
    assert(ring.acknowledge(seq));
    assert(pci.cmds.size() == 3);
    assert(pci.cmds[0].groupId == mld_cmd::grpMacConf &&
           pci.cmds[0].cmd == mld_cmd::macConfig &&
           pci.cmds[0].version == mld_cmd::wireVersion);
    MacConfigCmd mc{};
    memcpy(&mc, pci.cmds[0].body.data(), sizeof(mc));
    assert(mc.idAndColor == 0 && mc.action == uint32_t(CtxtAction::Add) && mc.macType == mac_type::bssSta);
    assert(memcmp(mc.localMldAddr, mac1.bytes, 6) == 0 && mc.client.isAssoc == 0 && mc.client.assocId == 0);
    assert(pci.cmds[1].groupId == mld_cmd::grpMacConf &&
           pci.cmds[1].cmd == mld_cmd::linkConfig &&
           pci.cmds[1].version == mld_cmd::wireVersion);
    {
        LinkConfigCmd lcDef{};
        memcpy(&lcDef, pci.cmds[1].body.data(), sizeof(lcDef));
        assert(lcDef.action == uint32_t(CtxtAction::Add) && lcDef.linkId == 0u &&
               lcDef.macId == 0u && lcDef.phyId == 0xffffffffu && lcDef.active == 0u &&
               lcDef.modifyMask == 0u && memcmp(lcDef.localLinkAddr, mac1.bytes, 6) == 0);
    }
    assert(pci.cmds[2].groupId == mld_cmd::grpLong &&
           pci.cmds[2].cmd == mld_cmd::macPmPowerTable &&
           pci.cmds[2].body.size() == sizeof(MacPowerCmd));
    {
        MacPowerCmd pm{};
        memcpy(&pm, pci.cmds[2].body.data(), sizeof(pm));
        assert(pm.idAndColor == 0u && pm.flags == 0u && pm.keepAliveSeconds == 25u &&
               pm.rxDataTimeout == 100000u && pm.txDataTimeout == 100000u);
    }

    // 2. Prepare association on ch 149 (20 MHz initial) for WPA2-Personal AP.
    //    Default inactive LINK 0 already exists -> bind PHY 0 directly without duplicate LINK ADD!
    pci.cmds.clear();
    wa::Profile ap{};
    const uint8_t bssid[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01};
    memcpy(ap.bssid, bssid, 6);
    ap.channel = 149;
    ap.interval = 100;
    ap.dtim = 2;
    ap.capability = 0x400; // shortSlot
    ap.protection = wa::Protection::Personal;
    assert(mld.prepare(ap, wa::ChannelSpec(5, 149, 149, 20)));
    assert(mld.hasLink() && mld.hasActiveConnection() && !mld.isAssociated() && mld.hasSessionProtection());
    // Expect Linux mld/mac80211.c:1311-1337,1710,1848 6-step prepare on existing default LINK 0:
    // PHY(ADD) -> LINK(MODIFY bind phyId=0 active=0) -> LINK(MODIFY active=1)
    //          -> STA(ADD mfp=1, ackEnabled=0) -> initial TLC v6 -> SESSION_PROTECTION_CMD(ADD).
    assert(pci.cmds.size() == 6);
    assert(mld.lastCommandSeq() == pci.cmds.back().seq);
    assert(pci.cmds[0].groupId == mld_cmd::grpLong && pci.cmds[0].cmd == mld_cmd::phyContext &&
           pci.cmds[0].version == mld_cmd::wireVersion);
    {
        PhyContextCmd pc0{};
        memcpy(&pc0, pci.cmds[0].body.data(), sizeof(pc0));
        assert(pc0.lmacId == 0u && pc0.ci.channel == 149 &&
               pc0.secondaryCtrlChnlLoc == uint8_t(pc0.ci.ctrlPos ^ 0x4u));
    }
    assert(pci.cmds[1].groupId == mld_cmd::grpMacConf && pci.cmds[1].cmd == mld_cmd::linkConfig);
    {
        LinkConfigCmd lcBind{};
        memcpy(&lcBind, pci.cmds[1].body.data(), sizeof(lcBind));
        assert(lcBind.action == uint32_t(CtxtAction::Modify) && lcBind.phyId == 0u &&
               lcBind.active == 0u && lcBind.shortSlot == 1u &&
               (lcBind.modifyMask & link_modify::beaconTiming) == 0);
    }
    assert(pci.cmds[2].groupId == mld_cmd::grpMacConf && pci.cmds[2].cmd == mld_cmd::linkConfig);
    {
        LinkConfigCmd lcAct{};
        memcpy(&lcAct, pci.cmds[2].body.data(), sizeof(lcAct));
        assert(lcAct.action == uint32_t(CtxtAction::Modify) && lcAct.phyId == 0u &&
               lcAct.active == 1u && lcAct.shortSlot == 1u &&
               (lcAct.modifyMask & link_modify::active) != 0 &&
               (lcAct.modifyMask & link_modify::beaconTiming) == 0);
    }
    assert(pci.cmds[3].groupId == mld_cmd::grpMacConf && pci.cmds[3].cmd == mld_cmd::staConfig &&
           pci.cmds[3].version == mld_cmd::wireVersion);
    {
        StaCfgCmd scPre{};
        memcpy(&scPre, pci.cmds[3].body.data(), sizeof(scPre));
        assert(scPre.staId == 0u && scPre.mfp == 1u && scPre.ackEnabled == 0u);
    }
    assert(pci.cmds[4].groupId == mld_cmd::grpDataPath && pci.cmds[4].cmd == mld_cmd::tlcConfig &&
           pci.cmds[4].body.size() == sizeof(TlcConfigCmdV6));
    {
        TlcConfigCmdV6 tlcPre{};
        memcpy(&tlcPre, pci.cmds[4].body.data(), sizeof(tlcPre));
        assert(tlcPre.staMask == 1u && tlcPre.phyId == 0u && tlcPre.mode == tlc_mode::nonHt);
    }
    assert(pci.cmds[5].groupId == mld_cmd::grpMacConf &&
           pci.cmds[5].cmd == mld_cmd::sessionProtection &&
           pci.cmds[5].body.size() == sizeof(SessionProtCmd));
    {
        SessionProtCmd sp{};
        memcpy(&sp, pci.cmds[5].body.data(), sizeof(sp));
        assert(sp.idAndColor == 0u && sp.action == uint32_t(CtxtAction::Add) &&
               sp.confId == session_prot_conf::assoc && sp.durationTu >= 1000u);
    }
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));

    // 3. Bind after association: widen to HE80 (ch 149 center 155), AID=7, WMM active.
    pci.cmds.clear();
    wa::Wmm wmm{};
    wmm.active = true;
    wa::LinkPhy phy = wa::LinkPhy::legacy(wa::ChannelSpec(5, 149, 155, 80));
    phy.mode = wa::PhyMode::He;
    phy.streams = 2;
    phy.peerRxNss = 2;
    phy.heMac[2] = 0x04u; // IEEE80211_HE_MAC_CAP2_ACK_EN
    assert(mld.bind(7, wmm, phy));
    assert(mld.isAssociated() && !mld.hasSessionProtection());
    // Expect PHY(MODIFY 80MHz), MAC(MODIFY isAssoc=1 aid=7 he=1 coexHighPriority),
    // LINK(MODIFY beaconTiming + heParams + qosFlags=(UPDATE_EDCA|TGN) + flags=BSS_COLOR_DIS),
    // STA(MODIFY mfp=1 ackEnabled=1 spLength=128 pktExt=7),
    // TLC_MNG_CONFIG_CMD v6 (20 MHz pre-authorized per Linux mld/tlc.c:540),
    // MAC_PM_POWER_TABLE (mld/mac80211.c:1456 BSS_CHANGED_BEACON_INFO),
    // SESSION_PROTECTION_CMD(REMOVE) AFTER MAC isAssoc=1!
    assert(pci.cmds.size() == 7);
    assert(mld.lastCommandSeq() == pci.cmds.back().seq);
    PhyContextCmd pc{};
    memcpy(&pc, pci.cmds[0].body.data(), sizeof(pc));
    assert(pc.action == uint32_t(CtxtAction::Modify) && pc.ci.width == phy_width::mhz80 &&
           pc.ci.channel == 149 && pc.lmacId == 0u &&
           pc.sbbBandwidth == phy_width::mhz80 && pc.sbbCtrlChannelLoc == pc.ci.ctrlPos &&
           pc.secondaryCtrlChnlLoc == uint8_t(pc.ci.ctrlPos ^ 0x4u));
    memcpy(&mc, pci.cmds[1].body.data(), sizeof(mc));
    assert(mc.action == uint32_t(CtxtAction::Modify) && mc.client.isAssoc == 1 && mc.client.assocId == 7 &&
           mc.wifiGen.heSupport == 1 && (mc.client.dataPolicy & mac_data_policy::coexHighPriority) != 0);
    {
        LinkConfigCmd lcAssoc{};
        memcpy(&lcAssoc, pci.cmds[2].body.data(), sizeof(lcAssoc));
        assert(lcAssoc.action == uint32_t(CtxtAction::Modify) && lcAssoc.active == 1u &&
               lcAssoc.shortSlot == 1u && lcAssoc.bi == 100u && lcAssoc.dtimInterval == 200u &&
               (lcAssoc.modifyMask & link_modify::beaconTiming) != 0 &&
               (lcAssoc.modifyMask & link_modify::heParams) != 0 &&
               lcAssoc.qosFlags == (qos_flags::updateEdca | qos_flags::tgn) &&
               (lcAssoc.flags & link_flags::bssColorDis) != 0);
        StaCfgCmd scAssoc{};
        memcpy(&scAssoc, pci.cmds[3].body.data(), sizeof(scAssoc));
        assert(scAssoc.staId == 0u && scAssoc.assocId == 7u && scAssoc.mfp == 1u &&
               scAssoc.ackEnabled == 1u && scAssoc.spLength == 128u && scAssoc.pktExt.qamTh[0][0][0] == 7u);
        assert(pci.cmds[4].groupId == mld_cmd::grpDataPath && pci.cmds[4].cmd == mld_cmd::tlcConfig &&
               pci.cmds[4].body.size() == sizeof(TlcConfigCmdV6));
        TlcConfigCmdV6 tlc{};
        memcpy(&tlc, pci.cmds[4].body.data(), sizeof(tlc));
        assert(tlc.staMask == 1u && tlc.phyId == 0u && tlc.mode == tlc_mode::he &&
               tlc.maxChWidth == tlc_cw::mhz20 && tlc.chains == tlc_chains::chainAb);
        assert(pci.cmds[5].groupId == mld_cmd::grpLong &&
               pci.cmds[5].cmd == mld_cmd::macPmPowerTable &&
               pci.cmds[5].body.size() == sizeof(MacPowerCmd));
        MacPowerCmd pmAssoc{};
        memcpy(&pmAssoc, pci.cmds[5].body.data(), sizeof(pmAssoc));
        assert(pmAssoc.idAndColor == 0u && pmAssoc.flags == 0u && pmAssoc.keepAliveSeconds == 25u &&
               pmAssoc.rxDataTimeout == 100000u && pmAssoc.txDataTimeout == 100000u);
        assert(pci.cmds[6].groupId == mld_cmd::grpMacConf &&
               pci.cmds[6].cmd == mld_cmd::sessionProtection);
        SessionProtCmd spRm{};
        memcpy(&spRm, pci.cmds[6].body.data(), sizeof(spRm));
        assert(spRm.idAndColor == 0u && spRm.action == uint32_t(CtxtAction::Remove) &&
               spRm.confId == session_prot_conf::assoc);
    }
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));

    // 4. Install PTK (clears STA mfp=0, clears COEX_HIGH_PRIORITY_ENABLE, upgrades TLC to 80 MHz!)
    //    and GTK (CCMP-128).
    pci.cmds.clear();
    const uint8_t ptk[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    const uint8_t gtk[16] = {16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1};
    assert(mld.installKey(false, 0, ptk));
    assert(mld.installKey(true, 1, gtk));
    assert(pci.cmds.size() == 5);
    SecKeyCmd sk0{}, sk1{};
    StaCfgCmd scAuth{};
    MacConfigCmd mcAuth{};
    TlcConfigCmdV6 tlcAuth{};
    memcpy(&sk0, pci.cmds[0].body.data(), sizeof(sk0));
    assert(pci.cmds[1].groupId == mld_cmd::grpMacConf && pci.cmds[1].cmd == mld_cmd::macConfig);
    memcpy(&mcAuth, pci.cmds[1].body.data(), sizeof(mcAuth));
    assert(pci.cmds[2].groupId == mld_cmd::grpMacConf && pci.cmds[2].cmd == mld_cmd::staConfig);
    memcpy(&scAuth, pci.cmds[2].body.data(), sizeof(scAuth));
    assert(pci.cmds[3].groupId == mld_cmd::grpDataPath && pci.cmds[3].cmd == mld_cmd::tlcConfig);
    memcpy(&tlcAuth, pci.cmds[3].body.data(), sizeof(tlcAuth));
    memcpy(&sk1, pci.cmds[4].body.data(), sizeof(sk1));
    assert(sk0.action == uint32_t(CtxtAction::Add) && sk0.u.add.keyId == 0 &&
           sk0.u.add.keyFlags == sec_key_flags::cipherCcmp && memcmp(sk0.u.add.key, ptk, 16) == 0);
    assert(scAuth.staId == 0u && scAuth.assocId == 7u && scAuth.mfp == 0u && scAuth.ackEnabled == 1u);
    assert(mcAuth.client.isAssoc == 1u && (mcAuth.client.dataPolicy & mac_data_policy::coexHighPriority) == 0);
    assert(tlcAuth.maxChWidth == tlc_cw::mhz80 && tlcAuth.mode == tlc_mode::he);
    assert(sk1.action == uint32_t(CtxtAction::Add) && sk1.u.add.keyId == 1 &&
           sk1.u.add.keyFlags == (sec_key_flags::cipherCcmp | sec_key_flags::mcastKey | sec_key_flags::noTx));
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));

    // 4b. Dynamic WMM contention update maps wire ACI (0=BE, 1=BK, 2=VI, 3=VO) -> FW AC (0=BK, 1=BE, 2=VI, 3=VO).
    pci.cmds.clear();
    wa::Wmm wmm2{};
    wmm2.active = true;
    wmm2.ac[0] = {15, 1023, 0, 5, 0};   // wire BE -> FW ac[1], fifo mask 0x02
    wmm2.ac[1] = {15, 1023, 0, 7, 0};   // wire BK -> FW ac[0], fifo mask 0x01
    assert(mld.updateContention(wmm2));
    assert(pci.cmds.size() == 1 && pci.cmds[0].cmd == mld_cmd::linkConfig);
    LinkConfigCmd lc{};
    memcpy(&lc, pci.cmds[0].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Modify));
    assert(lc.ac[0].aifsn == 7 && lc.ac[0].fifosMask == (1u << 0));
    assert(lc.ac[1].aifsn == 5 && lc.ac[1].fifosMask == (1u << 1));
    assert(ring.acknowledge(pci.cmds[0].seq));

    // 5. Disconnect (clear): per Linux IEEE80211_VIF_REMOVE_AP_AFTER_DISASSOC (mld/mac80211.c:707)
    //    & iwl_mld_unassign_vif_chanctx (mld/mac80211.c:1391), MUST send MAC_CONFIG(MODIFY, is_assoc=0)
    //    BEFORE STA_REMOVE(0), LINK deactivate/remove, PHY remove — and immediately re-add default
    //    inactive LINK 0 (phyId=0xffffffff) so LINK 0 stays resident while unassociated!
    pci.cmds.clear();
    assert(mld.clear());
    assert(mld.hasMac() && mld.hasLink() && !mld.hasActiveConnection() && !mld.isAssociated());
    bool sawMacRemove = false;
    bool sawMacDeassoc = false;
    bool sawStaRemove = false;
    bool sawLinkDeactivate = false;
    bool sawLinkRemove = false;
    bool sawPhyRemove = false;
    bool sawDefaultLinkReadd = false;
    for (const auto &c : pci.cmds) {
        assert(ring.acknowledge(c.seq));
        if (c.groupId == mld_cmd::grpMacConf && c.cmd == mld_cmd::macConfig) {
            memcpy(&mc, c.body.data(), sizeof(mc));
            if (mc.action == uint32_t(CtxtAction::Remove)) sawMacRemove = true;
            if (mc.action == uint32_t(CtxtAction::Modify) && mc.client.isAssoc == 0 && mc.client.assocId == 0) {
                assert(!sawStaRemove && !sawLinkDeactivate && !sawLinkRemove && !sawPhyRemove &&
                       "MAC_CONFIG(MODIFY, is_assoc=0) must precede STA/LINK/PHY teardown (UMAC 0x20103311)");
                sawMacDeassoc = true;
            }
        }
        if (c.groupId == mld_cmd::grpMacConf && c.cmd == mld_cmd::linkConfig) {
            memcpy(&lc, c.body.data(), sizeof(lc));
            if (lc.action == uint32_t(CtxtAction::Modify) && lc.active == 0) {
                assert(sawMacDeassoc && sawStaRemove &&
                       "LINK_CONFIG deactivate must follow MAC disassoc and STA_REMOVE");
                sawLinkDeactivate = true;
            }
            if (lc.action == uint32_t(CtxtAction::Remove) && lc.phyId == 0xffffffffu) {
                assert(sawLinkDeactivate && "LINK_CONFIG must deactivate before REMOVE");
                sawLinkRemove = true;
            }
            if (lc.action == uint32_t(CtxtAction::Add) && lc.phyId == 0xffffffffu &&
                lc.active == 0u && lc.modifyMask == 0u) {
                assert(sawLinkRemove && sawPhyRemove &&
                       "Default inactive LINK 0 must be re-added after LINK/PHY removal (mld/mac80211.c:1391)");
                assert(memcmp(lc.localLinkAddr, mac1.bytes, 6) == 0);
                sawDefaultLinkReadd = true;
            }
        }
        if (c.groupId == mld_cmd::grpMacConf && c.cmd == mld_cmd::staRemove) {
            assert(sawMacDeassoc && "STA_REMOVE(0) must follow MAC_CONFIG(is_assoc=0) (UMAC 0x20103311)");
            sawStaRemove = true;
        }
        if (c.groupId == mld_cmd::grpLong && c.cmd == mld_cmd::phyContext) {
            PhyContextCmd pcRm{};
            memcpy(&pcRm, c.body.data(), sizeof(pcRm));
            if (pcRm.action == uint32_t(CtxtAction::Remove)) {
                assert(sawLinkRemove && "PHY_CONTEXT REMOVE must follow LINK_CONFIG REMOVE");
                sawPhyRemove = true;
            }
        }
    }
    assert(!sawMacRemove && "MAC 0 must stay resident across roams/disconnects");
    assert(sawMacDeassoc && sawStaRemove && sawLinkDeactivate && sawLinkRemove &&
           sawPhyRemove && sawDefaultLinkReadd);

    // 5b. Unassociated abort (prepare -> clear) MUST send SESSION_PROTECTION_CMD(REMOVE) BEFORE
    // deactivating LINK 0 (per mld/link.c:506), and Open AP bind() clears STA mfp=0 immediately.
    pci.cmds.clear();
    ap.protection = wa::Protection::Open;
    assert(mld.prepare(ap, wa::ChannelSpec(5, 149, 149, 20)));
    assert(mld.hasSessionProtection());
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));
    pci.cmds.clear();
    assert(mld.clear());
    assert(!mld.hasSessionProtection());
    bool sawSpRemoveBeforeLinkDeact = false;
    bool sawLinkDeactAfterSp = false;
    for (const auto &c : pci.cmds) {
        assert(ring.acknowledge(c.seq));
        if (c.groupId == mld_cmd::grpMacConf && c.cmd == mld_cmd::sessionProtection) {
            SessionProtCmd spRm{};
            memcpy(&spRm, c.body.data(), sizeof(spRm));
            assert(spRm.action == uint32_t(CtxtAction::Remove) && !sawLinkDeactAfterSp);
            sawSpRemoveBeforeLinkDeact = true;
        }
        if (c.groupId == mld_cmd::grpMacConf && c.cmd == mld_cmd::linkConfig) {
            memcpy(&lc, c.body.data(), sizeof(lc));
            if (lc.action == uint32_t(CtxtAction::Modify) && lc.active == 0) sawLinkDeactAfterSp = true;
        }
    }
    assert(sawSpRemoveBeforeLinkDeact && sawLinkDeactAfterSp);

    // 5c. SESSION_PROTECTION_NOTIF end clears sessionProtActive, and Open AP bind clears mfp=0.
    pci.cmds.clear();
    assert(mld.prepare(ap, wa::ChannelSpec(5, 149, 149, 20)));
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));
    assert(mld.hasSessionProtection());
    SessionProtNotif spEnd{0u, 1u, 0u, session_prot_conf::assoc};
    mld.onSessionProtNotif(spEnd);
    assert(!mld.hasSessionProtection());
    pci.cmds.clear();
    assert(mld.bind(9, wmm, wa::LinkPhy::legacy(wa::ChannelSpec(5, 149, 149, 20))));
    bool sawOpenStaMfpZero = false;
    for (const auto &c : pci.cmds) {
        assert(ring.acknowledge(c.seq));
        assert(!(c.groupId == mld_cmd::grpMacConf && c.cmd == mld_cmd::sessionProtection));
        if (c.groupId == mld_cmd::grpMacConf && c.cmd == mld_cmd::staConfig) {
            StaCfgCmd scOpen{};
            memcpy(&scOpen, c.body.data(), sizeof(scOpen));
            assert(scOpen.mfp == 0u && scOpen.ackEnabled == 0u);
            sawOpenStaMfpZero = true;
        }
    }
    assert(sawOpenStaMfpZero);
    pci.cmds.clear();
    assert(mld.clear());
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));

    // 6. Private Wi-Fi Address rotation: LINK(REMOVE) -> MAC(REMOVE) -> MAC(ADD mac2) ->
    //    LINK(ADD mac2) -> MAC_PM_POWER_TABLE (matches Linux remove_interface + add_interface).
    pci.cmds.clear();
    const wa::MacAddress mac2{{0x02, 0xbe, 0x20, 0x00, 0x00, 0x02}};
    uint16_t rmSeq = 0, addSeq = 0;
    assert(mld.changeStationMac(mac2, rmSeq, addSeq));
    assert(pci.cmds.size() == 5);
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));
    assert(pci.cmds[0].groupId == mld_cmd::grpMacConf && pci.cmds[0].cmd == mld_cmd::linkConfig);
    memcpy(&lc, pci.cmds[0].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Remove) && lc.phyId == 0xffffffffu);
    assert(pci.cmds[1].seq == rmSeq && pci.cmds[1].cmd == mld_cmd::macConfig);
    memcpy(&mc, pci.cmds[1].body.data(), sizeof(mc));
    assert(mc.action == uint32_t(CtxtAction::Remove) && mc.macType == 0 && mc.filterFlags == 0);
    assert(pci.cmds[2].seq == addSeq && pci.cmds[2].cmd == mld_cmd::macConfig);
    memcpy(&mc, pci.cmds[2].body.data(), sizeof(mc));
    assert(mc.action == uint32_t(CtxtAction::Add) && memcmp(mc.localMldAddr, mac2.bytes, 6) == 0);
    assert(pci.cmds[3].groupId == mld_cmd::grpMacConf && pci.cmds[3].cmd == mld_cmd::linkConfig);
    memcpy(&lc, pci.cmds[3].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Add) && lc.phyId == 0xffffffffu &&
           memcmp(lc.localLinkAddr, mac2.bytes, 6) == 0);
    assert(pci.cmds[4].groupId == mld_cmd::grpLong && pci.cmds[4].cmd == mld_cmd::macPmPowerTable);
    assert(mld.hasMac() && mld.hasLink() && !mld.hasActiveConnection());

    // 7. Close MAC 0 cleanly on shutdown: removes default LINK 0 BEFORE removing MAC 0.
    pci.cmds.clear();
    assert(mld.closeStationMac());
    assert(!mld.hasMac() && !mld.hasLink());
    assert(pci.cmds.size() == 2);
    assert(pci.cmds[0].groupId == mld_cmd::grpMacConf && pci.cmds[0].cmd == mld_cmd::linkConfig);
    memcpy(&lc, pci.cmds[0].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Remove) && lc.phyId == 0xffffffffu);
    assert(pci.cmds[1].groupId == mld_cmd::grpMacConf && pci.cmds[1].cmd == mld_cmd::macConfig);
    memcpy(&mc, pci.cmds[1].body.data(), sizeof(mc));
    assert(mc.action == uint32_t(CtxtAction::Remove));
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));
    assert(ring.pending() == 0);

    ring.reset();
    assert(dma.liveCount() == 0);
}

void testHeVht5GhzParity() {
    SimDma dma;
    SimMldPci pci(dma);
    CommandRing ring(dma, 0);
    assert(ring.init());
    pci.attachRing(ring.dmaAddr());

    // 1. Direct buildTlcConfig checks against Linux mld/tlc.c:
    //    - 1-SS peer still uses full NIC TX chains (chainAb) while htRates[1] == 0
    //    - VHT 20 MHz masks MCS 9 (~BIT(9))
    //    - LDPC/STBC flags are derived from peer caps (not unconditionally forced)
    //    - 160 MHz populates htRates[][1]
    {
        wa::LinkPhy vht20 = wa::LinkPhy::legacy(wa::ChannelSpec(5, 36, 36, 20));
        vht20.mode = wa::PhyMode::Vht;
        vht20.streams = 1;
        vht20.peerRxNss = 1;
        vht20.htCap = 0x0020; // SGI 20 only
        vht20.vhtCap = 0x00000000; // no LDPC, no STBC, no SGI 80
        vht20.vhtTxMcs = 0xfffe; // 1-SS MCS 0..9
        TlcConfigCmdV6 tlc{};
        assert(buildTlcConfig(1u, 0u, vht20.operating(), vht20, 3839u, tlc));
        assert(tlc.chains == tlc_chains::chainAb && "chains must reflect NIC valid TX antennas");
        assert(tlc.flags == 0u && "VHT LDPC/STBC must not be forced when peer lacks them");
        assert(tlc.sgiChWidthSupp == (1u << tlc_cw::mhz20));
        assert(tlc.htRates[0][0] == 0x1ffu && "VHT 20 MHz 1-SS must mask out MCS 9");
        assert(tlc.htRates[1][0] == 0u);

        wa::LinkPhy he160 = wa::LinkPhy::legacy(wa::ChannelSpec(5, 36, 50, 160));
        he160.mode = wa::PhyMode::He;
        he160.streams = 2;
        he160.peerRxNss = 2;
        he160.heTxMcs = 0xfffa; // 2-SS MCS 0..11
        he160.hePhy[1] = 0x20u; // LDPC_CODING_IN_PAYLOAD
        he160.hePhy[2] = 0x08u; // STBC_RX_UNDER_80MHZ (no ABOVE_80MHZ -> STBC off at 160)
        assert(buildTlcConfig(1u, 0u, he160.operating(), he160, 3839u, tlc));
        assert(tlc.maxChWidth == tlc_cw::mhz160 && tlc.chains == tlc_chains::chainAb);
        assert(tlc.flags == tlc_flags::ldpc && "HE 160 MHz STBC requires phy[7] ABOVE_80MHZ");
        assert(tlc.htRates[0][0] == 0xfffu && tlc.htRates[1][0] == 0xfffu);
        assert(tlc.htRates[0][1] == 0xfffu && tlc.htRates[1][1] == 0xfffu);
    }

    // 2. Full 5 GHz HE80 WPA2 lifecycle verifying PhyContext SBB, LinkConfig BSS color & basic rates,
    //    StaCfg ackEnabled/spLength/A-MPDU/pktExt/htcFlags, and pre-auth 20 MHz -> post-PTK 80 MHz TLC.
    MldController mld(pci, ring);
    const wa::MacAddress mac{{0x02, 0xbe, 0x20, 0x00, 0x00, 0x55}};
    uint16_t seq = 0;
    assert(mld.openStationMac(mac, seq));
    assert(ring.acknowledge(seq));
    assert(mld.openDefaultLink(seq));
    assert(ring.acknowledge(seq));
    assert(mld.sendMacPower(seq));
    assert(ring.acknowledge(seq));

    pci.cmds.clear();
    wa::Profile ap{};
    const uint8_t bssid[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x55};
    memcpy(ap.bssid, bssid, 6);
    ap.channel = 149;
    ap.interval = 100;
    ap.dtim = 3;
    ap.capability = 0x411; // ESS | Privacy | shortSlot
    ap.basicRates = uint16_t((1u << 4) | (1u << 6) | (1u << 8)); // 6, 12, 24 Mbps OFDM
    ap.protection = wa::Protection::Personal;
    assert(mld.prepare(ap, wa::ChannelSpec(5, 149, 149, 20)));
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));

    pci.cmds.clear();
    wa::Wmm wmm{};
    wmm.active = true;
    wa::LinkPhy phy = wa::LinkPhy::legacy(wa::ChannelSpec(5, 149, 155, 80));
    phy.mode = wa::PhyMode::He;
    phy.streams = 2;
    phy.peerRxNss = 2;
    phy.htMcs[0] = 0xff; phy.htMcs[1] = 0xff;
    phy.htAmpdu = uint8_t(3u | (5u << 2)); // HT exp=3, spacing=5 (4 us)
    phy.vhtCap = uint32_t(7u << 23) | 0x0010u; // VHT A-MPDU exp=7, RXLDPC
    phy.vhtRxMcs = 0xfffa; phy.vhtTxMcs = 0xfffa;
    phy.heRxMcs = 0xfffa; phy.heTxMcs = 0xfffa;
    phy.heRtsThres = 512u;
    phy.heBssColor = 42u; // enabled, color = 42
    phy.heMac[0] = 0x01u; // HTC_HE
    phy.heMac[2] = 0x08u; // BSR (NOTE: ACK_EN bit 0x04 NOT set!)
    phy.heMac[3] = uint8_t(0x02u | (2u << 3)); // OMI_CONTROL + HE max A-MPDU ext=2 -> 7+2=9
    phy.heMac[4] = 0x04u; // BQR
    phy.hePhy[1] = 0x20u; // LDPC
    phy.hePhy[2] = 0x08u; // STBC RX <=80
    phy.hePhy[9] = uint8_t(2u << 6); // nominal packet padding = 16 us (low=NONE(7), high=BPSK(0))
    assert(mld.bind(12, wmm, phy));

    PhyContextCmd pc{};
    memcpy(&pc, pci.cmds[0].body.data(), sizeof(pc));
    assert(pc.sbbBandwidth == phy_width::mhz80 && pc.sbbCtrlChannelLoc == pc.ci.ctrlPos);

    MacConfigCmd mc{};
    memcpy(&mc, pci.cmds[1].body.data(), sizeof(mc));
    assert((mc.client.dataPolicy & (1u << 5)) != 0 &&
           "Unauthorized associated STA must set COEX_HIGH_PRIORITY_ENABLE");

    LinkConfigCmd lc{};
    memcpy(&lc, pci.cmds[2].body.data(), sizeof(lc));
    assert(lc.ofdmRates == 0x15u && "LinkConfig must encode AP basicRates (6/12/24M = 0x15)");
    assert(lc.bssColor == 42u && (lc.flags & link_flags::bssColorDis) == 0 &&
           "Active HE BSS Color must populate bssColor and leave BSS_COLOR_DIS clear");
    assert(lc.frameTimeRtsTh == 512u);

    StaCfgCmd sc{};
    memcpy(&sc, pci.cmds[3].body.data(), sizeof(sc));
    assert(sc.ackEnabled == 0u && "ackEnabled must be gated on HE_MAC_CAP2_ACK_EN");
    assert(sc.spLength == 128u && "WMM active STA must set spLength=128");
    assert(sc.txAmpduMaxSize == 9u && sc.txAmpduSpacing == 5u);
    assert(sc.pktExt.qamTh[0][0][0] == 7u && sc.pktExt.qamTh[0][0][1] == 0u);
    assert(sc.htcFlags == ((1u << 0) | (1u << 4) | (1u << 5) | (1u << 6)));

    TlcConfigCmdV6 tlcPreAuth{};
    memcpy(&tlcPreAuth, pci.cmds[4].body.data(), sizeof(tlcPreAuth));
    assert(tlcPreAuth.maxChWidth == tlc_cw::mhz20 &&
           "WPA2 STA TLC must stay 20 MHz until PTK authorization");
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));

    // Install PTK -> clears mfp=0, clears COEX_HIGH_PRIORITY_ENABLE, upgrades TLC to 80 MHz!
    pci.cmds.clear();
    const uint8_t ptk[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    assert(mld.installKey(false, 0, ptk));
    bool sawStaMfp0 = false, sawMacCoexCleared = false, sawTlc80 = false;
    for (const auto &c : pci.cmds) {
        assert(ring.acknowledge(c.seq));
        if (c.groupId == mld_cmd::grpMacConf && c.cmd == mld_cmd::staConfig) {
            StaCfgCmd s2{}; memcpy(&s2, c.body.data(), sizeof(s2));
            if (s2.mfp == 0u) sawStaMfp0 = true;
        }
        if (c.groupId == mld_cmd::grpMacConf && c.cmd == mld_cmd::macConfig) {
            MacConfigCmd m2{}; memcpy(&m2, c.body.data(), sizeof(m2));
            if (m2.client.isAssoc == 1u && (m2.client.dataPolicy & (1u << 5)) == 0)
                sawMacCoexCleared = true;
        }
        if (c.groupId == mld_cmd::grpDataPath && c.cmd == mld_cmd::tlcConfig) {
            TlcConfigCmdV6 t2{}; memcpy(&t2, c.body.data(), sizeof(t2));
            if (t2.maxChWidth == tlc_cw::mhz80 && t2.mode == tlc_mode::he &&
                t2.flags == (tlc_flags::ldpc | tlc_flags::stbc))
                sawTlc80 = true;
        }
    }
    assert(sawStaMfp0 && sawMacCoexCleared && sawTlc80);

    pci.cmds.clear();
    assert(mld.closeStationMac());
    for (const auto &c : pci.cmds) assert(ring.acknowledge(c.seq));
    ring.reset();
    assert(dma.liveCount() == 0);
}

void testNegativeGuards() {
    SimDma dma;
    SimMldPci pci(dma);
    CommandRing ring(dma, 0);
    assert(ring.init());
    pci.attachRing(ring.dmaAddr());

    MldController mld(pci, ring);
    wa::Profile ap{};
    ap.channel = 36;
    ap.interval = 100;
    // Cannot prepare before opening MAC 0.
    assert(!mld.prepare(ap, wa::ChannelSpec(5, 36, 36, 20)));
    // Cannot install key before association.
    const uint8_t key[16]{1};
    assert(!mld.installKey(false, 0, key));
    // Reject invalid multicast station MAC.
    uint16_t seq = 0;
    const wa::MacAddress mcastMac{{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}};
    assert(!mld.openStationMac(mcastMac, seq));
    // Cannot prepare before default LINK 0 is installed, and cannot remove MAC 0 while LINK 0 exists.
    const wa::MacAddress validMac{{0x02, 0xbe, 0x20, 0x00, 0x00, 0x99}};
    assert(mld.openStationMac(validMac, seq) && ring.acknowledge(seq));
    assert(!mld.prepare(ap, wa::ChannelSpec(5, 36, 36, 20)));
    assert(mld.openDefaultLink(seq) && ring.acknowledge(seq));
    assert(!mld.removeStationMac(seq));
    assert(mld.removeDefaultLink(seq) && ring.acknowledge(seq));
    assert(mld.removeStationMac(seq) && ring.acknowledge(seq));

    ring.reset();
    assert(dma.liveCount() == 0);
}

} // namespace

int main() {
    testChannelEncoding();
    testStationLifecycleAndPersistentMac0();
    testHeVht5GhzParity();
    testNegativeGuards();
    printf("BE200 c110 MLD control commands & persistent MAC 0 simulation passed\n");
    return 0;
}

// Independent simulated BE200 c110 firmware verifying virtual BSS_STA AWDL contexts:
// MAC 2 (BSS_STA), shared PHY 0 (same-channel) vs own PHY 2 (offline/MCC), LINK 3,
// 8-slot peer table with single primary STA 10 (no passive eviction, TX drain before switch),
// TLC_MNG_CONFIG_CMD v6 (44 B), RX_BAID_ALLOCATION_CONFIG_CMD v2 (16 B), and forbidden-cmd checks.
#include "vendors/intel/bz/awdl.hpp"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

using namespace wa;
using namespace wa::intel::bz;

namespace {

class SimDma final : public DmaAllocator {
    struct Slot { uint8_t *buf; uint64_t io; uint32_t size; bool live; };
    std::vector<Slot> slots;
    uint64_t nextIo = 0x80000000ULL;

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

class SimAwdlPci final : public Pci {
    SimDma &dma;
    uint64_t cmdRingDma = 0;
    uint32_t lastWrite = 0;

public:
    std::vector<RecordedCmd> cmds;
    explicit SimAwdlPci(SimDma &d) : dma(d) {}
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
#ifdef WA_EVENT_PROBE
    uint64_t uptimeUs() const override { return 0; }
#endif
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
                const auto *tfds = dma.lookup(cmdRingDma, CommandRing::capacity * sizeof(TfhTfd));
                assert(tfds != nullptr);
                TfhTfd tfd{};
                memcpy(&tfd, tfds + slot * sizeof(TfhTfd), sizeof(tfd));
                assert(tfd.numTbs >= 1 && tfd.numTbs <= 2 && tfd.tbs[0].len <= 20u);
                std::vector<uint8_t> combined;
                for (uint16_t tb = 0; tb < tfd.numTbs; ++tb) {
                    const uint8_t *seg = dma.lookup(tfd.tbs[tb].addr, tfd.tbs[tb].len);
                    assert(seg != nullptr);
                    combined.insert(combined.end(), seg, seg + tfd.tbs[tb].len);
                }
                CmdHeaderWide wh{};
                memcpy(&wh, combined.data(), sizeof(wh));
                // Enforce BE200 FW red line: AwdlController must never touch POWER_TABLE (0x01/0x77).
                assert(!(wh.groupId == mld_cmd::grpLong && wh.cmd == 0x77));
                RecordedCmd rec{wh.groupId, wh.cmd, wh.version, wh.sequence, {}};
                rec.body.assign(combined.begin() + sizeof(wh), combined.begin() + sizeof(wh) + wh.length);
                cmds.push_back(rec);
                lastWrite = (lastWrite + 1u) & 0xffffu;
            }
        }
        return true;
    }
};

LinkPhy makeHe80Phy(ChannelSpec ch) {
    LinkPhy phy = LinkPhy::legacy(ch);
    phy.mode = PhyMode::He;
    phy.streams = 2;
    phy.peerRxNss = 2;
    phy.htMcs[0] = 0xff;
    phy.htMcs[1] = 0xff;
    phy.vhtRxMcs = 0xfffa;
    phy.vhtTxMcs = 0xfffa;
    phy.heRxMcs = 0xfffa;
    phy.heTxMcs = 0xfffa;
    return phy;
}

LinkPhy makeVht80Phy(ChannelSpec ch) {
    LinkPhy phy = LinkPhy::legacy(ch);
    phy.mode = PhyMode::Vht;
    phy.streams = 2;
    phy.peerRxNss = 2;
    phy.htMcs[0] = 0xff;
    phy.htMcs[1] = 0xff;
    phy.vhtRxMcs = 0xfffa;
    phy.vhtTxMcs = 0xfffa;
    return phy;
}

void ackAll(CommandRing &ring, std::vector<RecordedCmd> &cmds) {
    for (const auto &c : cmds) assert(ring.acknowledge(c.seq));
    cmds.clear();
}

void testVirtualBssStaAndSinglePrimaryPeer() {
    SimDma dma;
    SimAwdlPci pci(dma);
    CommandRing ring(dma, 0);
    assert(ring.init());
    pci.attachRing(ring.dmaAddr());

    AwdlController awdl(pci, ring);
    const MacAddress awdlMac{{0x02, 0xaa, 0xbb, 0x00, 0x00, 0x10}};
    const MacAddress awdlBssid{{0x00, 0x25, 0x00, 0xff, 0x94, 0x73}};
    const MacAddress peerA{{0x02, 0x11, 0x22, 0x33, 0x44, 0x01}};
    const MacAddress peerB{{0x02, 0x11, 0x22, 0x33, 0x44, 0x02}};
    const ChannelSpec ch149(5, 149, 155, 80);
    const ChannelSpec ch36(5, 36, 36, 20);
    const ChannelSpec ch6(2, 6, 6, 20);

    // 1. Activate secondary identity -> MAC 2 (FW_MAC_TYPE_BSS_STA = 5).
    assert(awdl.setIdentity(awdlMac, true).state == Setting::Applied);
    assert(awdl.hasIdentity() && awdl.identityMac() == awdlMac);
    assert(pci.cmds.size() == 1);
    MacConfigCmd mc{};
    memcpy(&mc, pci.cmds[0].body.data(), sizeof(mc));
    assert(mc.idAndColor == awdl_id::macId && mc.action == uint32_t(CtxtAction::Add) &&
           mc.macType == mac_type::bssSta && memcmp(mc.localMldAddr, awdlMac.bytes, 6) == 0 &&
           mc.filterFlags == (mac_filter::acceptGrp | mac_filter::acceptBeacon) &&
           mc.wifiGen.heSupport == 0 &&
           mc.client.isAssoc == 0 && mc.client.assocId == 0);
    // Duplicate enable refused.
    assert(awdl.setIdentity(awdlMac, true).state == Setting::Refused);
    ackAll(ring, pci.cmds);

    // 2. Tune cross-channel MCC (station on ch 36, AWDL on ch 149 80 MHz) ->
    //    PHY 2 + LINK 3 ADD(inactive) + MODIFY(bind PHY 2 while inactive) + MODIFY(activate)!
    assert(awdl.tune(ch149, ch36));
    assert(awdl.hasLink() && awdl.usesOwnPhy() && awdl.phyId() == awdl_id::ownPhyId && awdl.channel() == ch149);
    assert(pci.cmds.size() == 4);
    PhyContextCmd pc{};
    assert(pci.cmds[0].groupId == mld_cmd::grpLong && pci.cmds[0].cmd == mld_cmd::phyContext &&
           pci.cmds[0].version == mld_cmd::wireVersion);
    memcpy(&pc, pci.cmds[0].body.data(), sizeof(pc));
    assert(pc.idAndColor == awdl_id::ownPhyId && pc.action == uint32_t(CtxtAction::Add) &&
           pc.ci.channel == 149 && pc.ci.width == phy_width::mhz80 && pc.ci.band == phy_band::ghz5 &&
           pc.lmacId == 0u && pc.secondaryCtrlChnlLoc == uint8_t(pc.ci.ctrlPos ^ 0x4u));
    LinkConfigCmd lc{};
    memcpy(&lc, pci.cmds[1].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Add) && lc.linkId == awdl_id::linkId &&
           lc.macId == awdl_id::macId && lc.phyId == 0xffffffffu && lc.active == 0 && lc.modifyMask == 0);
    memcpy(&lc, pci.cmds[2].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Modify) && lc.linkId == awdl_id::linkId &&
           lc.macId == awdl_id::macId && lc.phyId == awdl_id::ownPhyId && lc.active == 0 &&
           lc.shortSlot == 1u && (lc.modifyMask & link_modify::beaconTiming) == 0);
    memcpy(&lc, pci.cmds[3].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Modify) && lc.linkId == awdl_id::linkId &&
           lc.macId == awdl_id::macId && lc.phyId == awdl_id::ownPhyId && lc.active == 1 &&
           lc.shortSlot == 1u && (lc.modifyMask & link_modify::active) != 0 &&
           (lc.modifyMask & link_modify::beaconTiming) == 0);
    ackAll(ring, pci.cmds);

    // Redundant tune to same channel/mode is a zero-command no-op!
    assert(awdl.tune(ch149, ch36));
    assert(pci.cmds.empty());

    // 3. Bind peer A + preparePeer -> installs STA 10 + TLC_MNG_CONFIG_CMD v6 (44 B, HE80 2x2).
    const PeerIdentity idA{{100, {Interface::Direct, 1, 0}}, peerA, awdlBssid};
    const PeerIdentity idB{{101, {Interface::Direct, 2, 0}}, peerB, awdlBssid};
    assert(awdl.bindPeer(idA).result == PeerResult::Applied);
    assert(pci.cmds.empty() && !awdl.hasActiveSta());

    const LinkPhy hePhy = makeHe80Phy(ch149);
    const PeerReply prepA = awdl.preparePeer(idA, ch149, ch36, hePhy, true);
    assert(prepA.result == PeerResult::Applied && prepA.contextReset);
    assert(awdl.peerReady(idA, ch149, hePhy));
    assert(pci.cmds.size() == 2);
    StaCfgCmd sc{};
    memcpy(&sc, pci.cmds[0].body.data(), sizeof(sc));
    assert(sc.staId == awdl_id::primaryStaId && sc.linkMask == (1u << awdl_id::linkId) &&
           memcmp(sc.peerLinkAddress, peerA.bytes, 6) == 0 && sc.mimo == 1);
    TlcConfigCmdV6 tlc{};
    assert(pci.cmds[1].groupId == awdl_cmd::grpDataPath && pci.cmds[1].cmd == awdl_cmd::tlcConfig &&
           pci.cmds[1].version == mld_cmd::wireVersion && pci.cmds[1].body.size() == sizeof(TlcConfigCmdV6));
    memcpy(&tlc, pci.cmds[1].body.data(), sizeof(tlc));
    assert(tlc.staMask == (1u << awdl_id::primaryStaId) && tlc.phyId == awdl_id::ownPhyId &&
           tlc.maxChWidth == tlc_cw::mhz80 && tlc.mode == tlc_mode::he &&
           tlc.chains == tlc_chains::chainAb && tlc.maxMpduLen == awdl_id::maxMpduLen &&
           tlc.htRates[0][0] == 0xfffu && tlc.htRates[1][0] == 0xfffu);
    ackAll(ring, pci.cmds);

    // 4. Direct RX BA ADD on STA 10 (TID 0, ssn=12, width=32) + TX BA enable.
    const Agreement rxBa{{100, {Interface::Direct, 1, 0}}, 1, 12, 32, false};
    const Agreement txBa{{100, {Interface::Direct, 1, 0}}, 2, 0, 32, true};
    assert(awdl.agreement(rxBa, true) == Setting::Applied);
    assert(awdl.agreement(txBa, true) == Setting::Applied);
    assert(awdl.activeRxBaMask() == 0x01 && awdl.activeTxBaMask() == 0x01);
    assert(pci.cmds.size() == 1);
    RxBaidCfgCmdV2 baCmd{};
    assert(pci.cmds[0].groupId == awdl_cmd::grpDataPath && pci.cmds[0].cmd == awdl_cmd::rxBaidConfig &&
           pci.cmds[0].version == mld_cmd::wireVersion);
    memcpy(&baCmd, pci.cmds[0].body.data(), sizeof(baCmd));
    assert(baCmd.action == rx_baid_action::add && baCmd.u.alloc.staIdMask == (1u << awdl_id::primaryStaId) &&
           baCmd.u.alloc.tid == 0 && baCmd.u.alloc.ssn == 12 && baCmd.u.alloc.winSize == 32);
    ackAll(ring, pci.cmds);

    // 5. Passive bindPeer(B) MUST NOT evict active peer A on STA 10 (AWDLFix67)!
    assert(awdl.bindPeer(idB).result == PeerResult::Applied);
    assert(pci.cmds.empty() && awdl.peerReady(idA, ch149, hePhy));

    // 6. Switching STA 10 to peer B while direct TX is non-empty MUST return Pending (AWDLFix66)!
    const LinkPhy vhtPhy = makeVht80Phy(ch149);
    assert(awdl.preparePeer(idB, ch149, ch36, vhtPhy, false).result == PeerResult::Pending);
    assert(pci.cmds.empty() && awdl.peerReady(idA, ch149, hePhy));

    // Once TX drains: removes RX BAID -> STA_REMOVE(10) -> STA_CONFIG(10, peerB) -> TLC v6 (VHT80)!
    const PeerReply prepB = awdl.preparePeer(idB, ch149, ch36, vhtPhy, true);
    assert(prepB.result == PeerResult::Applied && prepB.contextReset);
    assert(awdl.peerReady(idB, ch149, vhtPhy) && !awdl.peerReady(idA, ch149, hePhy));
    assert(awdl.activeRxBaMask() == 0 && awdl.activeTxBaMask() == 0);
    assert(pci.cmds.size() == 4);
    assert(pci.cmds[0].cmd == awdl_cmd::rxBaidConfig); // REMOVE old RX BAID
    assert(pci.cmds[1].cmd == mld_cmd::staRemove);     // STA_REMOVE 10
    assert(pci.cmds[2].cmd == mld_cmd::staConfig);     // STA_CONFIG 10 for peerB
    assert(pci.cmds[3].cmd == awdl_cmd::tlcConfig);    // TLC v6 VHT80
    memcpy(&tlc, pci.cmds[3].body.data(), sizeof(tlc));
    assert(tlc.mode == tlc_mode::vht && tlc.htRates[0][0] == 0x3ffu);
    ackAll(ring, pci.cmds);

    // Disabling already-cleared RX BA on peer A MUST still return Applied per DirectPort contract!
    assert(awdl.agreement(rxBa, false) == Setting::Applied);

    // 7. Releasing inactive peer A does NOT disturb active peer B!
    assert(awdl.releasePeer(idA, true).result == PeerResult::Applied);
    assert(pci.cmds.empty() && awdl.peerReady(idB, ch149, vhtPhy));

    // Releasing active peer B while TX is busy returns Pending; once empty removes STA 10.
    assert(awdl.releasePeer(idB, false).result == PeerResult::Pending);
    assert(awdl.releasePeer(idB, true).result == PeerResult::Applied);
    assert(!awdl.hasActiveSta() && awdl.emptyPeers());
    assert(pci.cmds.size() == 1 && pci.cmds[0].cmd == mld_cmd::staRemove);
    ackAll(ring, pci.cmds);

    // 8. Leave channel deactivates then removes LINK 3 and removes PHY 2 while keeping MAC 2 resident.
    assert(awdl.leaveChannel());
    assert(!awdl.hasLink() && !awdl.usesOwnPhy() && awdl.hasIdentity());
    assert(pci.cmds.size() == 3);
    assert(pci.cmds[0].cmd == mld_cmd::linkConfig && pci.cmds[1].cmd == mld_cmd::linkConfig &&
           pci.cmds[2].cmd == mld_cmd::phyContext);
    memcpy(&lc, pci.cmds[0].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Modify) && lc.active == 0);
    memcpy(&lc, pci.cmds[1].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Remove) && lc.phyId == 0xffffffffu);
    ackAll(ring, pci.cmds);

    // 9. Same-channel home sharing (station on ch 149 80 MHz, AWDL on ch 149 80 MHz):
    //    MUST bind LINK 3 directly to Station PHY 0 (while inactive, then activate) with ZERO PHY 2 allocation!
    assert(awdl.tune(ch149, ch149));
    assert(awdl.hasLink() && !awdl.usesOwnPhy() && awdl.phyId() == 0);
    assert(pci.cmds.size() == 3 && pci.cmds[0].cmd == mld_cmd::linkConfig &&
           pci.cmds[1].cmd == mld_cmd::linkConfig && pci.cmds[2].cmd == mld_cmd::linkConfig);
    memcpy(&lc, pci.cmds[0].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Add) && lc.phyId == 0xffffffffu && lc.active == 0);
    memcpy(&lc, pci.cmds[1].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Modify) && lc.phyId == 0 && lc.active == 0);
    memcpy(&lc, pci.cmds[2].body.data(), sizeof(lc));
    assert(lc.action == uint32_t(CtxtAction::Modify) && lc.phyId == 0 && lc.active == 1 &&
           lc.linkId == awdl_id::linkId && lc.macId == awdl_id::macId);
    ackAll(ring, pci.cmds);

    // 10. Transition from shared PHY 0 (ch 149) to cross-band 2.4 GHz ch 6 creates PHY 2 (LMAC 0)!
    assert(awdl.tune(ch6, ch149));
    assert(awdl.hasLink() && awdl.usesOwnPhy() && awdl.phyId() == awdl_id::ownPhyId);
    bool sawPhy24 = false;
    for (const auto &c : pci.cmds) {
        if (c.cmd == mld_cmd::phyContext) {
            memcpy(&pc, c.body.data(), sizeof(pc));
            if (pc.action == uint32_t(CtxtAction::Add) && pc.ci.band == phy_band::ghz24 && pc.lmacId == 0)
                sawPhy24 = true;
        }
    }
    assert(sawPhy24);
    ackAll(ring, pci.cmds);

    // 11. Close removes LINK 3 -> PHY 2 -> MAC 2 cleanly (MAC REMOVE zeroes macType/filterFlags), zero DMA leaks.
    assert(awdl.close());
    assert(!awdl.hasIdentity() && !awdl.hasLink() && !awdl.usesOwnPhy() && !awdl.hasActiveSta());
    assert(!pci.cmds.empty() && pci.cmds.back().cmd == mld_cmd::macConfig);
    memcpy(&mc, pci.cmds.back().body.data(), sizeof(mc));
    assert(mc.action == uint32_t(CtxtAction::Remove) && mc.idAndColor == awdl_id::macId &&
           mc.macType == 0 && mc.filterFlags == 0);
    ackAll(ring, pci.cmds);
    ring.reset();
    assert(dma.liveCount() == 0);
}

} // namespace

int main() {
    testVirtualBssStaAndSinglePrimaryPeer();
    printf("BE200 c110 virtual BSS_STA AWDL controller simulation passed\n");
    return 0;
}

#pragma once

#include "bridge/direct.hpp"
#include "bridge/port.hpp"
#include "mld.hpp"
#include <stdint.h>

namespace wa::intel::bz {

// BE200 c110 AWDL firmware context IDs (disjoint from Station MAC 0 / PHY 0 / LINK 0 / STA 0 / TXQ 1).
namespace awdl_id {
constexpr uint32_t macId = 2;          // Virtual FW_MAC_TYPE_BSS_STA (type = 5)
constexpr uint32_t ownPhyId = 2;       // Dedicated PHY for offline or cross-channel MCC
constexpr uint32_t linkId = 3;         // AWDL link bound to MAC 2
constexpr uint32_t primaryStaId = 10;  // Single active MLD peer STA (avoids FW ENOMEM 12 deadlock)
constexpr uint32_t txQueueId = 2;      // Dedicated Gen3 TFH queue for AWDL frames
constexpr uint16_t maxMpduLen = 3839;  // Matches 4 KiB RX buffer & TLC sweet spot
} // namespace awdl_id

// Verified directly from c110.ucode TLV 48 (CMD_VERSIONS) & Linux fw/api/{rs.h,datapath.h}.
namespace awdl_cmd {
constexpr uint8_t grpDataPath = 0x05;
constexpr uint8_t tlcConfig = 0x0f;       // TLC_MNG_CONFIG_CMD, ver 6 on c110
constexpr uint8_t tlcConfigVer = 6;
constexpr uint8_t rxBaidConfig = 0x16;    // RX_BAID_ALLOCATION_CONFIG_CMD, ver 2 on c110
constexpr uint8_t rxBaidConfigVer = 2;
} // namespace awdl_cmd

namespace tlc_cw {
constexpr uint8_t mhz20 = 0;
constexpr uint8_t mhz40 = 1;
constexpr uint8_t mhz80 = 2;
constexpr uint8_t mhz160 = 3;
} // namespace tlc_cw

namespace tlc_mode {
constexpr uint8_t nonHt = 0;
constexpr uint8_t ht = 1;
constexpr uint8_t vht = 2;
constexpr uint8_t he = 3;
} // namespace tlc_mode

namespace tlc_chains {
constexpr uint8_t chainA = 1u << 0;
constexpr uint8_t chainB = 1u << 1;
constexpr uint8_t chainAb = chainA | chainB;
} // namespace tlc_chains

namespace tlc_flags {
constexpr uint16_t stbc = 1u << 0;
constexpr uint16_t ldpc = 1u << 1;
} // namespace tlc_flags

namespace rx_baid_action {
constexpr uint32_t add = 0;
constexpr uint32_t modify = 1;
constexpr uint32_t remove = 2;
} // namespace rx_baid_action

// Verified against Linux fw/api/rs.h (struct iwl_tlc_config_cmd, TLC_MNG_CONFIG_CMD_API_S_VER_6).
struct __attribute__((packed)) TlcConfigCmdV6 {
    uint32_t staMask;
    uint32_t phyId;
    uint8_t maxChWidth;
    uint8_t mode;
    uint8_t chains;
    uint8_t sgiChWidthSupp;
    uint16_t flags;
    uint16_t nonHtRates;
    uint32_t htRates[2][3];
    uint16_t maxMpduLen;
    uint16_t maxTxOp;
};
static_assert(sizeof(TlcConfigCmdV6) == 44);

// Verified against Linux fw/api/datapath.h (struct iwl_rx_baid_cfg_cmd, ver 2 on c110).
struct __attribute__((packed)) RxBaidCfgCmdV2 {
    uint32_t action;
    union {
        struct __attribute__((packed)) {
            uint32_t staIdMask;
            uint8_t tid;
            uint8_t reserved[3];
            uint16_t ssn;
            uint16_t winSize;
        } alloc;
        struct __attribute__((packed)) {
            uint32_t staIdMask;
            uint32_t tid;
        } remove;
    } u;
};
static_assert(sizeof(RxBaidCfgCmdV2) == 16);

// Manages BE200 virtual BSS_STA AWDL contexts:
// - MAC 2 (FW_MAC_TYPE_BSS_STA) with secondary AWDL MAC address
// - PHY 2 (dedicated for offline / cross-channel MCC) or shared PHY 0 (same-channel home)
// - LINK 3 (bound to MAC 2 + active PHY)
// - 8-slot logical peer table backed by single primary hardware STA 10 + TLC v6 + RX BAID v2
// Never emits DEVICE_POWER_SAVE_ENA, ch 6 AUX ROC, or a second MLD peer STA.
class AwdlController {
    struct PeerSlot {
        Flow flow{};
        MacAddress remote{};
        MacAddress network{};
        LinkPhy phy{};
        bool bound = false;
    };

    Pci &pci;
    CommandRing &cmd;

    MacAddress localMac{};
    MacAddress bssid{{0x00, 0x25, 0x00, 0xff, 0x94, 0x73}};
    ChannelSpec activeChannel{};
    uint32_t activePhyId = awdl_id::ownPhyId;
    bool macInstalled = false;
    bool ownPhyInstalled = false;
    bool linkInstalled = false;

    PeerSlot peers[Counters::peers]{};
    bool staInstalled = false;
    Flow activePeerFlow{};
    MacAddress activePeerRemote{};
    LinkPhy activePeerPhy{};
    uint8_t rxBaMask = 0;
    uint8_t txBaMask = 0;

    bool sendMac(CtxtAction action, uint16_t &seq);
    bool sendPhy(CtxtAction action, ChannelSpec ch, uint16_t &seq);
    bool sendLink(CtxtAction action, uint32_t phyId, ChannelSpec ch, uint16_t &seq);
    bool sendSta(const MacAddress &remote, const LinkPhy &phy, uint16_t &seq);
    bool sendTlc(const LinkPhy &phy, uint16_t &seq);
    bool clearStaAndBa();
    int findSlot(const PeerIdentity &p) const;

public:
    AwdlController(Pci &device, CommandRing &ring) : pci(device), cmd(ring) {}
    AwdlController(const AwdlController &) = delete;
    AwdlController &operator=(const AwdlController &) = delete;

    SettingResult setIdentity(const MacAddress &mac, bool on);
    bool tune(ChannelSpec target, ChannelSpec stationHome);
    bool leaveChannel();
    bool close();

    PeerReply bindPeer(const PeerIdentity &peer);
    PeerReply releasePeer(const PeerIdentity &peer, bool txEmpty);
    PeerReply preparePeer(const PeerIdentity &peer, ChannelSpec window, ChannelSpec stationHome,
                          const LinkPhy &phy, bool txEmpty);
    bool peerReady(const PeerIdentity &peer, ChannelSpec window, const LinkPhy &phy) const;
    Setting agreement(const Agreement &a, bool enable);

    bool hasIdentity() const { return macInstalled; }
    bool hasLink() const { return linkInstalled; }
    bool usesOwnPhy() const { return ownPhyInstalled; }
    bool hasActiveSta() const { return staInstalled; }
    bool emptyPeers() const;
    const MacAddress &identityMac() const { return localMac; }
    ChannelSpec channel() const { return activeChannel; }
    uint32_t phyId() const { return activePhyId; }
    Flow activeFlow() const { return activePeerFlow; }
    uint8_t activeTxBaMask() const { return txBaMask; }
    uint8_t activeRxBaMask() const { return rxBaMask; }
};

} // namespace wa::intel::bz

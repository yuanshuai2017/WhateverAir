#pragma once

#include "bridge/channel.hpp"
#include "bridge/port.hpp"
#include "bridge/rate.hpp"
#include "transport.hpp"
#include <stdint.h>

namespace wa::intel::bz {

// Command groups, opcodes, and wire version verified against Linux iwlmld & c110.ucode TLV 48.
namespace mld_cmd {
constexpr uint8_t grpLegacy = 0x00;
constexpr uint8_t grpLong = 0x01;
constexpr uint8_t grpSystem = 0x02;
constexpr uint8_t grpMacConf = 0x03;
constexpr uint8_t grpDataPath = 0x05;

// Firmware init / runtime configuration commands (Linux mld/fw.c).
constexpr uint8_t initCompleteNotif = 0x04;  // grpLegacy notification
constexpr uint8_t phyConfig = 0x6a;          // grpLegacy, PHY_CONFIGURATION_CMD (v3, 28 B)
constexpr uint8_t powerTable = 0x77;         // grpLegacy, POWER_TABLE_CMD (4 B, CAM mode)
constexpr uint8_t txAntConfig = 0x98;        // grpLegacy, TX_ANT_CONFIGURATION_CMD (4 B)
constexpr uint8_t btConfig = 0x9b;           // grpLegacy, BT_CONFIG (v6, 8 B)
constexpr uint8_t macPmPowerTable = 0xa9;    // grpLegacy, MAC_PM_POWER_TABLE (v3, 20 B)
constexpr uint8_t mccUpdate = 0xc8;          // grpLegacy, MCC_UPDATE_CMD (28 B)
constexpr uint8_t mccChubUpdateNotif = 0xc9; // grpLegacy notification, MCC_CHUB_UPDATE_CMD (v2, 4 B)

constexpr uint8_t socConfig = 0x01;          // grpSystem, SOC_CONFIGURATION_CMD (8 B)
constexpr uint8_t initExtendedCfg = 0x03;    // grpSystem, INIT_EXTENDED_CFG_CMD (4 B)

constexpr uint8_t phyContext = 0x08;         // grpLegacy -> wire grpLong 0x01, PHY_CONTEXT_CMD (32 B)
constexpr uint8_t txPathFlush = 0x1e;        // grpLegacy -> wire grpLong 0x01, TXPATH_FLUSH (v2, 8 B req / 132 B rsp)
constexpr uint8_t sessionProtection = 0x05;  // grpMacConf, SESSION_PROTECTION_CMD (v2, 24 B)
constexpr uint8_t macConfig = 0x08;          // grpMacConf, MAC_CONFIG_CMD (56 B)
constexpr uint8_t linkConfig = 0x09;         // grpMacConf, LINK_CONFIG_CMD (208 B)
constexpr uint8_t staConfig = 0x0a;          // grpMacConf, STA_CONFIG_CMD (112 B)
constexpr uint8_t auxSta = 0x0b;             // grpMacConf, AUX_STA_CMD (16 B)
constexpr uint8_t staRemove = 0x0c;          // grpMacConf, STA_REMOVE_CMD (4 B)
constexpr uint8_t rocCmd = 0x0e;             // grpMacConf, ROC_CMD (v6, 44 B)
constexpr uint8_t rocNotif = 0xf8;           // grpMacConf notification, ROC_NOTIF (v1, 12 B)
constexpr uint8_t sessionProtNotif = 0xfb;   // grpMacConf notification, SESSION_PROTECTION_NOTIF (v3, 16 B)

constexpr uint8_t rfhQueueConfig = 0x0d;     // grpDataPath, RFH_QUEUE_CONFIG_CMD (4 B)
constexpr uint8_t tlcConfig = 0x0f;          // grpDataPath, TLC_MNG_CONFIG_CMD (v6, 44 B)
constexpr uint8_t rxBaidConfig = 0x16;       // grpDataPath, RX_BAID_ALLOCATION_CONFIG_CMD (v2, 16 B)
constexpr uint8_t scdQueueConfig = 0x17;     // grpDataPath, SCD_QUEUE_CONFIG_CMD (36 B)
constexpr uint8_t secKey = 0x18;             // grpDataPath, SEC_KEY_CMD (80 B)

// Linux iwlmld sends version=0 in CmdHeaderWide for all commands (iwl_cmd_version == 0).
constexpr uint8_t wireVersion = 0;
} // namespace mld_cmd

namespace scd_queue_op {
constexpr uint32_t add = 0;
constexpr uint32_t remove = 1;
constexpr uint32_t modify = 2;
} // namespace scd_queue_op

namespace rx_baid_action {
constexpr uint32_t add = 0;
constexpr uint32_t modify = 1;
constexpr uint32_t remove = 2;
} // namespace rx_baid_action

constexpr uint32_t maxRxBaid = 32u; // IWL_MAX_BAID (fw/api/datapath.h:494)

namespace txq_tid {
constexpr uint8_t be = 0;
constexpr uint8_t aux = 8;   // IWL_MAX_TID_COUNT (Linux mld/sta.c:1211 for AUX_STA)
constexpr uint8_t mgmt = 15; // IWL_MGMT_TID
} // namespace txq_tid

enum class CtxtAction : uint32_t {
    Invalid = 0,
    Add = 1,
    Modify = 2,
    Remove = 3,
};

namespace mac_type {
constexpr uint32_t aux = 1;
constexpr uint32_t listener = 2;
constexpr uint32_t ibss = 4;
constexpr uint32_t bssSta = 5;
constexpr uint32_t p2pDevice = 6;
constexpr uint32_t p2pSta = 7;
constexpr uint32_t go = 8;
} // namespace mac_type

namespace mac_filter {
constexpr uint32_t acceptControlAndMgmt = 1u << 1;
constexpr uint32_t acceptGrp = 1u << 2;
constexpr uint32_t acceptBeacon = 1u << 3;
constexpr uint32_t acceptBcastProbeResp = 1u << 4;
} // namespace mac_filter

// Verified against Linux fw/api/coex.h:26-49 (BT_COEX_CMD_API_S_VER_6).
namespace bt_coex {
constexpr uint32_t modeNw = 1u;            // BT_COEX_NW
constexpr uint32_t mplutEnabled = 1u << 0; // BT_COEX_MPLUT_ENABLED
constexpr uint32_t highBandRet = 1u << 4;  // BT_COEX_HIGH_BAND_RET
} // namespace bt_coex

// Verified against Linux fw/api/nvm-reg.h:454-467 (enum iwl_mcc_source).
namespace mcc_source {
constexpr uint8_t wifi = 5u;          // MCC_SOURCE_WIFI
constexpr uint8_t getCurrent = 0x10u; // MCC_SOURCE_GET_CURRENT
} // namespace mcc_source

// Verified against Linux fw/api/nvm-reg.h:443-453 (enum iwl_mcc_update_status).
namespace mcc_status {
constexpr uint32_t newProfile = 0u;  // MCC_RESP_NEW_CHAN_PROFILE
constexpr uint32_t sameProfile = 1u; // MCC_RESP_SAME_CHAN_PROFILE
constexpr uint32_t invalid = 2u;     // MCC_RESP_INVALID
} // namespace mcc_status

// Verified against Linux fw/api/mac.h:142-149 (enum iwl_mac_data_policy).
namespace mac_data_policy {
constexpr uint16_t coexHighPriority = 1u << 5; // COEX_HIGH_PRIORITY_ENABLE
} // namespace mac_data_policy

// Verified against Linux fw/api/mac.h:427-436 (enum iwl_he_pkt_ext_constellations).
namespace he_pkt_ext {
constexpr uint8_t bpsk = 0u;
constexpr uint8_t none = 7u;
} // namespace he_pkt_ext

// Verified against Linux fw/api/mac.h:548-554 (enum iwl_he_htc_flags).
namespace he_htc_flags {
constexpr uint32_t support = 1u << 0; // IWL_HE_HTC_SUPPORT
constexpr uint32_t bsrSupp = 1u << 4; // IWL_HE_HTC_BSR_SUPP
constexpr uint32_t omiSupp = 1u << 5; // IWL_HE_HTC_OMI_SUPP
constexpr uint32_t bqrSupp = 1u << 6; // IWL_HE_HTC_BQR_SUPP
} // namespace he_htc_flags

namespace link_modify {
constexpr uint32_t active = 1u << 0;
constexpr uint32_t ratesInfo = 1u << 1;
constexpr uint32_t protectFlags = 1u << 2;
constexpr uint32_t qosParams = 1u << 3;
constexpr uint32_t beaconTiming = 1u << 4;
constexpr uint32_t heParams = 1u << 5;
constexpr uint32_t bssColorDisable = 1u << 6;
} // namespace link_modify

namespace qos_flags {
constexpr uint32_t updateEdca = 1u << 0; // MAC_QOS_FLG_UPDATE_EDCA
constexpr uint32_t tgn = 1u << 1;        // MAC_QOS_FLG_TGN (11n/11ac/11ax QoS)
} // namespace qos_flags

namespace link_flags {
constexpr uint32_t bssColorDis = 1u << 0; // LINK_FLG_BSS_COLOR_DIS
} // namespace link_flags

namespace roc_activity {
constexpr uint32_t hotspot = 0;  // ROC_ACTIVITY_HOTSPOT (used for BSS_STA ROC in Linux mld/roc.c)
constexpr uint32_t p2pDisc = 1;
constexpr uint32_t p2pTxRx = 2;
constexpr uint32_t p2pNeg = 3;
} // namespace roc_activity

constexpr uint32_t auxRocMaxDelayTu = 195u; // MSEC_TO_TU(200) per Linux mld/roc.c:18

namespace session_prot_conf {
constexpr uint32_t assoc = 0; // SESSION_PROTECT_CONF_ASSOC
} // namespace session_prot_conf

namespace sta_type {
constexpr uint32_t link = 0;
constexpr uint32_t generalPurpose = 1;
constexpr uint32_t multicast = 2;
} // namespace sta_type

namespace sec_key_flags {
constexpr uint32_t cipherCcmp = 0x02u;
constexpr uint32_t noTx = 0x08u;       // IWL_SEC_KEY_FLAG_NO_TX (STA GTK is RX-only)
constexpr uint32_t mcastKey = 0x40u;
} // namespace sec_key_flags

namespace phy_band {
constexpr uint8_t ghz5 = 0;
constexpr uint8_t ghz24 = 1;
constexpr uint8_t ghz6 = 2;
} // namespace phy_band

namespace phy_width {
constexpr uint8_t mhz20 = 0;
constexpr uint8_t mhz40 = 1;
constexpr uint8_t mhz80 = 2;
constexpr uint8_t mhz160 = 3;
} // namespace phy_width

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

// Packed wire structs matching upstream Linux fw/api/{phy-ctxt.h,mac-cfg.h,mac.h,datapath.h}.
struct __attribute__((packed)) FwChannelInfo {
    uint32_t channel;
    uint8_t band;
    uint8_t width;
    uint8_t ctrlPos;
    uint8_t reserved;
};
static_assert(sizeof(FwChannelInfo) == 8);

struct __attribute__((packed)) PhyContextCmd {
    uint32_t idAndColor;
    uint32_t action;
    FwChannelInfo ci;
    uint32_t lmacId;
    uint8_t sbbBandwidth;
    uint8_t sbbCtrlChannelLoc;
    uint16_t punctureMask;
    uint32_t dspCfgFlags;
    uint8_t secondaryCtrlChnlLoc;
    uint8_t reserved[3];
};
static_assert(sizeof(PhyContextCmd) == 32);

struct __attribute__((packed)) MacWifiGenSupport {
    uint8_t heSupport;
    uint8_t heApSupport;
    uint8_t ehtSupport;
    uint8_t uhrSupport;
    uint32_t reserved;
};
static_assert(sizeof(MacWifiGenSupport) == 8);

struct __attribute__((packed)) MacClientData {
    uint8_t isAssoc;
    uint8_t esrTransitionTimeout;
    uint16_t mediumSyncDelay;
    uint16_t assocId;
    uint16_t reserved1;
    uint16_t dataPolicy;
    uint16_t reserved2;
    uint32_t ctwin;
};
static_assert(sizeof(MacClientData) == 16);

struct __attribute__((packed)) MacNanData {
    struct __attribute__((packed)) {
        uint8_t addr[6];
        uint16_t reserved;
    } ndiAddrs[2];
    uint32_t ndiAddrsCount;
};
static_assert(sizeof(MacNanData) == 20);

struct __attribute__((packed)) MacConfigCmd {
    uint32_t idAndColor;
    uint32_t action;
    uint32_t macType;
    uint8_t localMldAddr[6];
    uint16_t reservedForLocalMldAddr;
    uint32_t filterFlags;
    MacWifiGenSupport wifiGen;
    uint32_t nicNotAckEnabled;
    union {
        MacClientData client;
        uint32_t p2pIsDiscExtended;
        MacNanData nan;
    };
};
static_assert(sizeof(MacConfigCmd) == 56);

struct __attribute__((packed)) AcQos {
    uint16_t cwMin;
    uint16_t cwMax;
    uint8_t aifsn;
    uint8_t fifosMask;
    uint16_t edcaTxop;
};
static_assert(sizeof(AcQos) == 8);

struct __attribute__((packed)) HeBackoffConf {
    uint16_t cwMin;
    uint16_t cwMax;
    uint16_t aifsn;
    uint16_t muTime;
};
static_assert(sizeof(HeBackoffConf) == 8);

struct __attribute__((packed)) NpcaParams {
    uint16_t disSubchBmap;
    uint8_t switchDelay;
    uint8_t switchBackDelay;
    uint8_t initialQsrc;
    uint8_t minDurThreshold;
    uint8_t flags;
    uint8_t reserved;
};
static_assert(sizeof(NpcaParams) == 8);

struct __attribute__((packed)) LinkConfigCmd {
    uint32_t action;
    uint32_t linkId;
    uint32_t macId;
    uint32_t phyId;
    uint8_t localLinkAddr[6];
    uint16_t reservedForLocalLinkAddr;
    uint32_t modifyMask;
    uint32_t active;
    uint8_t blockTx;
    uint8_t modifyBandwidth;
    uint8_t reserved1[2];
    uint32_t cckRates;
    uint32_t ofdmRates;
    uint32_t cckShortPreamble;
    uint32_t shortSlot;
    uint32_t protectionFlags;
    uint32_t qosFlags;
    AcQos ac[5];
    uint8_t htcTrigBasedPktExt;
    uint8_t randAllocEcwmin;
    uint8_t randAllocEcwmax;
    uint8_t ndpFdbkBuffThExp;
    HeBackoffConf trigBasedTxf[4];
    uint32_t bi;
    uint32_t dtimInterval;
    uint16_t punctureMask;
    uint16_t frameTimeRtsTh;
    uint32_t flags;
    uint8_t reserved4[3];
    uint8_t maxBssidIndicator;
    uint8_t refBssidAddr[6];
    uint16_t reservedForRefBssidAddr;
    uint8_t bssidIndex;
    uint8_t bssColor;
    uint8_t specLinkId;
    uint8_t ulMuDataDisable;
    uint8_t ibssBssidAddr[6];
    uint16_t reservedForIbssBssidAddr;
    NpcaParams npcaParams;
    AcQos prioEdcaParams;
    uint32_t reserved3[4];
};
static_assert(sizeof(LinkConfigCmd) == 208);

struct __attribute__((packed)) HePktExtV2 {
    uint8_t qamTh[2][5][2];
};
static_assert(sizeof(HePktExtV2) == 20);

struct __attribute__((packed)) StaCfgCmd {
    uint32_t staId;
    uint32_t linkMask;
    uint8_t peerMldAddress[6];
    uint16_t reservedForPeerMldAddress;
    uint8_t peerLinkAddress[6];
    uint16_t reservedForPeerLinkAddress;
    uint32_t stationType;
    uint32_t assocId;
    uint32_t beamformFlags;
    uint32_t mfp;
    uint32_t mimo;
    uint32_t mimoProtection;
    uint32_t ackEnabled;
    uint8_t cipDefer;
    uint8_t eppRobust;
    uint16_t reserved1;
    uint32_t txAmpduSpacing;
    uint32_t txAmpduMaxSize;
    uint32_t spLength;
    uint32_t uapsdAcs;
    HePktExtV2 pktExt;
    uint32_t htcFlags;
    uint8_t useLdpcX2Cw;
    uint8_t useIcf;
    uint8_t dpsPadTime;
    uint8_t dpsTransDelay;
    uint8_t dpsEnabled;
    uint8_t micPrepPadDelay;
    uint8_t micComputePadDelay;
    uint8_t nmiStaId;
    uint8_t ndiLocalAddr[6];
    uint8_t reserved[2];
};
static_assert(sizeof(StaCfgCmd) == 112);

struct __attribute__((packed)) RemoveStaCmd {
    uint32_t staId;
};
static_assert(sizeof(RemoveStaCmd) == 4);

struct __attribute__((packed)) AuxStaCmd {
    uint32_t staId;
    uint32_t lmacId;
    uint8_t macAddr[6];
    uint16_t reserved;
};
static_assert(sizeof(AuxStaCmd) == 16);

// Verified against Linux fw/api/time-event.h (ROC_CMD_API_S_VER_6, ROC_NOTIF_API_S_VER_1).
struct __attribute__((packed)) RocCmdV6 {
    uint32_t action;
    uint32_t activity;
    uint32_t staId;
    FwChannelInfo channelInfo;
    uint8_t nodeAddr[6];
    uint16_t reserved1;
    uint32_t maxDelay;
    uint32_t duration;
    uint32_t interval;
    uint8_t repetitions;
    uint8_t reserved2[3];
};
static_assert(sizeof(RocCmdV6) == 44);

struct __attribute__((packed)) RocNotif {
    uint32_t success;
    uint32_t started;
    uint32_t activity;
};
static_assert(sizeof(RocNotif) == 12);

// Verified against Linux fw/api/time-event.h (SESSION_PROTECTION_CMD v2, NOTIF v3).
struct __attribute__((packed)) SessionProtCmd {
    uint32_t idAndColor;
    uint32_t action;
    uint32_t confId;
    uint32_t durationTu;
    uint32_t repetitionCount;
    uint32_t interval;
};
static_assert(sizeof(SessionProtCmd) == 24);

struct __attribute__((packed)) SessionProtNotif {
    uint32_t macLinkId;
    uint32_t status;
    uint32_t start;
    uint32_t confId;
};
static_assert(sizeof(SessionProtNotif) == 16);

// Verified against Linux fw/api/tx.h (TX_PATH_FLUSH_CMD_API_S_VER_2 / RSP_API_S_VER_1).
struct __attribute__((packed)) TxPathFlushCmd {
    uint32_t staId;
    uint16_t tidMask;
    uint16_t reserved;
};
static_assert(sizeof(TxPathFlushCmd) == 8);

struct __attribute__((packed)) FlushQueueInfo {
    uint16_t tid;
    uint16_t queueNum;
    uint16_t readBeforeFlush;
    uint16_t readAfterFlush;
};
static_assert(sizeof(FlushQueueInfo) == 8);

struct __attribute__((packed)) TxPathFlushRsp {
    uint16_t staId;
    uint16_t numFlushedQueues;
    FlushQueueInfo queues[16];
};
static_assert(sizeof(TxPathFlushRsp) == 132);

struct __attribute__((packed)) InitExtendedCfgCmd {
    uint32_t initFlags;
};
static_assert(sizeof(InitExtendedCfgCmd) == 4);

struct __attribute__((packed)) PhyCfgCmdV3 {
    uint32_t phyCfg;
    uint32_t flowTrigger;
    uint32_t eventTrigger;
    uint32_t filterCfgChains[4];
};
static_assert(sizeof(PhyCfgCmdV3) == 28);

struct __attribute__((packed)) MccUpdateCmd {
    uint16_t mcc;
    uint8_t sourceId;
    uint8_t reserved;
    uint32_t key;
    uint8_t reserved2[20];
};
static_assert(sizeof(MccUpdateCmd) == 28);

// Verified against Linux fw/api/nvm-reg.h:395-408 (LAR_UPDATE_MCC_CMD_RESP_S_VER_8).
struct __attribute__((packed)) MccUpdateRespV8Header {
    uint32_t status;
    uint16_t mcc;
    uint8_t padding[2];
    uint32_t cap;
    uint16_t time;
    uint16_t geoInfo;
    uint8_t sourceId;
    uint8_t reserved[3];
    uint32_t nChannels;
};
static_assert(sizeof(MccUpdateRespV8Header) == 24);

// Verified against Linux fw/api/nvm-reg.h:435-441 (LAR_MCC_NOTIFY_S_VER_2).
struct __attribute__((packed)) MccChubNotif {
    uint16_t mcc;
    uint8_t sourceId;
    uint8_t reserved;
};
static_assert(sizeof(MccChubNotif) == 4);

struct __attribute__((packed)) TxAntCfgCmd {
    uint32_t valid;
};
static_assert(sizeof(TxAntCfgCmd) == 4);

// Verified against Linux fw/api/coex.h:47-50 (BT_COEX_CMD_API_S_VER_6).
struct __attribute__((packed)) BtCoexCmd {
    uint32_t mode;
    uint32_t enabledModules;
};
static_assert(sizeof(BtCoexCmd) == 8);

struct __attribute__((packed)) SocConfigCmd {
    uint32_t flags;
    uint32_t latency;
};
static_assert(sizeof(SocConfigCmd) == 8);

struct __attribute__((packed)) RfhQueueConfigCmd {
    uint8_t numQueues;
    uint8_t rxQueueNoRssMode;
    uint8_t enSplitRb;
    uint8_t reserved;
};
static_assert(sizeof(RfhQueueConfigCmd) == 4);

struct __attribute__((packed)) DevicePowerCmd {
    uint16_t flags;
    uint16_t reserved;
};
static_assert(sizeof(DevicePowerCmd) == 4);

// Verified against Linux fw/api/power.h:269-282 (CLIENT_PM_POWER_TABLE_S_VER_3).
struct __attribute__((packed)) MacPowerCmd {
    uint32_t idAndColor;
    uint16_t flags;
    uint16_t keepAliveSeconds;
    uint32_t rxDataTimeout;
    uint32_t txDataTimeout;
    uint8_t lprxRssiThreshold;
    uint8_t skipDtimPeriods;
    uint8_t qndpTid;
    uint8_t uapsdAcFlags;
};
static_assert(sizeof(MacPowerCmd) == 20);

struct __attribute__((packed)) ScdQueueCfgCmd {
    uint32_t operation;
    union {
        struct __attribute__((packed)) {
            uint32_t staMask;
            uint8_t tid;
            uint8_t reserved[3];
            uint32_t flags;
            uint32_t cbSize;
            uint64_t bcDramAddr;
            uint64_t tfdqDramAddr;
        } add;
        struct __attribute__((packed)) {
            uint32_t staMask;
            uint32_t tid;
        } remove;
    } u;
};
static_assert(sizeof(ScdQueueCfgCmd) == 36);

struct __attribute__((packed)) TxQueueCfgRsp {
    uint16_t queueNumber;
    uint16_t flags;
    uint16_t writePointer;
    uint16_t reserved;
};
static_assert(sizeof(TxQueueCfgRsp) == 8);

// Verified against Linux fw/api/datapath.h (struct iwl_rx_baid_cfg_cmd v2 & iwl_rx_baid_cfg_resp).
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

struct __attribute__((packed)) RxBaidCfgRsp {
    uint32_t baid;
};
static_assert(sizeof(RxBaidCfgRsp) == 4);

struct __attribute__((packed)) SecKeyCmd {
    uint32_t action;
    union {
        struct __attribute__((packed)) {
            uint32_t staMask;
            uint32_t keyId;
            uint32_t keyFlags;
            uint8_t key[32];
            uint8_t tkipMicRxKey[8];
            uint8_t tkipMicTxKey[8];
            uint64_t rxSeq;
            uint64_t txSeq;
        } add;
        struct __attribute__((packed)) {
            uint32_t staMask;
            uint32_t keyId;
            uint32_t keyFlags;
        } remove;
    } u;
};
static_assert(sizeof(SecKeyCmd) == 80);

// Convert WhateverAir ChannelSpec to Intel MLD FwChannelInfo (band, width, ctrl_pos).
bool encodeChannelInfo(ChannelSpec spec, FwChannelInfo &out);

// Populate TLC_MNG_CONFIG_CMD v6 for a station/peer LinkPhy on the given STA mask and PHY ID.
bool buildTlcConfig(uint32_t staMask, uint32_t phyId, ChannelSpec fallbackCh, const LinkPhy &phy,
                    uint16_t maxMpduLen, TlcConfigCmdV6 &out, bool authorized = true);

// Manages BE200 MLD station control contexts (persistent MAC 0, PHY 0, LINK 0, AP STA 0, CCMP keys).
class MldController {
    Pci &pci;
    CommandRing &cmd;

    MacAddress localMac{};
    MacAddress apBssid{};
    ChannelSpec activeChannel{};
    LinkPhy activePhy{};
    uint16_t assocId = 0;
    uint16_t beaconInterval = 100;
    uint16_t basicRates = 0;
    uint16_t lastSeq = 0;
    uint8_t dtimPeriod = 1;
    bool shortSlot = true;
    bool shortPreamble = false;
    bool wmmActive = false;
    bool secureAp = false;
    bool authorized = false;
    bool staMfp = false;
    bool linkTgn = false;
    bool sessionProtActive = false;
    bool macInstalled = false;
    bool phyInstalled = false;
    bool linkInstalled = false;
    bool linkActive = false;
    bool staInstalled = false;
    bool associated = false;
    bool ptkInstalled = false;
    uint8_t gtkMask = 0;

    bool sendMac(CtxtAction action, bool isAssoc, bool isAuth, uint16_t aid, bool heEnabled, uint16_t &seq);
    bool sendPhy(CtxtAction action, ChannelSpec ch, uint16_t &seq);
    bool sendLink(CtxtAction action, bool active, uint32_t modifyMask, const Wmm *wmm,
                  const LinkPhy *phy, uint16_t &seq);
    bool sendSta(const MacAddress &bssid, uint16_t aid, const LinkPhy &phy, bool mfp, bool wmm, uint16_t &seq);
    bool sendTlc(const LinkPhy &phy, bool isAuth, uint16_t &seq);
    bool sendSessionProt(CtxtAction action, uint32_t durationTu, uint16_t &seq);

public:
    MldController(Pci &device, CommandRing &ring) : pci(device), cmd(ring) {}
    MldController(const MldController &) = delete;
    MldController &operator=(const MldController &) = delete;

    // Install persistent STA MAC 0 once at boot (kept alive across roams per Linux iwlmld).
    bool openStationMac(const MacAddress &mac, uint16_t &outSeq);
    // Install persistent default inactive LINK 0 (phy_id=0xffffffff, Linux mld/mac80211.c:707).
    bool openDefaultLink(uint16_t &outSeq);
    // Send MAC_PM_POWER_TABLE v3 for MAC 0 (Linux mld/mac80211.c:722,1456).
    bool sendMacPower(uint16_t &outSeq);
    // Remove idle default LINK 0 before removing MAC 0 (disconnected only).
    bool removeDefaultLink(uint16_t &outSeq);
    // Remove idle STA MAC 0 (disconnected only, after removing default LINK 0).
    bool removeStationMac(uint16_t &outSeq);
    // Rotate MAC 0 (only when disconnected, e.g. Private Wi-Fi Address change).
    bool changeStationMac(const MacAddress &next, uint16_t &removeSeq, uint16_t &addSeq);
    // Prepare PHY 0 + bind/activate existing LINK 0 + AP STA 0 + initial TLC + session protection.
    bool prepare(const Profile &ap, ChannelSpec target);
    // Upgrade LINK 0 / PHY 0 / MAC 0 / STA 0 / TLC / MAC power and cancel session protection after assoc.
    bool bind(uint16_t aid, const Wmm &wmm, const LinkPhy &phy);
    // Update active LINK 0 EDCA/WMM contention parameters after beacon WMM changes.
    bool updateContention(const Wmm &wmm);
    // Install pairwise (group=false, slot=0) or group (group=true, slot=0..3) CCMP-128 key.
    bool installKey(bool group, uint8_t slot, const uint8_t *key16);
    // Process firmware SESSION_PROTECTION_NOTIF (0x03/0xfb).
    void onSessionProtNotif(const SessionProtNotif &notif);
    // Disassociate MAC 0 (cancel session protection, remove keys, MAC_CONFIG is_assoc=0)
    // BEFORE flushing/removing TXQs and STA 0 (Linux IEEE80211_VIF_REMOVE_AP_AFTER_DISASSOC).
    bool disassociate(bool *submitted = nullptr);
    // Disconnect from AP: ensure disassociated, tear down STA 0, LINK 0, PHY 0, re-add default LINK 0.
    bool clear(bool *submitted = nullptr);
    // Shutdown: disconnect if needed, remove default LINK 0, then remove MAC 0.
    bool closeStationMac(bool *submitted = nullptr);

    bool hasMac() const { return macInstalled; }
    bool hasLink() const { return linkInstalled; }
    bool hasActiveConnection() const { return phyInstalled || linkActive || staInstalled; }
    bool hasSta() const { return staInstalled; }
    bool isAssociated() const { return associated; }
    bool hasSessionProtection() const { return sessionProtActive; }
    uint16_t lastCommandSeq() const { return lastSeq; }
    const MacAddress &stationMac() const { return localMac; }
    const MacAddress &apAddress() const { return apBssid; }
    ChannelSpec channel() const { return activeChannel; }
};

} // namespace wa::intel::bz

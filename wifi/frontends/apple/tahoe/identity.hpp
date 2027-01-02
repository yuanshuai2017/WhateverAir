#pragma once
#include "bridge/description.hpp"

namespace wa::tahoe {
// WCL queries capabilities during publication before device takeover or connection.
inline bool canPublish(const RadioDescription &d) {
    return d.valid() && !(d.enabled.bands & ~(RadioDescription::Ghz2|RadioDescription::Ghz5)) &&
           (d.enabled.widthMHz==20 || d.enabled.widthMHz==40 || d.enabled.widthMHz==80) &&
           d.enabled.streams>=1 && d.enabled.streams<=2;
}

template<class Message>
inline void capabilityMessage(Message &out,const RadioDescription &d) {
    static_assert(sizeof(out.capabilities)==21);
    __builtin_memset(&out,0,sizeof out);
    out.version=APPLE80211_VERSION;
    out.capabilities[5]=0x40;
    // On 25G332 airportd creates WiFiLocaleManagerUser on capability 47 and switches domains via SET 51.
    out.capabilities[APPLE80211_CAP_HOST_LOCALE/8]|=1u<<(APPLE80211_CAP_HOST_LOCALE%8);
#ifdef WA_AWDL
    out.capabilities[4]|=1; // Local wifip2pd checks raw GET 12 bit 32 before requesting role 6.
#endif
    constexpr uint8_t both=RadioDescription::Ghz2|RadioDescription::Ghz5;
    if ((d.enabled.bands&both)==both) out.capabilities[3]|=0x20; // isDualBand does not imply simultaneous radios.
    if (d.enabled.ccmp128) out.capabilities[0]|=1u<<APPLE80211_CAP_AES_CCM;
    if (d.enabled.wpa2Personal) {
        // 25G332 IO80211 Apple80211Associate2 checks capabilities[0] bit 1 (TKIP) before building
        // an RSN IE with Group Cipher TKIP for mixed-mode WPA2-PSK (Pairwise CCMP + Group TKIP).
        // Pairwise TKIP-only and WPA1-only remain rejected by associate.rs and unset CAP_WPA.
        out.capabilities[0]|=0x02;
        out.capabilities[1]|=1u<<(APPLE80211_CAP_WPA2-8);
    }
    if (d.controls.limitedWindow) out.capabilities[14]|=8;
    if (d.enabled.he) out.capabilities[17]=0x80; // 25G332 WCLDeviceConfiguration::isHeSupported (bit 143).
}
}

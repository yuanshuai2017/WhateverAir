#pragma once

#include "bridge/description.hpp"

namespace wa::intel::be200 {

// Intel Wi-Fi 7 BE200 (gl-c0-fm-c0-c110) 2.4/5 GHz 2x2 HT/VHT80/HE80 capability baseline.
// 6 GHz / EHT / WPA3 will activate once shared protocol layers enable them.
inline constexpr LocalPhy stationPhy{
    0x338001b0,
    {0x002c, 0x01ad},
    {0x016f, 0x01ef},
    1,
    3,
    {0x01, 0x08, 0, 0x1a, 0, 0},
    {0x66, 0x70, 0x0e, 0x12, 0, 0, 0x20, 0x06, 0x42, 0xbd, 0},
    0,
    0xfffa,
    0xfffa,
    0xfffa,
    0xfffa,
};

inline RadioDescription description(BlockAckPolicy owners = {}, BlockAckPolicy directOwners = {}) {
    constexpr uint8_t bands = RadioDescription::Ghz2 | RadioDescription::Ghz5;
    LinkControls controls{31, false, false};
    controls.probeBytes = 512;
    controls.privateProbes = true;
    return {
        {"Intel", "BE200", "gl-c0-fm-c0-c110"},
        {bands, 2, true},
        {bands, 80, 2, true, true, true},
        controls,
        stationPhy,
        owners,
        directOwners,
    };
}

} // namespace wa::intel::be200

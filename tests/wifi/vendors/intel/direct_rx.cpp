// Replay public iOS AWDL data captures through BE200 RX_MPDU v3 decoder (unpadded & 2-byte padded)
// verifying exact frame recovery plus CRC, overrun, and replay rejection.
#include "vendors/intel/bz/datapath.hpp"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <vector>

using namespace wa;
using namespace wa::intel::bz;

int main() {
    std::vector<uint8_t> input;
    uint8_t chunk[4096];
    for (;;) {
        const size_t got = fread(chunk, 1, sizeof(chunk), stdin);
        if (!got) break;
        input.insert(input.end(), chunk, chunk + got);
    }

    size_t pos = 0;
    unsigned total = 0;
    Gp2RxClock clock{};
    uint64_t nowUs = 1000000;

    while (pos < input.size()) {
        assert(pos + 2 <= input.size());
        const uint16_t frameLen = uint16_t(input[pos]) | uint16_t(uint16_t(input[pos + 1]) << 8);
        pos += 2;
        assert(frameLen >= 24 && pos + frameLen <= input.size());
        const uint8_t *frame = input.data() + pos;
        pos += frameLen;

        for (unsigned padded = 0; padded < 2; ++padded) {
            const unsigned padBytes = padded ? 2u : 0u;
            std::vector<uint8_t> buf(sizeof(RxMpduDescV3) + padBytes + frameLen, 0);
            RxMpduDescV3 desc{};
            desc.mpduLen = frameLen;
            desc.macFlags2 = padded ? rx_status::mflg2Pad : 0u;
            desc.status = rx_status::crcOk | rx_status::overrunOk | rx_status::secNone;
            desc.channel = 149;
            desc.energyA = 48;
            desc.energyB = 50;
            desc.rateNFlags = rate_v2::modHe | (2u << rate_v2::chanWidthPos) | rate_v2::nssMskV2;
            desc.gp2OnAirRise = uint32_t(nowUs);
            memcpy(buf.data(), &desc, sizeof(desc));
            memcpy(buf.data() + sizeof(desc) + padBytes, frame, frameLen);

            DecodedRxMpdu decoded{};
            assert(decodeRxMpdu(buf.data(), uint32_t(buf.size()), nowUs, clock, decoded));
            assert(decoded.channel == 149 && decoded.band == 5);
            assert(decoded.signalDbm == -48 && !decoded.ccmpDecrypted && !decoded.cipherRejected);
            assert(decoded.frameLen == frameLen);
            assert(memcmp(decoded.frame, frame, frameLen) == 0);

            // Reject frames with bad CRC or RX overrun.
            RxMpduDescV3 bad = desc;
            bad.status &= ~rx_status::crcOk;
            memcpy(buf.data(), &bad, sizeof(bad));
            assert(!decodeRxMpdu(buf.data(), uint32_t(buf.size()), nowUs, clock, decoded));

            bad = desc;
            bad.status &= ~rx_status::overrunOk;
            memcpy(buf.data(), &bad, sizeof(bad));
            assert(!decodeRxMpdu(buf.data(), uint32_t(buf.size()), nowUs, clock, decoded));

            // Flag CCMP replay error cleanly via cipherRejected.
            bad = desc;
            bad.status = rx_status::crcOk | rx_status::overrunOk | rx_status::secCcm |
                         rx_status::decrypted | rx_status::replayError;
            memcpy(buf.data(), &bad, sizeof(bad));
            assert(decodeRxMpdu(buf.data(), uint32_t(buf.size()), nowUs, clock, decoded));
            assert(decoded.cipherRejected);

            nowUs += 1000;
            ++total;
        }
    }

    assert(total > 0);
    printf("BE200 direct RX passed %u public AWDL frame and RX_MPDU v3 descriptor combinations\n", total);
    return 0;
}

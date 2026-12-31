#pragma once

#include "bt/common/hci.hpp"
#include <stdint.h>
#include <stddef.h>

// Intel BE200 (8087:0036, Blazar/GalePeak) USB Bluetooth 2-stage TLV/IML/SFI/DDC loader.
// Verified against pinned Linux drivers/bluetooth/{btintel.c,btintel.h,btusb_main.c}.
namespace bt::intel {

inline uint16_t le16(const uint8_t *p) {
    return uint16_t(p[0]) | uint16_t(uint16_t(p[1]) << 8);
}

inline uint32_t le32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

constexpr size_t rsaHeaderLen = 644;
constexpr size_t ecdsaHeaderLen = 320;
constexpr size_t sfiPayloadOffset = rsaHeaderLen + ecdsaHeaderLen; // 964 B
constexpr uint32_t cssVerRsa = 0x00010000u;
constexpr uint32_t cssVerEcdsa = 0x00020000u;

constexpr uint16_t opIntelReset = 0xfc01;
constexpr uint16_t opReadVersion = 0xfc05;
constexpr uint16_t opSecureSend = 0xfc09;
constexpr uint16_t opSetDsbr = 0xfc0a;
constexpr uint16_t opWriteBootParams = 0xfc0e;
constexpr uint16_t opSetEventMask = 0xfc52;
constexpr uint16_t opWriteDdc = 0xfc8b;

constexpr uint8_t imgBootloader = 0x01;
constexpr uint8_t imgIml = 0x02;
constexpr uint8_t imgOperational = 0x03;

struct SfiMeta {
    uint32_t bootAddr = 0;
    uint8_t buildNum = 0;
    uint8_t buildWw = 0;
    uint8_t buildYy = 0;
    bool hasBootParams = false;
};

struct SfiImage {
    const uint8_t *bytes = nullptr;
    size_t size = 0;

    bool parse(SfiMeta &meta) const {
        meta = {};
        if (!bytes || size <= sfiPayloadOffset) return false;
        // RSA-2048 CSS header at 0 (644 B) followed by ECDSA CSS header at 644 (320 B).
        if (bytes[0] != 0x06 || le32(bytes + 4) * 4u != rsaHeaderLen ||
            le32(bytes + 8) != cssVerRsa) {
            return false;
        }
        if (bytes[rsaHeaderLen] != 0x06 || le32(bytes + rsaHeaderLen + 4) * 4u != ecdsaHeaderLen ||
            le32(bytes + rsaHeaderLen + 8) != cssVerEcdsa) {
            return false;
        }
        size_t pos = sfiPayloadOffset;
        size_t frag = 0;
        while (pos < size) {
            if (size - pos < 3) return false;
            const uint16_t op = le16(bytes + pos);
            const uint8_t plen = bytes[pos + 2];
            const size_t cmdLen = 3u + plen;
            if (cmdLen > size - pos) return false;
            if (op == opWriteBootParams) {
                if (plen < 7) return false;
                meta.bootAddr = le32(bytes + pos + 3);
                meta.buildNum = bytes[pos + 7];
                meta.buildWw = bytes[pos + 8];
                meta.buildYy = bytes[pos + 9];
                meta.hasBootParams = true;
            }
            pos += cmdLen;
            frag += cmdLen;
            if ((frag & 3u) == 0u) frag = 0;
        }
        return pos == size && frag == 0 && meta.hasBootParams;
    }
};

struct DdcImage {
    const uint8_t *bytes = nullptr;
    size_t size = 0;

    bool valid() const {
        if (!size) return true;
        if (!bytes) return false;
        size_t pos = 0;
        while (pos < size) {
            const uint8_t len = bytes[pos];
            if (len < 3 || size - pos < 1u + len) return false;
            pos += 1u + len;
        }
        return pos == size;
    }
};

struct Bundle {
    SfiImage iml{};
    SfiImage operational{};
    DdcImage ddc{};
};

struct VersionTlv {
    uint32_t cnviTop = 0;
    uint32_t cnvrTop = 0;
    uint32_t cnviBt = 0;
    uint8_t imgType = 0;
    uint8_t sbeType = 0;
    uint8_t minFwBuildNn = 0;
    uint8_t minFwBuildCw = 0;
    uint8_t minFwBuildYy = 0;
    uint8_t fwIdLen = 0;
    char fwId[32]{};

    uint8_t hwVariant() const { return uint8_t((cnviBt >> 16) & 0x3fu); }
    uint8_t cnviStep() const { return uint8_t((cnviTop >> 16) & 0x0fu); }
};

template<class USB>
struct IntelBe200 {
    USB &usb;
    Report &r;
    Bundle bundle;

    bool waitCmdComplete(uint16_t opcode, uint8_t *out, unsigned &outLen, unsigned timeoutMs) {
        const uint64_t until = usb.ms() + timeoutMs;
        uint8_t ev[257];
        for (;;) {
            if (!usb.live() || usb.ms() >= until || !usb.submit()) return false;
            unsigned n = 0;
            if (!usb.wait(ev, n, until)) {
                usb.cancel();
                return false;
            }
            if (n < 2 || n != ev[1] + 2u) return false;
            if (ev[0] != 0x0e) continue;
            if (n < 6 || le16(ev + 3) != opcode || ev[5] != 0) return false;
            outLen = n - 6u;
            if (out && outLen) {
                for (unsigned i = 0; i < outLen; ++i) out[i] = ev[6 + i];
            }
            return true;
        }
    }

    bool hciControl(uint16_t opcode, const uint8_t *params, uint8_t plen,
                    uint8_t *out = nullptr, unsigned *outLen = nullptr, unsigned timeoutMs = 2000) {
        r.lastCommand = opcode;
        uint8_t cmd[258];
        cmd[0] = uint8_t(opcode & 0xffu);
        cmd[1] = uint8_t(opcode >> 8);
        cmd[2] = plen;
        for (unsigned i = 0; i < plen; ++i) cmd[3 + i] = params[i];
        if (!usb.live() || !usb.command(cmd, uint16_t(3u + plen), timeoutMs)) return false;
        unsigned got = 0;
        if (!waitCmdComplete(opcode, out, got, timeoutMs)) return false;
        if (outLen) *outLen = got;
        return true;
    }

    bool readVersionTlv(VersionTlv &v) {
        v = {};
        const uint8_t param[1] = {0xff};
        uint8_t body[255];
        unsigned len = 0;
        if (!hciControl(opReadVersion, param, 1, body, &len, 2000)) return false;

        unsigned pos = 0;
        while (pos < len) {
            if (len - pos < 2) return false;
            const uint8_t t = body[pos];
            const uint8_t l = body[pos + 1];
            if (len - pos < 2u + l) return false;
            const uint8_t *val = body + pos + 2;
            switch (t) {
                case 0x10: if (l < 4) return false; v.cnviTop = le32(val); break;
                case 0x11: if (l < 4) return false; v.cnvrTop = le32(val); break;
                case 0x12: if (l < 4) return false; v.cnviBt = le32(val); break;
                case 0x1c: if (l < 1) return false; v.imgType = val[0]; break;
                case 0x1d:
                    if (l < 2) return false;
                    v.minFwBuildCw = val[0];
                    v.minFwBuildYy = val[1];
                    break;
                case 0x1f:
                    if (l < 4) return false;
                    v.minFwBuildNn = val[0];
                    break;
                case 0x2d:
                    if (l < 3) return false;
                    v.minFwBuildNn = val[0];
                    v.minFwBuildCw = val[1];
                    v.minFwBuildYy = val[2];
                    break;
                case 0x2f: if (l < 1) return false; v.sbeType = val[0]; break;
                case 0x50: {
                    const uint8_t copy = l < sizeof(v.fwId) ? l : uint8_t(sizeof(v.fwId));
                    for (uint8_t i = 0; i < copy; ++i) v.fwId[i] = char(val[i]);
                    v.fwIdLen = copy;
                    break;
                }
                default: break;
            }
            pos += 2u + l;
        }
        r.chip = v.cnviTop & 0xffffu;
        r.revision = v.cnvrTop & 0xffffu;
        return v.imgType == imgBootloader || v.imgType == imgIml || v.imgType == imgOperational;
    }

    // Verified against Linux btusb_main.c: in Bootloader/IML mode 0xFC09 MUST be sent over Bulk OUT,
    // and its 0x0E Command Complete (and 0xFF/0x06 Secure Send Result) return over Bulk IN.
    bool secureSend(uint8_t fragType, const uint8_t *data, size_t len, bool &sawDone, bool &doneOk) {
        r.lastCommand = opSecureSend;
        size_t off = 0;
        while (off < len) {
            const size_t rem = len - off;
            const uint8_t chunk = rem > 252 ? 252 : uint8_t(rem);
            uint8_t pkt[256];
            pkt[0] = uint8_t(opSecureSend & 0xffu);
            pkt[1] = uint8_t(opSecureSend >> 8);
            pkt[2] = uint8_t(chunk + 1u);
            pkt[3] = fragType;
            for (unsigned i = 0; i < chunk; ++i) pkt[4 + i] = data[off + i];
            if (!usb.live() || !usb.bulkWrite(pkt, uint16_t(4u + chunk), 5000)) return false;

            const uint64_t until = usb.ms() + 5000;
            uint8_t ev[257];
            for (;;) {
                if (!usb.live() || usb.ms() >= until) return false;
                unsigned n = 0;
                if (!usb.bulkRead(ev, n, until)) return false;
                if (n < 2 || n != ev[1] + 2u) return false;
                if (ev[0] == 0xff && n >= 7 && ev[2] == 0x06) {
                    sawDone = true;
                    doneOk = (ev[3] == 0);
                    continue;
                }
                if (ev[0] != 0x0e) continue;
                if (n < 6 || le16(ev + 3) != opSecureSend || ev[5] != 0) return false;
                break;
            }
            ++r.blocks;
            off += chunk;
        }
        return true;
    }

    bool waitSecureSendResult(bool sawDone, bool doneOk) {
        if (sawDone) return doneOk;
        const uint64_t until = usb.ms() + 5000;
        uint8_t ev[257];
        for (;;) {
            if (!usb.live() || usb.ms() >= until) return false;
            unsigned n = 0;
            if (!usb.bulkRead(ev, n, until)) return false;
            if (n < 2 || n != ev[1] + 2u) return false;
            if (ev[0] == 0xff && n >= 7 && ev[2] == 0x06) return ev[3] == 0;
        }
    }

    bool downloadSfi(const SfiImage &img, uint8_t sbeType) {
        bool sawDone = false;
        bool doneOk = false;

        r.stage = "header";
        if (sbeType == 0x00) {
            if (!secureSend(0x00, img.bytes, 128, sawDone, doneOk) ||
                !secureSend(0x03, img.bytes + 128, 256, sawDone, doneOk) ||
                !secureSend(0x02, img.bytes + 388, 256, sawDone, doneOk)) {
                return false;
            }
        } else if (sbeType == 0x01) {
            if (!secureSend(0x00, img.bytes + rsaHeaderLen, 128, sawDone, doneOk) ||
                !secureSend(0x03, img.bytes + rsaHeaderLen + 128, 96, sawDone, doneOk) ||
                !secureSend(0x02, img.bytes + rsaHeaderLen + 224, 96, sawDone, doneOk)) {
                return false;
            }
        } else {
            return false;
        }

        r.stage = "payload";
        size_t pos = sfiPayloadOffset;
        size_t fragLen = 0;
        while (pos + fragLen < img.size) {
            const uint8_t plen = img.bytes[pos + fragLen + 2];
            fragLen += 3u + plen;
            if ((fragLen & 3u) == 0u) {
                if (!secureSend(0x01, img.bytes + pos, fragLen, sawDone, doneOk)) return false;
                pos += fragLen;
                fragLen = 0;
            }
        }
        return waitSecureSendResult(sawDone, doneOk);
    }

    // Verified against Linux btusb_main.c: 0xFC01 Intel Reset emits NO Command Complete event;
    // instead the controller immediately boots and emits vendor event 0xFF sub-event 0x02 (Bootup).
    bool bootImage(uint32_t bootAddr) {
        r.stage = "boot";
        r.lastCommand = opIntelReset;
        ++r.resets;
        uint8_t cmd[11] = {
            uint8_t(opIntelReset & 0xffu), uint8_t(opIntelReset >> 8), 8,
            0x00, 0x01, 0x00, 0x01,
            uint8_t(bootAddr & 0xffu), uint8_t((bootAddr >> 8) & 0xffu),
            uint8_t((bootAddr >> 16) & 0xffu), uint8_t((bootAddr >> 24) & 0xffu),
        };
        if (!usb.live() || !usb.command(cmd, sizeof(cmd), 2000)) return false;

        const uint64_t until = usb.ms() + 5000;
        uint8_t ev[257];
        for (;;) {
            if (!usb.live() || usb.ms() >= until || !usb.submit()) return false;
            unsigned n = 0;
            if (!usb.wait(ev, n, until)) {
                usb.cancel();
                return false;
            }
            if (n < 2 || n != ev[1] + 2u) return false;
            if (ev[0] == 0xff && n == 9 && ev[2] == 0x02) return true;
        }
    }

    bool loadDdc() {
        if (!bundle.ddc.size) return true;
        r.stage = "ddc";
        size_t pos = 0;
        while (pos < bundle.ddc.size) {
            const uint8_t len = bundle.ddc.bytes[pos];
            if (!hciControl(opWriteDdc, bundle.ddc.bytes + pos + 1, len, nullptr, nullptr, 2000)) {
                return false;
            }
            pos += 1u + len;
        }
        return true;
    }

    bool setup() {
        r.stage = "image";
        SfiMeta imlMeta{};
        SfiMeta opMeta{};
        if (!bundle.iml.parse(imlMeta) || !bundle.operational.parse(opMeta) || !bundle.ddc.valid()) {
            return false;
        }

        r.stage = "version";
        VersionTlv ver{};
        if (!readVersionTlv(ver)) return false;

        if (ver.imgType == imgOperational) {
            if (ver.minFwBuildNn == opMeta.buildNum && ver.minFwBuildCw == opMeta.buildWw &&
                ver.minFwBuildYy == opMeta.buildYy) {
                ++r.skipped;
            } else {
                return false;
            }
        } else {
            if (ver.imgType == imgBootloader) {
                if (!downloadSfi(bundle.iml, ver.sbeType) || !bootImage(imlMeta.bootAddr)) {
                    return false;
                }
                r.stage = "iml-version";
                if (!readVersionTlv(ver)) return false;
                if (ver.hwVariant() == 0x1eu && ver.imgType == imgIml && ver.cnviStep() == 0x01u) {
                    const uint8_t dsbr[2] = {0x00, 0x00};
                    if (!hciControl(opSetDsbr, dsbr, sizeof(dsbr))) return false;
                }
            }
            if (ver.imgType == imgIml) {
                if (!downloadSfi(bundle.operational, ver.sbeType) || !bootImage(opMeta.bootAddr)) {
                    return false;
                }
                if (!loadDdc()) return false;
                r.stage = "op-version";
                if (!readVersionTlv(ver) || ver.imgType != imgOperational) return false;
            } else if (ver.imgType != imgOperational) {
                return false;
            }
        }

        r.stage = "mask";
        const uint8_t mask[8] = {0x87, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        if (!hciControl(opSetEventMask, mask, sizeof(mask))) return false;

        r.stage = "hci";
        return verify(usb, r);
    }
};

template<class USB>
Report load(USB &usb, const Bundle &bundle, const char *off) {
    return handoff(usb, off, [&](Report &r) {
        return IntelBe200<USB>{usb, r, bundle}.setup();
    });
}

} // namespace bt::intel

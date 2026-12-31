// Independent simulated Intel BE200 (8087:0036, Blazar/GalePeak) USB Bluetooth controller
// testing 2-stage Bootloader -> IML -> Operational SFI download (ECDSA & RSA), Bulk OUT/IN
// 0xFC09 framing, 0xFC01 Bootup (no Command Complete), 0xFC8B DDC, 0xFC52 event mask,
// resident-firmware skip, -wbtoff disable, and negative error handling on real ibt-0190-0291 files.
#include "bt/vendors/intel/be200.hpp"
#include <assert.h>
#include <deque>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

using namespace bt;
using namespace bt::intel;

namespace {

std::vector<uint8_t> readFile(const char *path) {
    FILE *f = fopen(path, "rb");
    assert(f != nullptr);
    assert(fseek(f, 0, SEEK_END) == 0);
    const long sz = ftell(f);
    assert(sz > 0);
    rewind(f);
    std::vector<uint8_t> out(static_cast<size_t>(sz));
    assert(fread(out.data(), 1, out.size(), f) == out.size());
    fclose(f);
    return out;
}

class SimIntelUsb {
public:
    enum Stage : uint8_t { Bootloader = 1, Iml = 2, Operational = 3 };

    Stage stage = Bootloader;
    uint8_t sbeType = 1; // 1 = ECDSA, 0 = RSA
    uint8_t hwVariant = 0x1e; // BlazarI
    uint32_t cnviTop = 0x00000900u;
    uint32_t cnvrTop = 0x00000910u;
    bool openFlag = false;
    bool configuredFlag = false;
    bool closedFlag = false;
    bool failSecureSendResult = false;
    bool resultBeforeComplete = false;
    bool dropBootupEvent = false;
    uint64_t clockMs = 1000;

    std::vector<uint8_t> expectedImlRaw;
    std::vector<uint8_t> expectedOpRaw;
    std::vector<uint8_t> expectedImlPayload;
    std::vector<uint8_t> expectedOpPayload;
    std::vector<uint8_t> expectedDdc;
    std::vector<uint8_t> receivedHeader[4];
    std::vector<uint8_t> receivedData;
    std::vector<uint8_t> receivedDdc;
    unsigned secureSendChunks = 0;
    unsigned dsbrCount = 0;
    unsigned eventMaskCount = 0;
    unsigned resetCount = 0;
    uint32_t lastBootAddr = 0;
    Report published{};

    std::deque<std::vector<uint8_t>> intrEvents;
    std::deque<std::vector<uint8_t>> bulkEvents;

    bool live() const { return true; }
    bool open() { if (openFlag) return false; openFlag = true; return true; }
    bool configure() { if (!openFlag || configuredFlag) return false; configuredFlag = true; return true; }
    void close() { closedFlag = true; openFlag = false; configuredFlag = false; }
    void publish(const Report &r) { published = r; }
    uint64_t ms() const { return clockMs; }
    void delay(unsigned d) { clockMs += d; }

    static void pushCmdComplete(std::deque<std::vector<uint8_t>> &q, uint16_t opcode,
                                uint8_t status, const std::vector<uint8_t> &extra = {}) {
        std::vector<uint8_t> ev;
        ev.push_back(0x0e);
        ev.push_back(uint8_t(4 + extra.size()));
        ev.push_back(0x01); // ncmd
        ev.push_back(uint8_t(opcode & 0xffu));
        ev.push_back(uint8_t(opcode >> 8));
        ev.push_back(status);
        ev.insert(ev.end(), extra.begin(), extra.end());
        q.push_back(ev);
    }

    static void appendTlv(std::vector<uint8_t> &v, uint8_t type, const void *data, uint8_t len) {
        v.push_back(type);
        v.push_back(len);
        const auto *b = static_cast<const uint8_t *>(data);
        v.insert(v.end(), b, b + len);
    }

    std::vector<uint8_t> buildVersionTlv() const {
        std::vector<uint8_t> out;
        const uint32_t cnviBt = (uint32_t(hwVariant) << 16) | (0x37u << 8);
        const uint8_t imgType = uint8_t(stage);
        const uint8_t minFw[3] = {143, 41, 26};
        appendTlv(out, 0x10, &cnviTop, 4);
        appendTlv(out, 0x11, &cnvrTop, 4);
        appendTlv(out, 0x12, &cnviBt, 4);
        appendTlv(out, 0x1c, &imgType, 1);
        appendTlv(out, 0x2d, minFw, 3);
        appendTlv(out, 0x2f, &sbeType, 1);
        if (stage != Bootloader) {
            const char fwId[3] = {'u', 's', 'b'};
            appendTlv(out, 0x50, fwId, 3);
        }
        return out;
    }

    bool command(uint8_t *p, uint16_t n, unsigned) {
        if (!configuredFlag || n < 3 || n != p[2] + 3u) return false;
        const uint16_t op = uint16_t(p[0]) | (uint16_t(p[1]) << 8);
        // 0xFC09 MUST NEVER be sent over control pipe in bootloader/IML mode!
        assert(op != 0xfc09);

        if (op == 0xfc05) {
            assert(p[2] == 1 && p[3] == 0xff);
            pushCmdComplete(intrEvents, op, 0x00, buildVersionTlv());
            return true;
        }
        if (op == 0xfc01) {
            // Intel Reset sends NO Command Complete! Emits 0xFF/0x02 Bootup vendor event instead!
            assert(p[2] == 8);
            assert(p[3] == 0x00 && p[4] == 0x01 && p[5] == 0x00 && p[6] == 0x01);
            lastBootAddr = le32(p + 7);
            ++resetCount;
            if (stage == Bootloader) {
                const auto &raw = expectedImlRaw;
                if (sbeType == 0) {
                    assert(receivedHeader[0].size() == 128 && memcmp(receivedHeader[0].data(), raw.data(), 128) == 0);
                    assert(receivedHeader[3].size() == 256 && memcmp(receivedHeader[3].data(), raw.data() + 128, 256) == 0);
                    assert(receivedHeader[2].size() == 256 && memcmp(receivedHeader[2].data(), raw.data() + 388, 256) == 0);
                } else {
                    assert(receivedHeader[0].size() == 128 && memcmp(receivedHeader[0].data(), raw.data() + 644, 128) == 0);
                    assert(receivedHeader[3].size() == 96 && memcmp(receivedHeader[3].data(), raw.data() + 644 + 128, 96) == 0);
                    assert(receivedHeader[2].size() == 96 && memcmp(receivedHeader[2].data(), raw.data() + 644 + 224, 96) == 0);
                }
                assert(receivedData == expectedImlPayload);
                stage = Iml;
            } else if (stage == Iml) {
                const auto &raw = expectedOpRaw;
                if (sbeType == 0) {
                    assert(receivedHeader[0].size() == 128 && memcmp(receivedHeader[0].data(), raw.data(), 128) == 0);
                    assert(receivedHeader[3].size() == 256 && memcmp(receivedHeader[3].data(), raw.data() + 128, 256) == 0);
                    assert(receivedHeader[2].size() == 256 && memcmp(receivedHeader[2].data(), raw.data() + 388, 256) == 0);
                } else {
                    assert(receivedHeader[0].size() == 128 && memcmp(receivedHeader[0].data(), raw.data() + 644, 128) == 0);
                    assert(receivedHeader[3].size() == 96 && memcmp(receivedHeader[3].data(), raw.data() + 644 + 128, 96) == 0);
                    assert(receivedHeader[2].size() == 96 && memcmp(receivedHeader[2].data(), raw.data() + 644 + 224, 96) == 0);
                }
                assert(receivedData == expectedOpPayload);
                stage = Operational;
            }
            receivedData.clear();
            for (auto &h : receivedHeader) h.clear();
            if (!dropBootupEvent) {
                intrEvents.push_back({0xff, 0x07, 0x02, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00});
            }
            return true;
        }
        if (op == 0xfc0a) {
            assert(p[2] == 2);
            ++dsbrCount;
            pushCmdComplete(intrEvents, op, 0x00);
            return true;
        }
        if (op == 0xfc8b) {
            assert(stage == Operational);
            receivedDdc.push_back(p[2]);
            receivedDdc.insert(receivedDdc.end(), p + 3, p + 3 + p[2]);
            pushCmdComplete(intrEvents, op, 0x00);
            return true;
        }
        if (op == 0xfc52) {
            assert(p[2] == 8 && p[3] == 0x87 && p[4] == 0x0c);
            ++eventMaskCount;
            pushCmdComplete(intrEvents, op, 0x00);
            return true;
        }
        if (op == 0x0c03) {
            assert(stage == Operational);
            pushCmdComplete(intrEvents, op, 0x00);
            return true;
        }
        if (op == 0x1001) {
            assert(stage == Operational);
            pushCmdComplete(intrEvents, op, 0x00, {0x0d, 0x00, 0x00, 0x0d, 0x02, 0x00, 0x00, 0x00});
            return true;
        }
        if (op == 0x1009) {
            assert(stage == Operational);
            pushCmdComplete(intrEvents, op, 0x00, {0x11, 0x22, 0x33, 0x44, 0x55, 0x66});
            return true;
        }
        return false;
    }

    bool bulkWrite(const uint8_t *p, uint16_t n, unsigned) {
        if (!configuredFlag || n < 4 || n != p[2] + 3u) return false;
        const uint16_t op = uint16_t(p[0]) | (uint16_t(p[1]) << 8);
        assert(op == 0xfc09 && stage != Operational);
        const uint8_t fragType = p[3];
        const uint8_t fragLen = uint8_t(p[2] - 1u);
        assert(fragType <= 3);
        ++secureSendChunks;
        if (fragType == 0x01) {
            receivedData.insert(receivedData.end(), p + 4, p + 4 + fragLen);
        } else {
            receivedHeader[fragType].insert(receivedHeader[fragType].end(), p + 4, p + 4 + fragLen);
        }
        const auto &target = (stage == Bootloader) ? expectedImlPayload : expectedOpPayload;
        const bool finished = (fragType == 0x01 && receivedData.size() == target.size());
        const uint8_t res = failSecureSendResult ? 0x01 : 0x00;
        if (finished && resultBeforeComplete) {
            bulkEvents.push_back({0xff, 0x05, 0x06, res, 0x09, 0xfc, res});
        }
        pushCmdComplete(bulkEvents, op, 0x00);
        if (finished && !resultBeforeComplete) {
            // Emit Intel Secure Send Result vendor event (0xFF, sub-event 0x06) on Bulk IN!
            bulkEvents.push_back({0xff, 0x05, 0x06, res, 0x09, 0xfc, res});
        }
        return true;
    }

    bool submit() { return configuredFlag; }
    bool wait(uint8_t *p, unsigned &n, uint64_t until) {
        if (intrEvents.empty()) {
            clockMs = until;
            return false;
        }
        const auto ev = intrEvents.front();
        intrEvents.pop_front();
        n = unsigned(ev.size());
        memcpy(p, ev.data(), n);
        return true;
    }
    void cancel() {}

    bool bulkRead(uint8_t *p, unsigned &n, uint64_t until) {
        if (bulkEvents.empty()) {
            clockMs = until;
            return false;
        }
        const auto ev = bulkEvents.front();
        bulkEvents.pop_front();
        n = unsigned(ev.size());
        memcpy(p, ev.data(), n);
        return true;
    }
};

} // namespace

int main(int argc, char **argv) {
    assert(argc == 4 && "usage: bt-intel-test <iml.sfi> <usb.sfi> <usb.ddc>");
    const auto iml = readFile(argv[1]);
    const auto op = readFile(argv[2]);
    const auto ddc = readFile(argv[3]);
    const Bundle bundle{{iml.data(), iml.size()}, {op.data(), op.size()}, {ddc.data(), ddc.size()}};

    // 1. Full 2-stage Bootloader -> IML -> Operational (ECDSA sbeType=1) on real ibt-0190-0291 files.
    {
        SimIntelUsb usb;
        usb.sbeType = 1;
        usb.expectedImlRaw = iml;
        usb.expectedOpRaw = op;
        usb.expectedImlPayload.assign(iml.begin() + sfiPayloadOffset, iml.end());
        usb.expectedOpPayload.assign(op.begin() + sfiPayloadOffset, op.end());
        usb.expectedDdc = ddc;

        const Report r = load(usb, bundle, nullptr);
        assert(r.loaded && strcmp(r.stage, "ready") == 0);
        assert(usb.closedFlag && usb.stage == SimIntelUsb::Operational);
        assert(r.resets == 2 && r.blocks > 3500 && r.skipped == 0);
        assert(usb.lastBootAddr == 0x10000800u);
        assert(usb.receivedDdc == ddc && usb.eventMaskCount == 1);
    }

    // 2. Full 2-stage Bootloader -> IML -> Operational (RSA sbeType=0) verifies RSA header path!
    {
        SimIntelUsb usb;
        usb.sbeType = 0;
        usb.expectedImlRaw = iml;
        usb.expectedOpRaw = op;
        usb.expectedImlPayload.assign(iml.begin() + sfiPayloadOffset, iml.end());
        usb.expectedOpPayload.assign(op.begin() + sfiPayloadOffset, op.end());
        usb.expectedDdc = ddc;

        const Report r = load(usb, bundle, nullptr);
        assert(r.loaded && r.resets == 2 && usb.stage == SimIntelUsb::Operational);
    }

    // 3. Resident operational firmware already matching version skips download cleanly!
    {
        SimIntelUsb usb;
        usb.stage = SimIntelUsb::Operational;
        const Report r = load(usb, bundle, nullptr);
        assert(r.loaded && r.blocks == 0 && r.resets == 0 && r.skipped == 1 && usb.eventMaskCount == 1);
    }

    // 4. -wbtoff boot arg disables loading without touching USB!
    {
        SimIntelUsb usb;
        const Report r = load(usb, bundle, "-wbtoff");
        assert(!r.loaded && strcmp(r.stage, "-wbtoff") == 0 && !usb.openFlag && !usb.closedFlag);
    }

    // 5. Negative tests: failed Secure Send Result (after & before 0x0E), missing Bootup event, corrupted SFI, bad DDC.
    {
        SimIntelUsb usb;
        usb.expectedImlRaw = iml;
        usb.expectedOpRaw = op;
        usb.expectedImlPayload.assign(iml.begin() + sfiPayloadOffset, iml.end());
        usb.expectedOpPayload.assign(op.begin() + sfiPayloadOffset, op.end());
        usb.failSecureSendResult = true;
        const Report r = load(usb, bundle, nullptr);
        assert(!r.loaded && r.resets == 0 && usb.closedFlag);
    }
    {
        SimIntelUsb usb;
        usb.expectedImlRaw = iml;
        usb.expectedOpRaw = op;
        usb.expectedImlPayload.assign(iml.begin() + sfiPayloadOffset, iml.end());
        usb.expectedOpPayload.assign(op.begin() + sfiPayloadOffset, op.end());
        usb.failSecureSendResult = true;
        usb.resultBeforeComplete = true;
        const Report r = load(usb, bundle, nullptr);
        assert(!r.loaded && r.resets == 0 && usb.closedFlag);
    }
    {
        SimIntelUsb usb;
        usb.expectedImlRaw = iml;
        usb.expectedImlPayload.assign(iml.begin() + sfiPayloadOffset, iml.end());
        usb.dropBootupEvent = true;
        const Report r = load(usb, bundle, nullptr);
        assert(!r.loaded && r.resets == 1 && usb.closedFlag);
    }
    {
        auto badIml = iml;
        badIml[8] ^= 0xff; // corrupt RSA CSS header version
        const Bundle bad{{badIml.data(), badIml.size()}, {op.data(), op.size()}, {ddc.data(), ddc.size()}};
        SimIntelUsb usb;
        const Report r = load(usb, bad, nullptr);
        assert(!r.loaded && strcmp(r.stage, "image") == 0);
    }
    {
        const uint8_t badDdc[2] = {0x05, 0x01}; // claims 5 bytes, only 1 available
        const Bundle bad{{iml.data(), iml.size()}, {op.data(), op.size()}, {badDdc, sizeof(badDdc)}};
        SimIntelUsb usb;
        const Report r = load(usb, bad, nullptr);
        assert(!r.loaded && strcmp(r.stage, "image") == 0);
    }
    {
        const uint8_t shortDdc[2] = {0x01, 0xaa}; // len=1 < 3 (needs 2-byte ID + >=1 byte value)
        const Bundle bad{{iml.data(), iml.size()}, {op.data(), op.size()}, {shortDdc, sizeof(shortDdc)}};
        SimIntelUsb usb;
        const Report r = load(usb, bad, nullptr);
        assert(!r.loaded && strcmp(r.stage, "image") == 0);
    }

    printf("Intel BE200 BT (8087:0036 ibt-0190-0291) 2-stage SFI/IML/DDC simulation passed\n");
    return 0;
}

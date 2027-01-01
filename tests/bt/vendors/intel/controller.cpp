// Independent simulated Intel BE200 (8087:0036) USB Bluetooth controller testing:
// - Single-stage Gale Peak2 (BTINTEL_HWID_GAP = 0x1c) on real ibt-0291-0291.{sfi,ddc} (ECDSA & RSA)
// - Two-stage BlazarI (BTINTEL_HWID_BZRI = 0x1e, B0 step) on real ibt-0190-0291-{iml,usb}.sfi + usb.ddc
// - Exact 0xFC8B Write_DDC wire format (cmd_plen = len + 1, leading length byte INCLUDED) and non-fatal failure
// - Exact 0xFC0A SetDSBR timing (OP mode for Gale Peak2 0x1c, IML B0 step>>24 for BlazarI 0x1e)
// - EventAssembler USB 1.1 Full Speed 16 B Interrupt IN & 64 B Bulk IN reassembly (split, no-ZLP, concatenated)
// - Resident-firmware skip, -wbtoff disable, and negative error handling.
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
    uint8_t hwVariant = 0x1c; // Gale Peak2 (BE200 discrete M.2)
    uint32_t cnviTop = 0x02000910u; // Gale Peak2 C0 (step=2 at bits [27:24], type=0x910)
    uint32_t cnvrTop = 0x02000910u; // Filmore2 C0
    uint8_t residentBuild[3] = {215, 44, 26};
    bool openFlag = false;
    bool configuredFlag = false;
    bool closedFlag = false;
    bool failSecureSendResult = false;
    bool resultBeforeComplete = false;
    bool dropBootupEvent = false;
    bool failDdc = false;
    uint64_t clockMs = 1000;

    std::vector<uint8_t> expectedImlRaw;
    std::vector<uint8_t> expectedOpRaw;
    std::vector<uint8_t> expectedImlPayload;
    std::vector<uint8_t> expectedOpPayload;
    std::vector<uint8_t> receivedHeader[4];
    std::vector<uint8_t> receivedData;
    std::vector<uint8_t> receivedDdc;
    unsigned secureSendChunks = 0;
    unsigned dsbrCount = 0;
    Stage dsbrStage = Bootloader;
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

    bool twoStage() const { return hwVariant >= 0x1eu; }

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
        appendTlv(out, 0x10, &cnviTop, 4);
        appendTlv(out, 0x11, &cnvrTop, 4);
        appendTlv(out, 0x12, &cnviBt, 4);
        appendTlv(out, 0x1c, &imgType, 1);
        appendTlv(out, 0x2d, residentBuild, 3);
        appendTlv(out, 0x2f, &sbeType, 1);
        if (twoStage() && stage != Bootloader) {
            const char fwId[3] = {'u', 's', 'b'};
            appendTlv(out, 0x50, fwId, 3);
        }
        return out;
    }

    void verifyDownloadedImage(const std::vector<uint8_t> &raw, const std::vector<uint8_t> &payload) const {
        if (sbeType == 0) {
            assert(receivedHeader[0].size() == 128 && memcmp(receivedHeader[0].data(), raw.data(), 128) == 0);
            assert(receivedHeader[3].size() == 256 && memcmp(receivedHeader[3].data(), raw.data() + 128, 256) == 0);
            assert(receivedHeader[2].size() == 256 && memcmp(receivedHeader[2].data(), raw.data() + 388, 256) == 0);
        } else {
            assert(receivedHeader[0].size() == 128 && memcmp(receivedHeader[0].data(), raw.data() + 644, 128) == 0);
            assert(receivedHeader[3].size() == 96 && memcmp(receivedHeader[3].data(), raw.data() + 644 + 128, 96) == 0);
            assert(receivedHeader[2].size() == 96 && memcmp(receivedHeader[2].data(), raw.data() + 644 + 224, 96) == 0);
        }
        assert(receivedData == payload);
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
            if (stage == Bootloader && twoStage()) {
                verifyDownloadedImage(expectedImlRaw, expectedImlPayload);
                stage = Iml;
            } else if ((stage == Bootloader && !twoStage()) || stage == Iml) {
                verifyDownloadedImage(expectedOpRaw, expectedOpPayload);
                stage = Operational;
            } else {
                assert(false && "unexpected 0xFC01 in operational mode");
            }
            receivedData.clear();
            for (auto &h : receivedHeader) h.clear();
            if (!dropBootupEvent) {
                intrEvents.push_back({0xff, 0x07, 0x02, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00});
            }
            return true;
        }
        if (op == 0xfc0a) {
            assert(p[2] == 2 && p[3] == 0x00 && p[4] == 0x00);
            ++dsbrCount;
            dsbrStage = stage;
            pushCmdComplete(intrEvents, op, 0x00);
            return true;
        }
        if (op == 0xfc8b) {
            // Verified against Linux btintel.c:455-470: cmd_plen = fw_ptr[0] + 1,
            // params start AT fw_ptr (INCLUDING the leading length byte p[3]!).
            assert(stage == Operational);
            assert(p[2] >= 4 && p[2] == p[3] + 1u);
            receivedDdc.insert(receivedDdc.end(), p + 3, p + 3 + p[2]);
            pushCmdComplete(intrEvents, op, failDdc ? 0x12 : 0x00);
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
        const auto &target = (stage == Bootloader && twoStage()) ? expectedImlPayload : expectedOpPayload;
        const bool finished = (fragType == 0x01 && receivedData.size() == target.size());
        const uint8_t res = failSecureSendResult ? 0x01 : 0x00;
        if (finished && resultBeforeComplete) {
            bulkEvents.push_back({0xff, 0x05, 0x06, res, 0x09, 0xfc, res});
        }
        pushCmdComplete(bulkEvents, op, 0x00);
        if (finished && !resultBeforeComplete) {
            // Verified on live Gale Peak2 (8087:0036) & Linux btusb_intr_complete:
            // asynchronous 0xFF/0x06 Secure Send Result arrives on Interrupt IN!
            intrEvents.push_back({0xff, 0x05, 0x06, res, 0x09, 0xfc, res});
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

void testEventAssembler() {
    EventAssembler a;
    uint8_t out[257]{};
    unsigned outLen = 0;

    // 1. Split 75-byte HCI event across USB 1.1 Full Speed 16-byte Interrupt IN packets (16+16+16+16+11).
    std::vector<uint8_t> ev75(75);
    ev75[0] = 0x0e;
    ev75[1] = 73;
    for (size_t i = 2; i < ev75.size(); ++i) ev75[i] = uint8_t(i ^ 0x5au);
    for (size_t off = 0; off < ev75.size(); off += 16) {
        const unsigned chunk = unsigned((ev75.size() - off) > 16 ? 16 : (ev75.size() - off));
        assert(a.push(ev75.data() + off, chunk));
        if (off + chunk < ev75.size()) {
            assert(!a.hasEvent());
            assert(!a.pop(out, outLen));
        }
    }
    assert(a.hasEvent() && a.pop(out, outLen));
    assert(outLen == 75 && memcmp(out, ev75.data(), 75) == 0);
    assert(!a.hasEvent());

    // 2. Exact 64-byte event across four 16-byte Interrupt IN packets with NO ZLP!
    std::vector<uint8_t> ev64(64);
    ev64[0] = 0x0e;
    ev64[1] = 62;
    for (size_t i = 2; i < ev64.size(); ++i) ev64[i] = uint8_t(i + 7);
    for (size_t off = 0; off < 64; off += 16) {
        assert(a.push(ev64.data() + off, 16));
    }
    assert(a.hasEvent() && a.pop(out, outLen));
    assert(outLen == 64 && memcmp(out, ev64.data(), 64) == 0);

    // 3. Exact 64-byte event in single 64-byte Bulk IN packet with NO ZLP!
    assert(a.push(ev64.data(), 64));
    assert(a.pop(out, outLen) && outLen == 64 && memcmp(out, ev64.data(), 64) == 0);

    // 4. Two concatenated events in one transfer (7 B Command Complete + 7 B Secure Send Result).
    const uint8_t concat[14] = {
        0x0e, 0x05, 0x01, 0x09, 0xfc, 0x00, 0x00,
        0xff, 0x05, 0x06, 0x00, 0x09, 0xfc, 0x00,
    };
    assert(a.push(concat, 14));
    assert(a.pop(out, outLen) && outLen == 7 && memcmp(out, concat, 7) == 0);
    assert(a.hasEvent());
    assert(a.pop(out, outLen) && outLen == 7 && memcmp(out, concat + 7, 7) == 0);
    assert(!a.hasEvent());

    // 5. Split + concatenated across chunk boundary (5 B + 9 B -> two 7 B events) + zero-length packet.
    assert(a.push(nullptr, 0));
    assert(a.push(concat, 5) && !a.pop(out, outLen));
    assert(a.push(concat + 5, 9));
    assert(a.pop(out, outLen) && outLen == 7 && memcmp(out, concat, 7) == 0);
    assert(a.pop(out, outLen) && outLen == 7 && memcmp(out, concat + 7, 7) == 0);

    // 6. Buffer overflow (> 512 B) must fail cleanly and reset.
    std::vector<uint8_t> big(300, 0xff);
    assert(a.push(big.data(), 300));
    assert(!a.push(big.data(), 300));
    assert(!a.hasEvent());
}

} // namespace

int main(int argc, char **argv) {
    assert(argc == 6 && "usage: bt-intel-test <gap.sfi> <gap.ddc> <bzri-iml.sfi> <bzri-op.sfi> <bzri.ddc>");
    const auto gapOp = readFile(argv[1]);
    const auto gapDdc = readFile(argv[2]);
    const auto bzriIml = readFile(argv[3]);
    const auto bzriOp = readFile(argv[4]);
    const auto bzriDdc = readFile(argv[5]);

    const Bundle gapBundle{{nullptr, 0}, {gapOp.data(), gapOp.size()}, {gapDdc.data(), gapDdc.size()}};
    const Bundle bzriBundle{{bzriIml.data(), bzriIml.size()}, {bzriOp.data(), bzriOp.size()}, {bzriDdc.data(), bzriDdc.size()}};

    // 0. USB 1.1 Full Speed Interrupt IN / Bulk IN event reassembly.
    testEventAssembler();

    // 1. Gale Peak2 (0x1c, discrete BE200 8087:0036) single-stage ECDSA on real ibt-0291-0291.{sfi,ddc}.
    {
        SimIntelUsb usb;
        usb.hwVariant = 0x1c;
        usb.sbeType = 1;
        usb.expectedOpRaw = gapOp;
        usb.expectedOpPayload.assign(gapOp.begin() + sfiPayloadOffset, gapOp.end());

        Details details{};
        const Report r = load(usb, gapBundle, nullptr, &details);
        assert(r.loaded && strcmp(r.stage, "ready") == 0);
        assert(usb.closedFlag && usb.stage == SimIntelUsb::Operational);
        assert(r.resets == 1 && r.blocks > 3800 && r.skipped == 0);
        assert(usb.lastBootAddr == 0x00100800u);
        assert(usb.dsbrCount == 1 && usb.dsbrStage == SimIntelUsb::Operational);
        assert(usb.receivedDdc == gapDdc && usb.eventMaskCount == 1);
        assert(details.hwVariant == 0x1c && details.imgType == imgOperational && details.sbeType == 1);
    }

    // 2. Gale Peak2 (0x1c) single-stage RSA (sbeType=0) on real ibt-0291-0291.sfi.
    {
        SimIntelUsb usb;
        usb.hwVariant = 0x1c;
        usb.sbeType = 0;
        usb.expectedOpRaw = gapOp;
        usb.expectedOpPayload.assign(gapOp.begin() + sfiPayloadOffset, gapOp.end());

        const Report r = load(usb, gapBundle, nullptr);
        assert(r.loaded && r.resets == 1 && usb.dsbrCount == 1 && usb.stage == SimIntelUsb::Operational);
        assert(usb.receivedDdc == gapDdc);
    }

    // 3. Gale Peak2 (0x1c) non-fatal DDC write failure still completes setup cleanly (matches btintel.c:4083).
    {
        SimIntelUsb usb;
        usb.hwVariant = 0x1c;
        usb.sbeType = 1;
        usb.failDdc = true;
        usb.expectedOpRaw = gapOp;
        usb.expectedOpPayload.assign(gapOp.begin() + sfiPayloadOffset, gapOp.end());

        const Report r = load(usb, gapBundle, nullptr);
        assert(r.loaded && strcmp(r.stage, "ready") == 0 && usb.eventMaskCount == 1);
    }

    // 4. BlazarI (0x1e, B0 step at cnviTop bits [27:24]) 2-stage ECDSA & RSA on real ibt-0190-0291 files.
    for (uint8_t sbe : {uint8_t(1), uint8_t(0)}) {
        SimIntelUsb usb;
        usb.hwVariant = 0x1e;
        usb.cnviTop = 0x01000900u; // B0 step=1 at bits [27:24] -> must trigger DSBR in IML!
        usb.cnvrTop = 0x02000910u;
        usb.sbeType = sbe;
        usb.expectedImlRaw = bzriIml;
        usb.expectedOpRaw = bzriOp;
        usb.expectedImlPayload.assign(bzriIml.begin() + sfiPayloadOffset, bzriIml.end());
        usb.expectedOpPayload.assign(bzriOp.begin() + sfiPayloadOffset, bzriOp.end());

        const Report r = load(usb, bzriBundle, nullptr);
        assert(r.loaded && strcmp(r.stage, "ready") == 0);
        assert(usb.closedFlag && usb.stage == SimIntelUsb::Operational);
        assert(r.resets == 2 && r.blocks > 3500 && r.skipped == 0);
        assert(usb.lastBootAddr == 0x10000800u);
        assert(usb.dsbrCount == 1 && usb.dsbrStage == SimIntelUsb::Iml);
        assert(usb.receivedDdc == bzriDdc && usb.eventMaskCount == 1);
    }

    // 5. BlazarI (0x1e) without an IML image must fail cleanly.
    {
        SimIntelUsb usb;
        usb.hwVariant = 0x1e;
        const Report r = load(usb, gapBundle, nullptr);
        assert(!r.loaded && usb.closedFlag);
    }

    // 6. Resident operational firmware already matching ibt-0291-0291 (215.44.26) skips download cleanly!
    {
        SimIntelUsb usb;
        usb.stage = SimIntelUsb::Operational;
        const Report r = load(usb, gapBundle, nullptr);
        assert(r.loaded && r.blocks == 0 && r.resets == 0 && r.skipped == 1 && usb.eventMaskCount == 1);
    }

    // 7. -wbtoff boot arg disables loading without touching USB!
    {
        SimIntelUsb usb;
        const Report r = load(usb, gapBundle, "-wbtoff");
        assert(!r.loaded && strcmp(r.stage, "-wbtoff") == 0 && !usb.openFlag && !usb.closedFlag);
    }

    // 8. Negative tests: failed Secure Send Result (after & before 0x0E), missing Bootup, bad SFI, bad DDC.
    {
        SimIntelUsb usb;
        usb.expectedOpRaw = gapOp;
        usb.expectedOpPayload.assign(gapOp.begin() + sfiPayloadOffset, gapOp.end());
        usb.failSecureSendResult = true;
        const Report r = load(usb, gapBundle, nullptr);
        assert(!r.loaded && r.resets == 0 && usb.closedFlag);
    }
    {
        SimIntelUsb usb;
        usb.expectedOpRaw = gapOp;
        usb.expectedOpPayload.assign(gapOp.begin() + sfiPayloadOffset, gapOp.end());
        usb.failSecureSendResult = true;
        usb.resultBeforeComplete = true;
        const Report r = load(usb, gapBundle, nullptr);
        assert(!r.loaded && r.resets == 0 && usb.closedFlag);
    }
    {
        SimIntelUsb usb;
        usb.expectedOpRaw = gapOp;
        usb.expectedOpPayload.assign(gapOp.begin() + sfiPayloadOffset, gapOp.end());
        usb.dropBootupEvent = true;
        const Report r = load(usb, gapBundle, nullptr);
        assert(!r.loaded && r.resets == 1 && usb.closedFlag);
    }
    {
        auto badOp = gapOp;
        badOp[8] ^= 0xff; // corrupt RSA CSS header version
        const Bundle bad{{nullptr, 0}, {badOp.data(), badOp.size()}, {gapDdc.data(), gapDdc.size()}};
        SimIntelUsb usb;
        const Report r = load(usb, bad, nullptr);
        assert(!r.loaded && strcmp(r.stage, "image") == 0);
    }
    {
        const uint8_t badDdc[2] = {0x05, 0x01}; // claims 5 bytes, only 1 available
        const Bundle bad{{nullptr, 0}, {gapOp.data(), gapOp.size()}, {badDdc, sizeof(badDdc)}};
        SimIntelUsb usb;
        const Report r = load(usb, bad, nullptr);
        assert(!r.loaded && strcmp(r.stage, "image") == 0);
    }
    {
        const uint8_t shortDdc[2] = {0x01, 0xaa}; // len=1 < 3
        const Bundle bad{{nullptr, 0}, {gapOp.data(), gapOp.size()}, {shortDdc, sizeof(shortDdc)}};
        SimIntelUsb usb;
        const Report r = load(usb, bad, nullptr);
        assert(!r.loaded && strcmp(r.stage, "image") == 0);
    }
    {
        std::vector<uint8_t> oversizeDdc(256, 0x11);
        oversizeDdc[0] = 255; // cmd_plen = len + 1 = 256 > U8_MAX!
        const Bundle bad{{nullptr, 0}, {gapOp.data(), gapOp.size()}, {oversizeDdc.data(), oversizeDdc.size()}};
        SimIntelUsb usb;
        const Report r = load(usb, bad, nullptr);
        assert(!r.loaded && strcmp(r.stage, "image") == 0);
    }

    printf("Intel BE200 BT (8087:0036 GalePeak2 ibt-0291-0291 + BlazarI ibt-0190-0291) simulation passed\n");
    return 0;
}

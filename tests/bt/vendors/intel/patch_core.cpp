// Module B host tests for Intel BE200 Tahoe rules, APFS clean-page guard, revalidation, overflow, and TSan concurrency.
#include <cstdio>
#include "../../common/patch.hpp"
#include "bt/vendors/intel/patch/be200_tahoe.hpp"

static void testRulesAndTableIntegrity() {
    using namespace be200;
    uint32_t seenBits = 0;
    for (size_t i = 0; i < kTahoeRuleCount; ++i) {
        const auto &r = kTahoeRules[i];
        assert(r.bit < 32 && !(seenBits & (1u << r.bit)));
        seenBits |= (1u << r.bit);
        assert(r.name && r.find && r.replace && r.length > 0 && r.length <= 4096);
        // Intel rules use zero RIP-relative replacement bytes and stay within one page.
        assert(r.witnessLength == 0);
    }
    assert(kTahoeRuleCount == 12);
    assert(expectedMask(kTahoeRules, kTahoeRuleCount) == 0xfffu);

    // 1. BlueTool rule matches only Binary::BlueTool, rejects truncated cross-page patterns,
    //    accepts page-end exact match, and is idempotent.
    uint8_t page[4096], orig[4096];
    fillPage(page, 1);
    const auto &r0 = kTahoeRules[0];
    assert(r0.bit == bit::kBlueToolSkipAutoUpdate && r0.target == Binary::BlueTool);
    memcpy(page + 4096 - r0.length + 1, r0.find, r0.length - 1);
    assert(!matchesAny(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::BlueTool));
    embedRule(page, 4096 - r0.length, r0);
    assert(matchesAny(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::BlueTool));
    assert(!matchesAny(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd));
    memcpy(orig, page, 4096);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::BlueTool) == (1u << r0.bit));
    assertRuleApplied(page, orig, 4096 - r0.length, r0);
    assert(!matchesAny(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::BlueTool));

    // 2. Verify every bluetoothd rule preserves wildcards, writes exact patch bytes, and is idempotent.
    for (size_t i = 1; i < kTahoeRuleCount; ++i) {
        const auto &r = kTahoeRules[i];
        assert(r.target == Binary::Bluetoothd);
        fillPage(page, static_cast<uint8_t>(2 + i));
        embedRule(page, 0x100, r, 0xab);
        memcpy(orig, page, 4096);
        const uint32_t hit = applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd);
        assert(hit == (1u << r.bit));
        assertRuleApplied(page, orig, 0x100, r);
        assert(!matchesAny(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd));
        assert(!matchesAny(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::BlueTool));
    }

    // 3. Verify specific critical bytes for each bluetoothd rule:
    //    - FoundUsbDongleAllowVendor turns je (0x74) -> jmp (0xeb) at offset +14.
    fillPage(page, 20);
    embedRule(page, 0x40, kTahoeRules[1]);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd) ==
           (1u << bit::kFoundUsbDongleAllowVendor));
    assert(page[0x40 + 14] == 0xeb);

    //    - AllowThirdPartyChipset NOPs cmpl $0x176f, %ecx; ja +0x30 (8 bytes at +13..+20).
    fillPage(page, 21);
    embedRule(page, 0x40, kTahoeRules[2]);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd) ==
           (1u << bit::kAllowThirdPartyChipset));
    for (size_t j = 13; j < 21; ++j) assert(page[0x40 + j] == 0x90);

    //    - FindTransportAllowExternalUsb keeps standard USB HCI (0x00, NOT 0x0b SRS!) at +3,
    //      preserves call/disp wildcards, and NOPs NVRAM checks at +28,+29,+32,+33.
    fillPage(page, 22);
    embedRule(page, 0x40, kTahoeRules[3], 0xcd);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd) ==
           (1u << bit::kFindTransportAllowExternalUsb));
    assert(page[0x40 + 3] == 0x00);
    assert(page[0x40 + 8] == 0xcd);
    assert(page[0x40 + 28] == 0x90 && page[0x40 + 29] == 0x90);
    assert(page[0x40 + 32] == 0x90 && page[0x40 + 33] == 0x90);

    //    - FindTransportTypeUsbFallback changes PCIe (7) -> USB (0) at +8 and UART (3) -> USB (0) at +47.
    fillPage(page, 23);
    embedRule(page, 0x40, kTahoeRules[4], 0xef);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd) ==
           (1u << bit::kFindTransportTypeUsbFallback));
    assert(page[0x40 + 8] == 0x00 && page[0x40 + 47] == 0x00 && page[0x40 + 3] == 0xef);

    //    - BTDeviceDestroyRestart patches exit(1) syscall at +23..+33.
    fillPage(page, 24);
    embedRule(page, 0x40, kTahoeRules[5], 0x55);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd) ==
           (1u << bit::kBTDeviceDestroyRestart));
    assert(page[0x40 + 23] == 0x31 && page[0x40 + 32] == 0x0f && page[0x40 + 33] == 0x05);

    //    - FastConnectA2DPGate patches xorl %r14d, %r14d; jmp +0x25 at +24..+28.
    fillPage(page, 25);
    embedRule(page, 0x40, kTahoeRules[6], 0x77);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd) ==
           (1u << bit::kFastConnectA2DPGate));
    assert(page[0x40 + 24] == 0x45 && page[0x40 + 25] == 0x31 &&
           page[0x40 + 26] == 0xf6 && page[0x40 + 27] == 0xeb && page[0x40 + 28] == 0x25);
    assert(page[0x40 + 8] == 0x77);

    //    - EnableExtendedLeEventMask replaces cmoveq %rax, %rdx (+21..+24) with nopl (%rax).
    fillPage(page, 26);
    embedRule(page, 0x40, kTahoeRules[7], 0x33);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd) ==
           (1u << bit::kEnableExtendedLeEventMask));
    assert(page[0x40 + 21] == 0x0f && page[0x40 + 22] == 0x1f &&
           page[0x40 + 23] == 0x40 && page[0x40 + 24] == 0x00);
    assert(page[0x40 + 1] == 0x33 && page[0x40 + 28] == 0x33);

    //    - EnableExtendedScanning & EnableExtendedAdvertising share page 1036 on Tahoe 25,
    //      NOP their je (+8..+13) and force movl $1, %eax; nop at +25..+30.
    fillPage(page, 27);
    embedRule(page, 0x99d, kTahoeRules[8], 0x44);
    embedRule(page, 0xc47, kTahoeRules[9], 0x66);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd) ==
           ((1u << bit::kEnableExtendedScanning) | (1u << bit::kEnableExtendedAdvertising)));
    for (size_t off : {size_t(0x99d), size_t(0xc47)}) {
        for (size_t j = 8; j < 14; ++j) assert(page[off + j] == 0x90);
        assert(page[off + 25] == 0xb8 && page[off + 26] == 0x01 && page[off + 27] == 0x00 &&
               page[off + 28] == 0x00 && page[off + 29] == 0x00 && page[off + 30] == 0x90);
    }
    assert(page[0x99d + 15] == 0x44 && page[0xc47 + 15] == 0x66);

    //    - EnableEnhancedConnections forces movl $1, %edi; nop at +15..+21.
    fillPage(page, 28);
    embedRule(page, 0x40, kTahoeRules[10], 0x88);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd) ==
           (1u << bit::kEnableEnhancedConnections));
    assert(page[0x40 + 15] == 0xbf && page[0x40 + 16] == 0x01 && page[0x40 + 17] == 0x00 &&
           page[0x40 + 18] == 0x00 && page[0x40 + 19] == 0x00 && page[0x40 + 20] == 0x66 &&
           page[0x40 + 21] == 0x90);
    assert(page[0x40 + 11] == 0x88 && page[0x40 + 23] == 0x88);

    //    - AlwaysSetExtAdvRandomAddr replaces je +0x80 (+26..+31) with nopw (%rax,%rax).
    fillPage(page, 29);
    embedRule(page, 0x40, kTahoeRules[11]);
    assert(applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd) ==
           (1u << bit::kAlwaysSetExtAdvRandomAddr));
    assert(page[0x40 + 26] == 0x66 && page[0x40 + 27] == 0x0f && page[0x40 + 28] == 0x1f &&
           page[0x40 + 29] == 0x44 && page[0x40 + 30] == 0x00 && page[0x40 + 31] == 0x00);

    // 4. Multiple rules on one page all apply in a single pass.
    fillPage(page, 30);
    embedRule(page, 0x100, kTahoeRules[1]);
    embedRule(page, 0x200, kTahoeRules[2]);
    embedRule(page, 0x300, kTahoeRules[6], 0xaa);
    const uint32_t multi = applyRules(page, 4096, kTahoeRules, kTahoeRuleCount, Binary::Bluetoothd);
    assert(multi == ((1u << bit::kFoundUsbDongleAllowVendor) |
                     (1u << bit::kAllowThirdPartyChipset) |
                     (1u << bit::kFastConnectA2DPGate)));

    // 5. Known USB ID table check.
    assert(isKnownIntelBe200UsbId(0x8087, 0x0036));
    assert(!isKnownIntelBe200UsbId(0x13d3, 0x3568));
    assert(!isKnownIntelBe200UsbId(0x8087, 0x0033));
}

int main() {
    testRulesAndTableIntegrity();
    const auto &rules = be200::kTahoeRules;
    testPageStoreAndCleanGuard(rules, be200::kTahoeRuleCount,
                               rules[1], rules[2], rules[3], rules[4]);
    testConcurrencyTsan(rules, be200::kTahoeRuleCount, rules[1], [](int) {});
    puts("Intel BT patcher passed rule, APFS clean-page, revalidation, overflow, and TSan concurrency checks");
    return 0;
}

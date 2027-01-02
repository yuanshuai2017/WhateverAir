#include "network.hpp"
#include "bridge/region.hpp"

constexpr Region china=
#include "region_CN.inc"
;

namespace {
void leaseEvidence() {
    LeaseTracker seen{};
    auto note=[&](const Bytes &p,bool send=false) {
        return wa_wifi_lease(&seen,p.data(),p.size(),send);
    };
    const auto req=dhcp(wlan::local,3), ack=dhcp(wlan::local,5);
    assert(!note(ack) && !note(req,true) && seen.pending);
    for (size_t n=0;n<ack.size();++n)
        assert(!wa_wifi_lease(&seen,ack.data(),n,false));
    for (unsigned off:{14,17,20,23,35,37,39,42,43,44,46,70,278,282,283,284,286}) {
        auto bad=ack;
        bad[off]^=0x20;
        assert(!note(bad) && seen.pending);
    }
    auto noAddress=ack;
    memset(&noAddress[58],0,4);
    assert(!note(noAddress));
    assert(!note(dhcp(wlan::local,2)));
    assert(note(ack) && !seen.pending && !note(ack));
    auto other=req;
    other[6]^=2;
    assert(!note(other,true) && !seen.pending);
    assert(!note(req,true) && !note(dhcp(wlan::local,1),true) && !note(ack));
    auto negative=ack;
    negative[284]=6;
    assert(!note(req,true) && !note(negative) && !note(ack));
    auto duplicate=ack;
    duplicate[285]=53;
    duplicate[286]=1;
    duplicate[287]=5;
    duplicate[288]=255;
    assert(!note(req,true) && !note(duplicate));
    auto unicast=ack;
    memcpy(unicast.data(),wlan::local,6);
    assert(note(unicast));
}
void parse() {
    Join j{};
    auto p=commandFor(wlan::ap);
    auto decode=[&] { return wa_tahoe_join(p.data(),p.size(),&j); };
    assert(decode()==1 && j.protection==Protection::Open && j.pinned());
    assert(!wa_tahoe_join(p.data(),p.size()-1,&j));
    p[0x214]=11;
    assert(!decode());
    uint8_t bytes[64]; memset(bytes,44,64);
    p=commandFor(wlan::ap,bytes,32);
    assert(decode()==1 && j.protection==Protection::Personal &&
           j.secret.form==Secret::Passphrase && j.secret.size==32);
    p[0x48]=6;
    assert(decode()==1 && j.secret.form==Secret::Pmk);
    p[0x44]=31;
    assert(decode()==2);
    p[0x48]=10;
    p[0x14]=4;
    assert(decode()==2);
    p[0x14]=8;
    p[0xd6+20]=64;
    assert(decode()==2);
    // Accept WPA/WPA2 mixed flag (upper = 2 | 8) and RSN IE with Group TKIP + Pairwise CCMP.
    p[0xd6+20]=0;
    p[0x14]=10;
    p[0xd6+7]=2;
    assert(decode()==1 && j.protection==Protection::Personal);
    // Reject Group WEP-40, Pairwise TKIP-only, and pure WPA1 (no WPA2 bit).
    p[0xd6+7]=1;
    assert(decode()==2);
    p[0xd6+7]=2;
    p[0xd6+13]=2;
    assert(decode()==2);
    p[0xd6+13]=4;
    p[0x14]=2;
    assert(decode()==2);
    p[0x14]=8;
    p[0xd6+7]=4;
    p[0xd4]=255;
    assert(!decode());
    SystemChannels a{};
    WclChannels b{};
    describe(a,china);
    describe(b,china);
    assert(a.count==b.count && b.count==china.count && !memcmp(a.country,"CN",2));
    constexpr Region world=
#include "region_00.inc"
    ;
    WclChannels w{};
    SystemChannels sys{};
    describe(sys,world);
    describe(w,world);
    assert(!memcmp(w.country,"XZ",3) && !memcmp(sys.country,"XZ",3));
    assert(!memcmp(world.code,"00",2) && !world.permits(161));
    for (unsigned i=0; i<a.count; ++i) {
        assert(a.spec[i]==b.entry[i].spec && a.primary[i]==b.entry[i].primary);
        assert(a.passive[i]==!china.permits(a.primary[i]));
        const uint8_t expected=uint8_t((a.indoor[i] ? 1 : 0) | (a.dfs[i] ? 2 : 0) | (a.passive[i] ? 4 : 0));
        assert(b.entry[i].flags==expected);
    }
}

void extendedBssAndPhy() {
    auto u16=[](const uint8_t *p) { return uint16_t(p[0] | (unsigned(p[1])<<8)); };
    auto u32=[](const uint8_t *p) {
        return uint32_t(p[0]) | (uint32_t(p[1])<<8) | (uint32_t(p[2])<<16) | (uint32_t(p[3])<<24);
    };
    Profile ap{};
    ap.channel=161;
    ap.rates=0x0ff0;      // 5 GHz OFDM: 6..54 Mbps
    ap.basicRates=0x0150; // 6, 12, 24 Mbps basic
    ap.protection=Protection::Personal;
    ap.rsnBytes=4;
    ap.rsn[0]=48; ap.rsn[1]=2; ap.rsn[2]=1; ap.rsn[3]=0;

    uint8_t ext[0x214]{};
    const auto base5=ChannelSpec(161);
    const auto wide5=ChannelSpec(5,161,155,80);
    const auto base2=ChannelSpec(6);

    // 1. Legacy uses Mbps rather than 500 kbps. Basic-rate bit 0, HT/VHT/HE disabled.
    auto legacy=LinkPhy::legacy(base5);
    assert(legacy.validFor(base5,true,false,2));
    assert(!legacy.validFor(base5,false,false,2));
    describeExtendedBss(ext,ap,legacy);
    assert(u32(ext)==1 && u16(ext+4)==8);
    constexpr uint32_t expectedMbps[]={6,9,12,18,24,36,48,54};
    constexpr uint32_t expectedBasic[]={1,0,1,0,1,0,0,0};
    for (unsigned i=0;i<8;++i) {
        assert(u32(ext+8+i*12)==1 && u32(ext+12+i*12)==expectedMbps[i] && u32(ext+16+i*12)==expectedBasic[i]);
    }
    assert(u32(ext+0xbc)==1 && ext[0xc0]==0 && ext[0xc1]==0);
    assert(u32(ext+0xcc)==1 && u16(ext+0xd0)==0xffff);
    assert(u32(ext+0xd4)==1 && u16(ext+0xd8)==0xffff);
    assert(!memcmp(ext+0x113,ap.rsn,4));

    // 2. HT20 1SS fills only HT MCS byte 0. VHT/HE remain 0xffff.
    LinkPhy ht=LinkPhy::fromHt(base5,{0x002c,0x12,0xff});
    assert(ht.validFor(base5,true,true,2) && !ht.validFor(base5,true,false,2));
    describeExtendedBss(ext,ap,ht);
    assert(ext[0xc0]==0xff && ext[0xc1]==0 && u16(ext+0xd0)==0xffff && u16(ext+0xd8)==0xffff);

    // 3. VHT80 2SS fills two HT streams and the VHT MCS map. HE remains 0xffff.
    LinkPhy vht{};
    vht.channel=wide5.packed();
    vht.mode=PhyMode::Vht;
    vht.streams=vht.peerRxNss=2;
    vht.htAmpdu=0x12;
    vht.htMcs[0]=vht.htMcs[1]=0xff;
    vht.vhtRxMcs=vht.vhtTxMcs=0xfffa;
    assert(vht.validFor(base5,true,true,2) && !vht.validFor(base5,true,true,1));
    describeExtendedBss(ext,ap,vht);
    assert(ext[0xc0]==0xff && ext[0xc1]==0xff && u16(ext+0xd0)==0xfffa && u16(ext+0xd8)==0xffff);

    // 4. Check 5 GHz HE80, asymmetric MCS in both directions and 2.4 GHz HE without VHT. Use the union across directions.
    LinkPhy he5=vht;
    he5.mode=PhyMode::He;
    he5.heRxMcs=0xfffa;
    he5.heTxMcs=0xfffe;
    he5.peerRxNss=1;
    assert(he5.validFor(base5,true,true,2));
    describeExtendedBss(ext,ap,he5);
    assert(u16(ext+0xd0)==0xfffa && u16(ext+0xd8)==0xfffa);

    // Reverse asymmetry, RX 1SS (MCS 0-7 = 0xfffc) + TX 2SS (S1=MCS 0-9, S2=MCS 0-11 = 0xfff9), must yield 0xfff9.
    LinkPhy heRev=he5;
    heRev.heRxMcs=0xfffc;
    heRev.heTxMcs=0xfff9;
    heRev.peerRxNss=2;
    heRev.streams=2;
    assert(heRev.validFor(base5,true,true,2));
    describeExtendedBss(ext,ap,heRev);
    assert(u16(ext+0xd8)==0xfff9 && u16(ext+0xd8)!=heRev.heRxMcs);

    LinkPhy he2{};
    he2.channel=base2.packed();
    he2.mode=PhyMode::He;
    he2.streams=he2.peerRxNss=2;
    he2.htAmpdu=0x12;
    he2.htMcs[0]=he2.htMcs[1]=0xff;
    he2.heRxMcs=he2.heTxMcs=0xfffa;
    assert(he2.validFor(base2,true,true,2));
    describeExtendedBss(ext,ap,he2);
    assert(u16(ext+0xd0)==0xffff && u16(ext+0xd8)==0xfffa);

    // 5. LinkPhy rejects HE fields without HE, VHT on 2.4 GHz, wide legacy,
    //    HT80, missing bidirectional VHT maps for 5 GHz HE and inconsistent NSS/MCS.
    auto badHe=ht; badHe.heBssColor=5; assert(!badHe.validFor(base5,true,true,2));
    auto badHt80=ht; badHt80.channel=wide5.packed(); assert(!badHt80.validFor(base5,true,true,2));
    auto badVht=vht; badVht.channel=base2.packed(); assert(!badVht.validFor(base2,true,true,2));
    auto badLegacy=legacy; badLegacy.channel=wide5.packed(); assert(!badLegacy.validFor(base5,true,false,2));
    auto badHe5NoVht=he5; badHe5NoVht.vhtCap=0; badHe5NoVht.vhtRxMcs=badHe5NoVht.vhtTxMcs=0xffff;
    assert(!badHe5NoVht.validFor(base5,true,true,2));
    auto badHe5HalfVht=he5; badHe5HalfVht.vhtTxMcs=0xffff;
    assert(!badHe5HalfVht.validFor(base5,true,true,2));
    auto badHePeerNss=he5; badHePeerNss.peerRxNss=2; assert(!badHePeerNss.validFor(base5,true,true,2));
    auto badHeStreams=he5; badHeStreams.heRxMcs=0xfffe; assert(!badHeStreams.validFor(base5,true,true,2));
    auto badVhtPeerNss=vht; badVhtPeerNss.vhtTxMcs=0xfffe; assert(!badVhtPeerNss.validFor(base5,true,true,2));
    auto badHtNss=ht; badHtNss.htMcs[1]=0xff; assert(!badHtNss.validFor(base5,true,true,2));
    auto badHole=he2; badHole.heRxMcs=0xffcc; assert(!badHole.validFor(base2,true,true,2));
}
}

static void rateReports() {
    // The lookup returns integer Mbps from actual TX. Truncated HE cannot reuse VHT GI.
    assert((TxRate{PhyMode::Ht,7,1,20,800}.mbps()==65));
    assert((TxRate{PhyMode::Ht,15,2,40,400}.mbps()==300));
    assert((TxRate{PhyMode::Vht,9,2,80,400}.mbps()==866));
    assert((TxRate{PhyMode::Vht,9,2,80,800}.mbps()==780));
    assert((TxRate{PhyMode::He,11,2,80,800}.mbps()==1200));
    assert((TxRate{PhyMode::He,11,2,80,1600}.mbps()==1134));
    assert((TxRate{PhyMode::He,11,2,80,3200}.mbps()==1020));
    assert(!(TxRate{PhyMode::He,11,2,80,400}.mbps()));
    assert(!(TxRate{PhyMode::He,12,2,80,800}.mbps()));
    assert(!(TxRate{PhyMode::Vht,10,1,80,400}.mbps()));
    assert(!(TxRate{PhyMode::Ht,7,1,80,800}.mbps()));
    assert(!(TxRate{PhyMode::Ht,7,2,20,800}.mbps()));
    assert(!(TxRate{PhyMode::Ht,8,1,20,800}.mbps()));
}

int main() {
    rateReports();
    leaseEvidence();
    parse();
    extendedBssAndPhy();
    puts("DHCP lease, address consistency, Apple join parsing, extended BSS and regional channel checks passed");
}

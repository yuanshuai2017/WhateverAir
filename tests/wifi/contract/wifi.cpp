#include "wlan.hpp"
#include "phy_sample.hpp"
#include "bridge/port.hpp"
#include <cstdio>

using namespace wlan;

int main() {
    {
        // At equal bandwidth and stream count, the device still advertises LDPC and RX STBC for single-stream HT20.
        uint8_t ie[28]{};
        assert(wa_wifi_offer(&fullPhy,45,2,20,1,ie,sizeof ie));
        assert(ie[2]==0x2c && !ie[3]);
        assert(wa_wifi_offer(&asymmetricPhy,45,2,20,1,ie,sizeof ie));
        assert(ie[2]==0x2d && ie[3]==1);
        auto modes=fullPhy;
        modes.ht20[0]=0;
        assert(wa_wifi_offer(&modes,45,2,20,1,ie,sizeof ie) && !ie[2] && !ie[3]);
        modes.htEnabled=0;
        assert(!wa_wifi_offer(&modes,45,2,20,1,ie,sizeof ie));
        modes.htEnabled=1;
        modes.ht40[0]=0x026f;
        modes.vhtFlags=0x33800230;
        assert(wa_wifi_offer(&modes,45,5,40,1,ie,sizeof ie) && ie[3]==1);
        assert(wa_wifi_offer(&modes,191,5,80,1,ie,14) && (ie[3]&7)==1);
        assert(wa_wifi_offer(&modes,191,5,80,2,ie,14) && (ie[3]&7)==2);
    }
    {
        Wmm w{};
        auto decode=[&](const Bytes &ie) { return wa_wifi_wmm(ie.data(),ie.size(),&w); };
        auto param=wmmParams();
        assert(decode(param)==2 && w.active && w.count==3);
        assert(w.ac[0].cwMin==15 && w.ac[0].cwMax==1023 && w.ac[0].aifs==3 &&
               w.ac[1].aifs==7 && w.ac[2].txop==94 && w.ac[3].txop==47);
        assert(decode({221,7,0,80,242,2,0,1,0})==1 && !w.active);
        assert(!decode({221,7,0,80,242,1,0,1,0}));
        assert(!decode({221,7,0,80,242,2,0,2,0}));
        auto duplicate=param;
        duplicate.insert(duplicate.end(),param.begin(),param.end());
        assert(!decode(duplicate) && !w.active);
        // The conflict appears only on the fourth AC. Never return the first three entries or parameters from the previous negotiation.
        auto last=param;
        last[22]=last[10];
        assert(decode(param)==2 && !decode(last) && !w.active && !w.count);
        for (const auto &ac:w.ac) assert(!ac.cwMin && !ac.cwMax && !ac.txop && !ac.aifs && !ac.acm);
        for (unsigned n=0;n<param.size();++n) {
            Bytes partial(param.begin(),param.begin()+n);
            assert(!decode(partial) && !w.active);
        }
        for (auto offset:{2,4,5,6,7,10,11}) {
            auto bad=param;
            bad[offset]=0xff;
            if (offset==10) bad[10]=0x02;
            if (offset==11) bad[11]=0x23;
            assert(!decode(bad) && !w.active);
        }
        param[10]=0x71;
        param[11]=0xff;
        param[12]=0x34;
        param[13]=0x12;
        assert(decode(param)==2 && w.ac[3].acm && w.ac[3].aifs==2 &&
               w.ac[3].cwMax==32767 && w.ac[3].txop==0x1234);
        param[11]=0xa0;
        assert(!decode(param) && !w.active);
    }
    Profile p{};
    Replay replay{};
    Security meta{};
    uint8_t out[2048]{};
    auto profile = [&](const Bytes &v) {
        return wa_wifi_profile(v.data(),v.size(),161,-49,&p);
    };
    auto read = [&](const Bytes &v) {
        return wa_wifi_read(&p,local,v.data(),v.size(),&meta,&replay,out,sizeof out);
    };
    auto plain = beacon(161,false);
    assert(profile(plain) && p.protection == Protection::Open && !p.rsnBytes &&
           p.dtim == 2 && p.rates == 0xff0 && p.basicRates == 0x150 && p.length == 4 && !memcmp(p.name,"test",4));
    auto low=beacon(6,false);
    assert(wa_wifi_profile(low.data(),low.size(),6,-49,&p) && p.protection==Protection::Open);
    assert(p.rates==0xfff && p.basicRates==15);
    low[44]=0xff;
    assert(wa_wifi_profile(low.data(),low.size(),6,-49,&p) && p.protection==Protection::Other);
    auto secure = beacon(161,true);
    for (auto pair : {std::pair{3,2}, {7,1}, {7,5}, {7,8}, {13,2}, {19,8}, {20,64}}) {
        auto bad = secure;
        bad[plain.size()+pair.first] = pair.second;
        assert(profile(bad) && p.protection == Protection::Other);
    }
    // WPA2-Personal mixed-mode APs with Pairwise CCMP-128 + Group TKIP (including WPA1 IE +
    // Pairwise [TKIP, CCMP] list) must be accepted and echoed with Group TKIP in AssocReq.
    {
        auto tkipGroup = secure;
        tkipGroup[plain.size()+7] = 2; // Group cipher = TKIP (00:0f:ac:02)
        assert(profile(tkipGroup) && p.protection == Protection::Personal && !p.transition);
        uint8_t expectedRsn[sizeof rsn];
        memcpy(expectedRsn, rsn, sizeof rsn);
        expectedRsn[7] = 2;
        const auto tkipSize = wa_wifi_manage_wide(&p,local,Action::Associate,17,&fullPhy,20,1,false,false,out,sizeof out);
        assert(tkipSize && !memcmp(out+tkipSize-sizeof expectedRsn,expectedRsn,sizeof expectedRsn));

        // Mixed WPA1+WPA2 beacon: Pairwise [TKIP, CCMP] + Group TKIP + trailing WPA1 vendor IE.
        auto wpaMixed = tkipGroup;
        wpaMixed[plain.size()+1] += 4;
        wpaMixed[plain.size()+8] = 2;
        wpaMixed.insert(wpaMixed.begin()+plain.size()+10, {0,15,172,2});
        const uint8_t wpa1Ie[] = {221,22,0,80,242,1,1,0,0,80,242,2,1,0,0,80,242,2,1,0,0,80,242,2};
        wpaMixed.insert(wpaMixed.end(), wpa1Ie, wpa1Ie+sizeof wpa1Ie);
        assert(profile(wpaMixed) && p.protection == Protection::Personal && !p.transition);

        // Pure WPA1-only beacon (Privacy=1 + WPA1 vendor IE, no RSN IE) must stay rejected.
        auto wpa1Only = plain;
        wpa1Only[34] |= 16;
        wpa1Only.insert(wpa1Only.end(), wpa1Ie, wpa1Ie+sizeof wpa1Ie);
        assert(profile(wpa1Only) && p.protection == Protection::Other);
    }
    auto mixed = secure;
    mixed[plain.size()+1] += 4;
    mixed[plain.size()+14] = 2;
    mixed.insert(mixed.end()-2,{0,15,172,8});
    assert(profile(mixed) && p.protection == Protection::Personal && p.transition == 1);
    auto downgrade = plain;
    downgrade[34] |= 16;
    assert(profile(downgrade) && p.protection == Protection::Other);
    auto duplicate = secure;
    duplicate.insert(duplicate.end(),rsn,rsn+sizeof rsn);
    assert(profile(duplicate) && p.protection == Protection::Other);
    assert(profile(secure) && p.protection == Protection::Personal && !p.transition);
    assert(wa_wifi_manage_wide(&p,local,Action::Auth,0xfff,&fullPhy,20,1,false,false,out,30) == 30 && out[0]==0xb0);
    assert(!wa_wifi_manage_wide(&p,local,Action::Auth,0,&fullPhy,20,1,false,false,out,29));
    const auto size = wa_wifi_manage_wide(&p,local,Action::Associate,17,&fullPhy,20,1,false,false,out,sizeof out);
    assert(size && !memcmp(out+size-sizeof rsn,rsn,sizeof rsn));
    Bytes initial(out,out+size);
    const auto again=wa_wifi_manage_wide(&p,local,Action::Associate,17,&fullPhy,20,1,false,false,out,sizeof out,router);
    assert(again==size+6 && out[0]==0x20 && !memcmp(out+28,router,6));
    assert(!memcmp(out+1,initial.data()+1,27) && !memcmp(out+34,initial.data()+28,size-28));
    auto auth = frame(ap,local,0xb0);
    auth.insert(auth.end(),{0,0,2,0,0,0});
    assert(read(auth).kind == Received::Auth);
    auth[10] ^= 1;
    assert(read(auth).kind == Received::Skip);
    auto assoc = frame(ap,local,0x10);
    assoc.insert(assoc.end(),{0,0,0,0,8,0xc0});
    auto reply = read(assoc);
    assert(reply.kind==Received::Associate && reply.aid==8 && !reply.status);
    assoc[0]=0x30;
    assert(read(assoc).kind==Received::Associate && read(assoc).aid==8);
    assoc[0]=0x10;
    assoc[28] = 0;
    assert(read(assoc).kind == Received::Skip);
    auto plainKey = data(ap,local,true,false);
    plainKey.insert(plainKey.end(),{2,3,0,0});
    assert(read(plainKey).kind == Received::Key);
    auto rx = data(ap,local,false,false);
    rx.insert(rx.end(),{1,2,3});
    assert(read(rx).kind == Received::Skip);
    rx[1] |= 0x40;
    meta = {1,1,0,1,0,{}};
    assert(read(rx).kind == Received::Skip);
    assert(wa_wifi_installed(&replay,false,0,0));
    reply = read(rx);
    assert(reply.kind == Received::Data && reply.bytes == 17 && out[16] == 3);
    assert(!memcmp(out,local,6) && !memcmp(out+6,router,6) && out[13] == 6);
    assert(read(rx).kind == Received::Skip);
    auto qos = data(ap,local,false,true,7);
    assert(read(qos).kind == Received::Data && read(qos).kind == Received::Skip);
    qos[24] = 128;
    meta.pn = 2;
    assert(read(qos).kind == Received::Skip);
    rx[10] ^= 2;
    assert(read(rx).kind == Received::Skip);
    auto gtk = data(ap,group,false,true);
    meta.key = 1;
    assert(read(gtk).kind == Received::Skip && wa_wifi_installed(&replay,true,1,2));
    assert(read(gtk).kind == Received::Skip);
    meta.pn = 3;
    assert(read(gtk).kind == Received::Data && read(gtk).kind == Received::Skip);
    assert(wa_wifi_installed(&replay,true,2,0));
    meta.pn = 20;
    assert(read(gtk).kind == Received::Skip);
    meta.key = 2; meta.pn = 1;
    assert(read(gtk).kind == Received::Data);
    uint8_t eth[64]{};
    memcpy(eth,router,6);
    memcpy(eth+6,local,6);
    eth[12] = 8;
    assert(!wa_wifi_send(&p,local,eth,64,false,false,0,out,sizeof out));
    assert(wa_wifi_send(&p,local,eth,64,false,true,0,out,sizeof out) == 82);
    assert(out[1]==0x41 && !memcmp(out+4,ap,6) && !memcmp(out+16,router,6));
    eth[12] = 136; eth[13] = 142;
    assert(!wa_wifi_send(&p,local,eth,64,false,true,0,out,sizeof out));
    for (auto &sample : {secure, assoc, plainKey, gtk, qos, mixed}) {
        for (size_t n=0; n<sample.size(); ++n) {
            Bytes prefix(sample.begin(),sample.begin()+n);
            profile(prefix);
            read(prefix);
            for (unsigned v=0; v<=255; ++v) {
                Bytes mutated = sample;
                mutated[n] = v;
                profile(mutated);
                read(mutated);
            }
        }
    }
    puts("Open, RSN, management frames, both encapsulation directions, identity and CCMP replay checks across unicast, multicast and priorities passed");
    {
        // Cover HE80 with trailing PPE padding and all-zero basic_mcs, HE fallback to VHT, 2.4 GHz HE40 without VHT and local capability advertisement.
        auto b5=beacon(161,true);
        const auto he5=he80(161,155,27,0xfffa,0xfffa,4,1023,0x0000,4);
        const auto qos=wmmParams();
        b5.insert(b5.end(),he5.begin(),he5.end());
        b5.insert(b5.end(),qos.begin(),qos.end());
        Profile p5{};
        assert(wa_wifi_profile(b5.data(),b5.size(),161,-42,&p5) && p5.offer.heValid && p5.offer.vhtValid);
        assert(p5.offer.heBssColor==27 && p5.offer.heWidth==80);
        const auto assocLen=wa_wifi_manage_wide(&p5,local,Action::Associate,17,&fullPhy,80,2,true,true,out,sizeof out);
        assert(assocLen>0);
        auto permitAll=[](const void *,uint32_t) { return true; };
        LinkPhy negotiated{};
        wa_wifi_negotiate(&p5.offer,b5.data()+36,b5.size()-36,ChannelSpec(161).packed(),&fullPhy,80,2,true,true,permitAll,nullptr,&negotiated);
        assert(negotiated.he() && negotiated.vht() && negotiated.operating()==ChannelSpec(5,161,155,80));
        assert(negotiated.streams==2 && negotiated.bssColorEnabled() && negotiated.bssColorValue()==27);
        assert(negotiated.peerRxNss==2);

        // Keep the peer and bandwidth fixed. Change only local TX capabilities and read all three association request IEs independently.
        const auto n=wa_wifi_manage_wide(&p5,local,Action::Associate,19,&asymmetricPhy,
                                         80,2,true,true,out,sizeof out);
        assert(n==assocLen);
        unsigned checked=0;
        for (unsigned off=28;off<n;) {
            assert(n-off>=2 && unsigned(out[off+1])+2<=n-off);
            const auto *ie=out+off;
            if (ie[0]==45) {
                assert(ie[1]==26 && !(ie[2]&128));
                checked|=1;
            } else if (ie[0]==191) {
                assert(ie[1]==12 && !(ie[2]&128) && ie[6]==0xfa && ie[10]==0xf5);
                checked|=2;
            } else if (ie[0]==255 && ie[1] && ie[2]==35) {
                assert(ie[1]==22 && !(ie[11]&4) && ie[20]==0xfa && ie[22]==0xf5);
                checked|=4;
            }
            off+=ie[1]+2;
        }
        assert(checked==7);
        wa_wifi_negotiate(&p5.offer,b5.data()+36,b5.size()-36,ChannelSpec(161).packed(),
                          &asymmetricPhy,80,2,true,true,permitAll,nullptr,&negotiated);
        assert(negotiated.he() && negotiated.heRxMcs==0xfffa && negotiated.heTxMcs==0xfff5);
        assert(negotiated.vhtRxMcs==0xfffa && negotiated.vhtTxMcs==0xfff5);
        // Peer RX STBC requires local TX STBC. Peer TX STBC requires only local RX STBC.
        assert((negotiated.vhtCap&0x780)==0x80 && (negotiated.hePhy[2]&12)==4);
        assert(!(negotiated.heMac[3]&2) && !negotiated.heMac[4] && !negotiated.hePhy[6]);
        assert(negotiated.htAmpdu==0x12 && negotiated.hePeDuration==4 && negotiated.heBssColor==27);
        auto apCaps=he80(161,155);
        apCaps[2]|=128;
        apCaps[3]=1;
        apCaps.insert(apCaps.end(),qos.begin(),qos.end());
        const auto initial=p5.offer;
        auto offer=initial;
        offer.htCap|=0x180;
        auto bind=[&](const LocalPhy &card,unsigned width,unsigned chains) {
            wa_wifi_negotiate(&offer,apCaps.data(),apCaps.size(),ChannelSpec(161).packed(),
                              &card,width,chains,true,true,permitAll,nullptr,&negotiated);
        };
        bind(asymmetricPhy,80,1);
        assert(negotiated.he() && negotiated.streams==1 && (negotiated.htCap&0x380)==128);
        assert((negotiated.vhtCap&0x780)==128 && (negotiated.hePhy[2]&12)==4);
        auto minimal=asymmetricPhy;
        minimal.ht40[1]=2;
        minimal.vhtFlags=0;
        minimal.heMac[0]=0;
        minimal.hePhy[1]=minimal.hePhy[2]=0;
        bind(minimal,80,2);
        assert(negotiated.he() && negotiated.htCap==0xe && negotiated.htAmpdu==0x12);
        assert(!(negotiated.vhtCap&0x7b0) && !negotiated.hePhy[1] && !negotiated.hePhy[2]);
        assert(!negotiated.heMac[0] && !negotiated.hePhy[3] && !(negotiated.hePhy[9]&12));
        minimal.htEnabled=0;
        bind(minimal,80,2);
        assert(!negotiated.active());
        bind(fullPhy,40,2);
        assert(negotiated.he() && negotiated.operating().widthMHz==20 && !(negotiated.hePhy[0]&4));
        auto force40=[](const void *,uint32_t packed) { return ChannelSpec::unpack(packed).widthMHz<=40; };
        wa_wifi_negotiate(&offer,apCaps.data(),apCaps.size(),ChannelSpec(161).packed(),
                          &fullPhy,80,2,true,true,force40,nullptr,&negotiated);
        assert(negotiated.he() && negotiated.operating().widthMHz==40 && (negotiated.hePhy[0]&4));
        auto txOnly=fullPhy;
        txOnly.ht40[1]&=uint16_t(~0x300);
        txOnly.vhtFlags&=~0x700u;
        txOnly.hePhy[2]&=uint8_t(~8u);
        bind(txOnly,80,2);
        assert((negotiated.htCap&0x380)==0x100 && (negotiated.vhtCap&0x780)==0x100 &&
               (negotiated.hePhy[2]&12)==8);

        // Removing HE from the response falls back to VHT80.
        auto respVht=vht80(161,155);
        respVht.insert(respVht.end(),qos.begin(),qos.end());
        wa_wifi_negotiate(&p5.offer,respVht.data(),respVht.size(),ChannelSpec(161).packed(),&fullPhy,80,2,true,true,permitAll,nullptr,&negotiated);
        assert(!negotiated.he() && negotiated.vht() && negotiated.operating()==ChannelSpec(5,161,155,80));
        assert(negotiated.peerRxNss==2);

        // 2.4 GHz HE40 carries no VHT fields.
        auto b2=beacon(1,true);
        const auto he2=he40_2g(1,19,0xfffa,0xfffa,2,512,0x0000);
        b2.insert(b2.end(),he2.begin(),he2.end());
        b2.insert(b2.end(),qos.begin(),qos.end());
        Profile p2{};
        assert(wa_wifi_profile(b2.data(),b2.size(),1,-45,&p2) && p2.offer.heValid && !p2.offer.vhtValid);
        wa_wifi_negotiate(&p2.offer,b2.data()+36,b2.size()-36,ChannelSpec(1).packed(),&fullPhy,80,2,true,true,permitAll,nullptr,&negotiated);
        assert(negotiated.he() && !negotiated.vht() && negotiated.operating()==ChannelSpec(2,1,3,40));
        assert(negotiated.streams==2 && negotiated.bssColorValue()==19);
        assert(negotiated.peerRxNss==2);

        // Use asymmetric HE80 with peer RX 1SS / TX 2SS and BSS Color explicitly disabled (0x80).
        // Keep the stream counts for both directions distinct after narrowing the channel.
        auto bAsym=beacon(161,true);
        const auto heAsym=he80(161,155,0x80,0xfffe,0xfffa);
        bAsym.insert(bAsym.end(),heAsym.begin(),heAsym.end());
        bAsym.insert(bAsym.end(),qos.begin(),qos.end());
        Profile pAsym{};
        assert(wa_wifi_profile(bAsym.data(),bAsym.size(),161,-40,&pAsym) && pAsym.offer.heValid);
        wa_wifi_negotiate(&pAsym.offer,bAsym.data()+36,bAsym.size()-36,ChannelSpec(161).packed(),&fullPhy,80,2,true,true,permitAll,nullptr,&negotiated);
        assert(negotiated.he() && negotiated.streams==2 && negotiated.peerRxNss==1 &&
               negotiated.heTxMcs==0xfffe && negotiated.heRxMcs==0xfffa &&
               !negotiated.bssColorEnabled() && !negotiated.bssColorValue());
        auto narrowOnly=[](const void *,uint32_t packed) { return ChannelSpec::unpack(packed).widthMHz==20; };
        wa_wifi_negotiate(&pAsym.offer,bAsym.data()+36,bAsym.size()-36,ChannelSpec(161).packed(),&fullPhy,80,2,true,true,narrowOnly,nullptr,&negotiated);
        assert(negotiated.he() && negotiated.operating().widthMHz==20 &&
               negotiated.streams==2 && negotiated.peerRxNss==1);

        // Unsatisfied nonzero he_basic (3SS, 0xffea) omits HE elements from the association request and falls back to VHT80.
        auto bReq3=beacon(161,true);
        const auto he3=he80(161,155,27,0xffea,0xffea,4,1023,0xffea);
        bReq3.insert(bReq3.end(),he3.begin(),he3.end());
        bReq3.insert(bReq3.end(),qos.begin(),qos.end());
        Profile pReq3{};
        assert(wa_wifi_profile(bReq3.data(),bReq3.size(),161,-40,&pReq3) && pReq3.offer.heValid && pReq3.offer.vhtValid);
        const auto noHeLen=wa_wifi_manage_wide(&pReq3,local,Action::Associate,18,&fullPhy,80,2,true,true,out,sizeof out);
        assert(noHeLen>28);
        bool sawHeIe=false;
        for (size_t off=28; off+2<=noHeLen;) {
            const size_t len=out[off+1];
            assert(off+2+len<=noHeLen);
            if (out[off]==255 && len>=1 && out[off+2]==35) sawHeIe=true;
            off+=2+len;
        }
        assert(!sawHeIe);
        wa_wifi_negotiate(&pReq3.offer,bReq3.data()+36,bReq3.size()-36,ChannelSpec(161).packed(),&fullPhy,80,2,true,true,permitAll,nullptr,&negotiated);
        assert(!negotiated.he() && negotiated.vht() && negotiated.operating()==ChannelSpec(5,161,155,80));
        puts("HE80/HE40 passed negotiation, lenient padding and zero basic_mcs, rejection of nonzero basic_mcs, separate local TX/RX capabilities, asymmetric streams and disabled BSS Color");
    }
}

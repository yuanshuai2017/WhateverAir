#pragma once
#include "network_task.hpp"
#include "system_queries.hpp"
#include "candidates.hpp"
#include "supplement.hpp"
#include "peers.hpp"
#include "wakes.hpp"
#include "slices.hpp"
#include "visits.hpp"
#include "qos.hpp"
#include "aggregation.hpp"
#ifdef WA_AWDL
#include "direct.hpp"
#include "direct_visits.hpp"
#include "awdl_replay.hpp"
#include "field_replay.hpp"
#include "direct_speed.hpp"
#ifdef WA_EVENT_PROBE
#include "timing.hpp"
#include "action_time.hpp"
#endif
#endif

namespace {
// 25G332 Settings and WCL retain results separately. Exercise timed cleanup while disconnected.
// Do not attribute the two observed refusals to cleanup. Exclude signal and load filtering here.
template<class Backend> void candidateBeforeJoin() {
    WirelessAp low;
    Desktop<Backend> d;
    low.address=router;
    low.channel=1;
    d.access.neighbour=&low;
    struct Beacon { Bytes row; uint64_t seen=0; };
    Beacon cache[2];
    Bytes displayed;
    auto scan=[&](uint8_t channel,bool keep=true) {
        std::vector<Bytes> mailbox;
        d.request[0x54]=1;
        auto *entry=d.request.data()+0x58;
        entry[0]=1;
        entry[4]=channel;
        entry[8]=channel==1 ? 0x8a : 0x92;
        d.observations=&mailbox;
        const auto seen=d.events.size();
        assert(d.scan()==Admission::Yes);
        d.run(16);
        d.observations=nullptr;
        assert(d.events.size()==seen+mailbox.size()+1 && d.events.back()==237);
        // Allow other networks on the channel. Check only requested channels, delivery order and target.
        bool found=false;
        for (unsigned i=0;i<mailbox.size();++i) {
            const auto &bss=mailbox[i];
            assert(d.events[seen+i]==201 && bss[0x27]==channel);
            if (bss[0x26]!=4 || memcmp(bss.data()+6,"test",4) ||
                memcmp(bss.data()+0x29,channel==1 ? router : wlan::ap,6)) continue;
            found=true;
            if (keep) cache[channel==161]={bss,d.now};
            if (channel==161 && displayed.empty()) displayed=bss;
        }
        assert(found);
    };
    const auto reap=[&] {
        assert(!d.link);
        for (auto &entry:cache)
            if (!entry.row.empty() && (d.now-entry.seen)/1000000>30) entry={};
    };
    const auto select=[&] {
        assert(!displayed.empty());
        for (const auto &entry:cache) {
            const auto &bss=entry.row;
            if (bss.empty() || bss[0x26]!=displayed[0x26] ||
                memcmp(bss.data()+6,displayed.data()+6,bss[0x26]) ||
                memcmp(bss.data()+0x29,displayed.data()+0x29,6)) continue;
            d.associate(commandFor(bss.data()+0x29));
            return true;
        }
        return false;
    };
    scan(161);
    d.step(30000000);
    reap();
    assert(!cache[1].row.empty()); // Whole-second age remains 30.
    scan(1);
    d.step(1000000);
    assert(!cache[1].row.empty()); // Scanning the lower band preserves higher-band records. Wait for cleanup after threshold crossing.
    d.step(29000000);
    reap();
    assert(cache[1].row.empty() && !displayed.empty());
    scan(1);
    assert(!cache[0].row.empty() && !select()); // Lower-band results arrive first. A same-name AP cannot replace the target.
    d.step(202000);
    assert(!select());
    scan(161,false); // WCL lost this 201. Neither 237 alone nor driver cache can initiate association.
    assert(!select());
    d.run(4);
    assert(!d.ui.trace.joins && !d.access.authRequests && !low.authRequests);
    scan(161);
    const auto before=d.access.searches;
    assert(select());
    d.run(16);
    d.announce();
    assert(d.link && d.ui.trace.joins==1 && d.access.authRequests==1 && d.access.searches==before);
    network(d);
}

// System timer starts on 441 acceptance. Worker delay grants no extra 20 s.
template<class Backend> void scanDeadline() {
    Desktop<Backend> d;
    const unsigned limit=WclModel::waitSeconds(false,0,0,false)*1000000u;
    assert(d.scan()==Admission::Yes);
    d.step(limit);
    assert(d.scanReplies==std::vector<uint32_t>{0xe00002d6u} && !d.access.searches);
    assert(!d.ui.cancel());
    assert(d.scan()==Admission::Yes);
    d.step(limit-1);
    assert(d.scanReplies.size()==1 && d.access.searches==1);
    d.step(1);
    d.run(12);
    assert(d.scanReplies.size()==2 && d.scanReplies.back()==0xe00002d6u);
    assert(d.scan()==Admission::Yes);
    d.run(24);
    assert(d.scanReplies.size()==3 && !d.scanReplies.back());
}

// Both backends use one script. Constrain frontend outcomes only, leaving timing and queue depth to each backend.
template<class Backend> void scanAndConnect() {
    Desktop<Backend> d;
    const auto &trace=d.ui.trace;
    d.radio.holdScan();
    assert(d.scan()==Admission::Yes);
    d.step();
    const auto searches=d.access.searches;
    assert(searches && d.ui.cancel());
    d.run(3);
    assert(trace.cancelled==1 && trace.scanAcks==1);
    assert(d.scan()==Admission::Yes);
    d.run(3);
    assert(d.access.searches==searches && trace.scanAcks==1 && !trace.results);
    d.radio.finishScan();
    d.run(12);
    assert(trace.completed==1 && trace.scanAcks==2 && trace.visible);
    d.associate(commandFor(d.access.address));
    d.run(16);
    assert(!d.link && trace.associates==1 && !trace.connects);
    d.announce();
    assert(d.link && trace.connects==1 && trace.channel==161 && trace.authorized);
    network(d);
    d.radio.observe();
    const auto &publicInfo=d.radio.metrics;
    assert(!publicInfo.link.wmm && !publicInfo.link.htMcs && publicInfo.link.txBudget==Backend::baseDepth);
    assert(publicInfo.online && publicInfo.boots==1 &&
           publicInfo.station.links==1 && publicInfo.station.first && publicInfo.station.dhcpIn &&
           publicInfo.station.arpOut && publicInfo.generation==d.radio.publication);
    d.stop();
    d.radio.observe();
    assert(!publicInfo.online && publicInfo.stops==1 && publicInfo.station.links==1);
    assert(!trace.authorized && !d.net.active);
}

// Allow system preemption after each regular dequeue. Count only actual wakes and deliveries.
template<class Backend> void pullBatches() {
    for (const auto batch:{1u,8u}) {
        auto scenario=networkHost<Backend>();
        auto &s=*scenario;
        auto &bsd=s.bsd;
        auto &io=s.io;
        io.wakeMode=batch==1 ? StationIO::Wake::First : StationIO::Wake::Batch;
        s.connect();
        const auto bytes=echo(s.localMac,false);
        for (unsigned i=0;i<161;++i) s.submitPacket(bytes);
        bsd.service();
        assert(bsd.pending.size()==33 && bsd.stalls==1);
        Packet packet{};
        for (unsigned i=1;i<=32;++i) {
            assert(io.take(packet,true));
            bsd.service();
            assert(bsd.signals==i/batch && bsd.pending.size()==33-(i/batch)*batch);
        }
        assert(io.take(packet,true));
        bsd.service();
        assert(bsd.pending.size()==unsigned(batch>1));
        // One frame remains with regular credits exhausted. Do not await new packets, completions or timers.
        io.endBurst();
        io.endBurst();
        bsd.service();
        assert(bsd.pending.empty() && bsd.signals==32/batch+1 && bsd.freed==161);
        assert(!io.stats.busy && !io.stats.refused && io.stats.resumes==bsd.signals);
        s.sleep();
    }
}

template<class Backend> void lostWake() {
    auto scenario=networkHost<Backend>();
    auto &s=*scenario;
    s.connect();
    auto &bsd=s.bsd;
    bsd.suppressSignal=true;
    const auto packet=echo(s.localMac,false);
    for (unsigned i=0;i<257;++i) s.submitPacket(packet);
    bsd.service();
    assert(!bsd.pending.empty() && bsd.stalls==1);
    const auto pulled=bsd.pulled;
    s.tick(2*pulled);
    // Drop the signal. Polling alone cannot fetch the rest. A new enqueue restarts pulls.
    assert(bsd.signals==1 && bsd.pulled==pulled && s.access.outbound==pulled);
    s.io.snapshot();
    assert(s.io.counters.signals==1 && s.io.counters.awaiting && !s.io.counters.resumes);
    bsd.suppressSignal=false;
    s.submitPacket(packet);
    s.tick(2*(258-pulled));
    assert(bsd.pending.empty() && s.access.outbound==258);
    assert(s.io.stats.resumes==s.io.stats.pauses);
    s.sleep();
}

template<class Backend> void outputLifecycle() {
    auto scenario=networkHost<Backend>();
    auto &s=*scenario;
    auto &bsd=s.bsd;
    const auto join=commandFor(s.access.address);
    // Pairing freezes configuration. Startup failure cannot publish an interface unable to pull packets.
    assert(!StationIO::configureOutput(bsd));
    bsd.failStart=true;
    s.request([&] { assert(!s.requestJoin(join)); });
    s.tick(16);
    s.announce();
    s.tick();
    assert(s.e.snapshot.linkPending && !linkUp && !bsd.running && s.io.stats.outputErrors);
    // The OS still refuses link-up after authorization. Hold excess burst data without early delivery.
    const auto packetIn=echo(s.access.station.bytes,true);
    auto wire=data(s.access.address,packetIn.data(),false,false);
    wire.resize(30);
    wire.insert(wire.end(),packetIn.begin()+12,packetIn.end());
    const auto initial=bsd.delivered;
    for (unsigned i=0;i<63;++i) {
        wire[22]=uint8_t(i<<4);
        wire[23]=uint8_t(i>>4);
        s.injectBurst(wire,0);
    }
    s.tick(3);
    // A blocked consumer cannot spin on one ready RX descriptor and starve link retry.
    assert(task.deadline>timer && !linkUp && bsd.delivered==initial);
    bsd.failStart=false;
    s.tick(128);
    assert(!s.e.snapshot.linkPending && linkUp && bsd.running);
    assert(bsd.delivered==initial+63 && bsd.last==packetIn);
    IONetworkInterface other;
    assert(s.e.outputStart(&other)==kIOReturnNotReady);

    // The OS holds packets but bars dequeue. No ownership transfer or queue-full count for throttling.
    const auto packet=echo(s.localMac,false);
    bsd.throttle=true;
    s.queuePacket(packet);
    assert(bsd.pending.size()==1 && !bsd.pulled && !bsd.stalls && s.io.stats.noFrames==1);
    bsd.throttle=false;
    for (unsigned i=1;i<257;++i) s.submitPacket(packet);
    bsd.service();
    assert(bsd.stalls==1 && !bsd.pending.empty());
    const auto waiting=bsd.pending.size();
    // Rejoin the same network at the same address so source filtering cannot conceal session leaks.
    bsd.failStop=true;
    s.request([&] { assert(!s.requestJoin(join)); });
    s.tick(8);
    assert(!linkUp && s.e.snapshot.linkPending && bsd.running && s.access.joins==1);
    assert(bsd.pending.size()==waiting && !s.access.outbound);
    bsd.failStop=false;
    s.tick(128);
    assert(!bsd.running && bsd.pending.empty() && bsd.discarded==waiting);
    assert(!s.e.snapshot.linkPending && s.access.joins==2 && !linkUp);
    s.announce();
    s.tick(4);
    assert(linkUp && bsd.running && !s.access.outbound);
    s.transmit(packet);
    s.sleep();
}

template<class Backend> void missingFirmwareNotice() {
    auto scenario=networkHost<Backend>(true);
    auto &s=*scenario;
    const auto blob=commandFor(s.access.address);
    const auto addresses=s.e.address.read().calls, joins=s.e.association.read().calls;
    assert(!s.cached.valid() && s.readyWithoutAddress==1);
    s.request([&] {
        for (unsigned i=0;i<10;++i) assert(s.joinFromCache(blob)==kIOReturnBadArgument);
    });
    assert(s.e.address.read().calls==addresses && s.e.association.read().calls==joins);
    assert(!s.access.authRequests && !linkUp);
    s.sleep();
    s.wake();
    assert(s.cached.valid() && s.readyWithoutAddress==1);
    s.request([&] { assert(!s.joinFromCache(blob)); });
    s.tick(16);
    s.announce();
    s.tick();
    assert(s.access.station==s.cached && s.net.cached==s.cached);
    s.exercise();
    burstRecovery(s);
    s.sleep();
}

template<class Backend> void staleAddress() {
    auto scenario=networkHost<Backend>();
    auto &s=*scenario;
    const auto blob=commandFor(s.access.address);
    const auto permanent=s.cached;
    const MacAddress privateMac{{2,1,2,3,4,5}};
    assert(permanent.valid() && !(privateMac==permanent) && s.net.cached==permanent);
    s.net.deliverLink=false;
    s.request([&] { assert(!s.requestJoin(blob,privateMac.bytes)); });
    s.tick(16);
    s.announce();
    s.tick();
    // Association succeeded and the OS has the current ifnet address. IPConfiguration remains stale.
    assert(linkUp && s.access.station==privateMac && !memcmp(s.net.address,privateMac.bytes,6));
    assert(!s.net.active && !s.net.refreshes && s.net.cached==permanent);
    s.transmit(requestDhcp(s.net,1));
    assert(gatewayReply(s.access).empty());
    s.transmit(requestDhcp(s.net,3));
    assert(gatewayReply(s.access).empty() && !s.io.engine.lease.pending);
    const auto sent=s.access.outbound;
    s.queuePacket(arp(s.localMac,false));
    s.tick(2);
    assert(s.access.outbound==sent && !s.io.engine.traffic.arpTx && !s.bsd.delivered);
    // Allowing later notifications does not replay lost events. Cycle link down and up to reacquire the address.
    s.net.deliverLink=true;
    s.tick(2);
    assert(s.net.cached==permanent && !s.net.refreshes);
    s.request([&] { assert(!s.e.leave(false)); });
    s.tick(6);
    assert(!linkUp);
    s.connect();
    assert(s.net.refreshes==1 && s.net.cached==privateMac && s.access.station==privateMac);
    s.request([&] { assert(s.hardwareQuery()==permanent && s.cached==permanent); });
    s.exercise();
    s.request([&] { assert(!s.joinFromCache(blob)); });
    s.tick(24);
    assert(!linkUp && !s.net.active && s.net.cached==privateMac);
    s.announce();
    s.tick();
    assert(s.net.refreshes==2 && s.net.cached==permanent && s.access.station==permanent);
    s.exercise();
    s.sleep();
    s.wake();
    s.access.address=router;
    s.access.channel=6;
    s.connect();
    assert(s.e.menu.trace.channel==6 && s.net.refreshes==3);
    s.exercise();
    s.sleep();
}

// Hardware goes busy after regular handoff. On recovery give priority to address maintenance.
// Preserve order per class. Shutdown invalidates both unsubmitted packets.
template<class Backend> void pendingPriority() {
    auto scenario=networkHost<Backend>();
    auto &s=*scenario;
    s.connect();
    s.tick(2);
    std::vector<Bytes> received;
    s.access.capture=&received;
    const auto first=numberedEcho(s.net.cached.bytes,1);
    const auto second=numberedEcho(s.net.cached.bytes,2);
    const auto resolve=arp(s.net.cached.bytes,false);
    const auto lease=requestDhcp(s.net,1);
    s.stallRing();
    s.queuePacket(resolve);
    s.tick();
    s.queuePacket(lease);
    s.tick();
    assert(received.empty());
    s.freeRing();
    s.tick(3);
    checkPackets({resolve,lease},received);
    for (bool stop:{false,true}) {
        received.clear();
        s.stallRing();
        s.queuePacket(first);
        s.tick();
        s.queuePacket(resolve);
        s.tick();
        s.queuePacket(second);
        s.queuePacket(lease);
        s.tick();
        assert(received.empty());
        s.freeRing();
        if (stop) {
            s.sleep();
            s.wake();
            s.connect();
            s.tick(3);
            assert(received.empty());
            s.queuePacket(second);
            s.tick(2);
            checkPackets({second},received);
        } else {
            s.tick(3);
            checkPackets({resolve,lease,first,second},received);
        }
    }
    s.access.capture=nullptr;
    s.sleep();
}

// Use AP-observed data count as this round's limit. Delay only completions while air traffic continues.
template<class Backend,class Broadcast>
void delayedReturns(NetworkTask<Backend> &s,Broadcast broadcast) {
    std::vector<Bytes> sent,received;
    auto &bsd=s.bsd;
    const auto pulled=bsd.pulled;
    s.access.capture=&received;
    s.holdData();
    for (unsigned i=1;i<=80;++i) {
        sent.push_back(numberedEcho(s.net.cached.bytes,uint16_t(i)));
        s.submitPacket(sent.back());
    }
    s.tick(3);
    const auto full=received.size();
    assert(full>1 && full+3<sent.size() && bsd.pending.empty());
    s.tick(2);
    assert(received.size()==full);

    // With regular backlog, deliver both maintenance requests first. Priority completions cannot release regular data.
    auto priority=[&](const Bytes &packet) {
        const auto pos=received.size();
        assert(pos<=sent.size());
        sent.insert(sent.begin()+pos,packet);
        s.transmit(packet);
        assert(received.size()==pos+1);
    };
    priority(arp(s.net.cached.bytes,false));
    s.receive(gatewayReply(s.access));
    assert(bsd.last==arp(s.net.cached.bytes,true));
    for (unsigned type:{1,3}) {
        priority(requestDhcp(s.net,type));
        s.receive(gatewayReply(s.access));
        assert(bsd.last==dhcp(s.net.cached.bytes,type==1 ? 2 : 5));
    }

    // Gateway queries the leased address. Construct ARP reply from the system's actual request while uplink stays pending.
    const auto ask=gatewayArp();
    const auto before=bsd.delivered;
    broadcast(ask);
    assert(bsd.delivered==before+1 && bsd.last==ask);
    auto reply=arp(s.net.cached.bytes,false);
    memcpy(reply.data(),bsd.last.data()+22,6);
    memcpy(reply.data()+32,reply.data(),6);
    reply[21]=2;
    priority(reply);
    assert(!memcmp(s.access.last.data()+16,router,6) && received.size()==full+4);

    // Return one frame at a time. Leave other completions pending without waiting for a batch or overfilling.
    for (unsigned i=0;i<3;++i) {
        const auto before=received.size();
        s.completeOne();
        s.tick(2);
        assert(received.size()==before+1);
    }
    s.resumeData();
    for (unsigned i=0;i<2*sent.size() && received.size()<sent.size();++i) s.tick();
    s.tick(2);
    s.access.capture=nullptr;
    checkPackets(sent,received);
    assert(linkUp && s.net.active && bsd.pending.empty() && !s.io.stats.busy);
    assert(bsd.pulled-pulled==sent.size() && bsd.pulled==bsd.freed);
}

// Check Tahoe priority dequeue, subscriptions and concurrent pause via backend RX injection only.
template<class Backend> void queueLifecycle(SystemTask<Backend> &s) {
    Frame frame{};
    auto &io=s.io;
    frame.len=60;
    memcpy(frame.buf,router,6);
    memcpy(frame.buf+6,s.localMac,6);
    frame.buf[12]=8;
    frame.buf[13]=0;
    auto &bsd=s.bsd;
    for (unsigned i=0;i<127;++i) bsd.submit(frame);
    frame.buf[13]=6;
    bsd.submit(frame);
    frame.buf[13]=0;
    bsd.submit(frame);
    bsd.submit(frame);
    bsd.service();
    assert(bsd.pending.size()==1 && bsd.stalls==1 && bsd.pulled==129 && io.stats.peak==129);
    Packet packet{};
    assert(io.take(packet,false) && packet.id==io.active && packet.bytes[13]==6);
    assert(!io.take(packet,false) && io.normal.size()==128);
    assert(!bsd.signals);
    for (unsigned i=0;i<258 && s.access.outbound<129;++i) s.tick();
    s.tick(2);
    assert(s.access.outbound==129 && !io.normal.size() && !io.stats.busy);
    assert(bsd.pending.empty() && bsd.signals==1);
    frame.broken=true;
    bsd.submit(frame);
    frame.broken=false;
    frame.len=1519;
    bsd.submit(frame);
    bsd.service();
    assert(io.stats.malformed==2 && bsd.freed==bsd.pulled && !io.normal.size());
    auto v=data(wlan::ap,s.localMac,false,false);
    v.insert(v.end(),{0,1,2,3});
    noMemory=true;
    s.injectFrame(v);
    s.tick();
    assert(!s.bsd.delivered && io.stats.inputErrors==1);
    noMemory=false;
    s.injectFrame(v);
    s.tick();
    assert(s.bsd.delivered==1);
    // Update BSD and native subscriptions independently. Broadcast remains reachable after both clear.
    const uint8_t v6[6]={0x33,0x33,0,0,0,1}, v4[6]={1,0,0x5e,0,0,0xfb};
    assert(!io.multicastList(nullptr,1,false));
    assert(io.multicastList(v6,1,false));
    const auto deliver=[&](const uint8_t *mac) {
        auto msdu=data(wlan::ap,mac,false,false);
        msdu.insert(msdu.end(),{1,2,3,4});
        s.injectFrame(msdu);
        s.tick();
    };
    deliver(v6);
    assert(s.bsd.delivered==1);
    io.multicastMode(true);
    deliver(v6);
    assert(s.bsd.delivered==2);
    assert(io.multicastList(v4,1,true));
    io.multicastMode(false);
    deliver(v6);
    deliver(v4);
    assert(s.bsd.delivered==3);
    assert(io.multicastList(nullptr,0,true));
    deliver(v4);
    deliver(wlan::group);
    assert(s.bsd.delivered==4);
    uint8_t many[640][6]{};
    for (unsigned i=0;i<640;++i) {
        many[i][0]=1; many[i][4]=i>>8; many[i][5]=uint8_t(i);
    }
    assert(io.multicastList(many,640,false));
    io.multicastMode(true);
    for (auto &mac:many) assert(io.subscribedTo(mac));
    assert(io.multicastList(nullptr,0,false) && !io.subscribedTo(many[320]));
    // Sleep during handoff. stop waits for the callback, which must never wait for the device task.
    frame.len=60;
    for (unsigned i=0;i<240;++i) bsd.submit(frame);
    std::atomic<bool> inside{false};
    const auto rejected=io.stats.refused;
    bsd.afterDequeue=[&] {
        std::unique_lock lock(bsd.mutex);
        inside=true;
        bsd.idle.wait(lock,[&] { return !bsd.running; });
    };
    std::thread sender([&] { bsd.service(); });
    while (!inside.load()) std::this_thread::yield();
    s.sleep();
    sender.join();
    bsd.afterDequeue={};
    assert(!io.take(packet,true) && !bsd.running && bsd.pending.empty() && bsd.freed==bsd.pulled);
    assert(io.stats.refused>rejected && io.stats.refused-rejected+bsd.discarded==240);
}

// Distinguish scan end, RF return and disconnect. Never send old packets on a new link.
template<class Backend> void leaveWhileAway() {
    for (bool peer:{false,true}) {
        Desktop<Backend> d;
        const auto &t=d.ui.trace;
        const auto join=commandFor(d.access.address);
        d.associate(join);
        d.run(14);
        d.announce();
        assert(d.link);
        const auto sent=d.access.outbound, scans=d.access.searches;
        d.radio.holdScan();
        assert(d.scan()==Admission::Yes);
        d.step();
        assert(d.access.searches>scans);
        auto packet=echo(d.localMac,false);
        assert(d.packets.put(d.link,packet.data(),unsigned(packet.size())));
        if (peer) {
            auto deauth=frame(d.access.address,d.localMac,0xc0);
            deauth.insert(deauth.end(),{3,0});
            d.injectFrame(deauth);
        } else d.ui.leave(false);
        d.run(3);
        assert(t.scanAcks==1 && t.cancelled==1 && !t.completed && d.access.outbound==sent);
        assert(!d.machine->idle());
        d.radio.finishScan();
        d.run(10);
        assert(!d.link && !d.ui.current() && !d.packets.size() && d.machine->idle());
        assert(t.lastCause==unsigned(peer ? Cause::PeerLeft : Cause::Requested));
        assert(t.scanAcks==1 && d.access.outbound==sent);
        d.associate(join);
        d.run(14);
        d.announce();
        assert(d.link && t.connects==2 && d.access.outbound==sent);
        network(d);
    }
}

// Device loss cancels accepted scans, ends the association and permits restart.
template<class Backend> void faultWhileAway() {
    auto scenario=networkHost<Backend>();
    auto &s=*scenario;
    s.connect();
    timer+=250000000; // After the new link completes home service, inject device loss while off channel.
    const auto &t=s.e.menu.trace;
    const auto boots=s.attempts, scans=s.access.searches, acks=t.scanAcks;
    s.holdScan();
    s.requestScan();
    s.tick(2);
    assert(s.access.searches>scans && t.scanAcks==acks);
    s.loseDevice();
    timer+=1100000000;
    s.tick();
    assert(!s.io.runtime && !linkUp && !s.e.announced && !s.blocked);
    s.tick(2);
    assert(s.io.runtime && s.attempts==boots+1 && s.e.announced && !s.e.menu.current());
    assert(t.scanAcks==acks+1 && t.scans==t.scanAcks && !t.completed);
    s.requestScan();
    s.tick(16);
    assert(t.completed==1 && t.scanAcks==acks+2 && t.visible);
    s.connect();
    s.transmit(echo(s.localMac,false));
    s.sleep();
}

template<class Backend> void descriptionContract() {
    auto scenario=networkHost<Backend>();
    auto &s=*scenario;
    const auto original=s.description();
#ifdef WA_HE80
    assert(original.enabled.streams==2 && original.enabled.widthMHz==80 &&
           original.enabled.he && original.hardware.he &&
           original.enabled.bands==(RadioDescription::Ghz2|RadioDescription::Ghz5));
    assert(original.permits(s.region,ChannelSpec{5,161,161,20}));
    assert(original.permits(s.region,ChannelSpec{5,161,155,80}));
#elif defined(WA_VHT80)
    assert(original.enabled.streams==2 && original.enabled.widthMHz==80 && !original.enabled.he &&
           original.enabled.bands==(RadioDescription::Ghz2|RadioDescription::Ghz5));
    assert(original.permits(s.region,ChannelSpec{5,161,161,20}));
    assert(original.permits(s.region,ChannelSpec{5,161,155,80}));
#else
    assert(original.enabled.streams==1 && original.enabled.widthMHz==20 && !original.enabled.he &&
           original.enabled.bands==(RadioDescription::Ghz2|RadioDescription::Ghz5));
    // Hide features supported only by silicon or valid only on a previous link.
    assert(original.permits(s.region,ChannelSpec{5,161,161,20}));
    assert(!original.permits(s.region,ChannelSpec{5,161,155,80}));
#endif
    assert(!original.permits(s.region,ChannelSpec{6,1,1,20}));
    assert(!original.permits(s.region,ChannelSpec{5,52,52,20}));
    assert(!original.permits(s.region,ChannelSpec{2,1,3,20}));
    auto changed=original;
    changed.enabled.widthMHz=160;
    assert(!changed.permits(s.region,ChannelSpec{5,36,50,160}));
    changed=original;
    changed.enabled.wpa2Personal=false;
    changed.enabled.ccmp128=false;
    changed.enabled.he=false;
    changed.controls.limitedWindow=0;
    struct Message { uint32_t version; uint8_t capabilities[21]; } reply;
#ifdef WA_AWDL
    constexpr uint8_t discovery=1;
#else
    constexpr uint8_t discovery=0;
#endif
    memset(&reply,0xff,sizeof reply);
    capabilityMessage(reply,changed);
    assert(reply.version==1);
    for (unsigned i=0;i<sizeof reply.capabilities;++i)
        assert(reply.capabilities[i]==(i==3 ? 0x20 : i==4 ? discovery : i==5 ? 0xc0 : 0));
    changed.enabled.ccmp128=true;
    memset(&reply,0xff,sizeof reply);
    capabilityMessage(reply,changed);
    assert(reply.version==1 && reply.capabilities[0]==0x08 && reply.capabilities[1]==0x00);
    changed.enabled.wpa2Personal=true;
    memset(&reply,0xff,sizeof reply);
    capabilityMessage(reply,changed);
    // 25G332 Apple80211Associate2 requires CAP_TKIP (bit 1) alongside CAP_AES_CCM (bit 3) for WPA2-PSK
    // mixed-mode (Pairwise CCMP + Group TKIP) while keeping CAP_WPA (bit 13) clear to reject WPA1-only APs.
    assert(reply.version==1 && reply.capabilities[0]==0x0a && reply.capabilities[1]==0x40);
    changed.enabled.wpa2Personal=false;
    changed.enabled.ccmp128=false;
    changed.enabled.he=true;
    memset(&reply,0xff,sizeof reply);
    capabilityMessage(reply,changed);
    assert(reply.version==1);
    for (unsigned i=0;i<sizeof reply.capabilities;++i)
        assert(reply.capabilities[i]==(i==3 ? 0x20 : i==4 ? discovery : i==5 ? 0xc0 : i==17 ? 0x80 : 0));
    for (const uint8_t enabled:{RadioDescription::Ghz2,RadioDescription::Ghz5}) {
        auto single=changed;
        single.enabled.bands=enabled;
        capabilityMessage(reply,single);
        assert(!reply.capabilities[3] && !reply.capabilities[7] && !reply.capabilities[9]);
    }
    changed.hardware.he=false;
    assert(!canPublish(changed));
    changed=original;
    changed.enabled.wpa2Personal=true;
    changed.enabled.ccmp128=false;
    assert(!canPublish(changed));
    changed=original;
    changed.hardware.bands|=RadioDescription::Ghz6;
    changed.hardware.streams=2;
    assert(canPublish(changed));
    changed.enabled.bands|=RadioDescription::Ghz6;
    assert(!canPublish(changed) && !s.identify(changed));
    changed=original;
    changed.enabled.widthMHz=160;
    assert(!canPublish(changed));
    changed=original;
    changed.enabled.streams=3;
    assert(!canPublish(changed));
    changed=original;
    changed.identity.vendor="Changed";
    assert(!s.identify(changed) && original.same(s.description()));
    s.sleep();
    s.wake();
    assert(original.same(s.description()));
    s.sleep();
}

template<class Backend> void ipNotificationOrder() {
    auto model=networkHost<Backend>();
    auto &s=*model;
    s.rejectCurrentBss=true;
    s.connect();
    s.tick(8);
    assert(!s.committedBss && !s.e.fastLane.read().calls && !linkUp && !s.waitingForIp);
    s.rejectCurrentBss=false;
    s.connect();
    const auto old=s.ipRound;
    assert(s.waitingForIp && !s.reportIp(old,IpResult::Waiting));
    s.tick(16);
    assert(!s.e.linkDone.read().calls);
    s.sleep();
    assert(!s.reportIp(old,IpResult::Dhcp));
    s.wake();
    s.connect();
    assert(s.waitingForIp && s.ipRound!=old && !s.reportIp(old,IpResult::Manual));
    assert(!s.e.linkDone.read().calls && s.reportIp(s.ipRound,IpResult::V6));
    assert(s.ipResult==IpResult::V6 && s.e.linkDone.read().calls==1);
    s.sleep();
    puts("Independent current BSS, association and IP updates. Stale link notifications rejected after wake");
}

template<class Backend> void systemScanState() {
    auto model=networkHost<Backend>();
    auto &s=*model;
    auto &w=s.wcl;
    apple80211ScanRequest r{};
    for (unsigned n:{0,20,21}) {
        assert(w.waitSeconds(false,n,100,false)==20 && w.waitSeconds(true,n,99,false)==20);
        assert(w.waitSeconds(true,n,100,false)==(n==20 ? 20u : 60u));
        assert(w.waitSeconds(true,n,100,true)==(n==20 ? 30u : 70u));
    }
    s.request([&] {
        const uint32_t home[]={110,45};
        assert(s.e.configureScan(nullptr,8)==kIOReturnBadArgument);
        assert(s.e.configureScan(home,7)==kIOReturnBadArgument);
        assert(!s.e.configureScan(home,sizeof home));
    });
    assert(w.makeScan(r,{161},1,false) && r.data[0x40]==1 && r.data[0x48]==40);
    assert(w.makeScan(r,{161},2,true) && r.data[0x40]==2 && r.data[0x48]==20 &&
           r.data[0x4c]==110 && r.data[0x50]==45);
    auto profile=w;
    profile.caps[11]&=~1;
    assert(!profile.makeScan(r,{161},7,true) && !profile.makeScan(r,{161},8,true));
    profile.caps[11]|=1;
    assert(profile.makeScan(r,{161},7,true) && r.data[0x40]==3);
    assert(profile.makeScan(r,{161},8,true) && r.data[0x40]==4);
    r.data[0x44]=0x10;
    s.request([&] { assert(s.e.scan(&r)==kIOReturnUnsupported); });
    assert(s.scanStatus.empty() && !s.access.searches);
    // Generate both conditional requests independently without assuming advertised LPSC.
    for (unsigned special:{7,8}) {
        assert(profile.makeScan(r,{161},special,false));
        const auto old=s.access.searches,rows=s.scanResults;
        s.request([&]{assert(!s.e.scan(&r));});
        s.tick(16);
        assert(s.access.searches>old && s.scanResults>rows && s.scanStatus.size()==special-6 &&
               !s.scanStatus.back());
    }
    s.requestScan({161});
    s.tick(16);
    assert(w.neighbours.size() && s.scanStatus.size()==3 && !s.scanStatus.back());
    // Settings may retain old entries. Check 201 accepted by the kernel when selecting.
    const auto target=std::find_if(w.neighbours.begin(),w.neighbours.end(),[](const auto &p) {
        return p.row[0x26]==4 && !memcmp(&p.row[6],"test",4) && p.row[0x27]==161;
    });
    assert(target!=w.neighbours.end());
    const auto shown=target->row;
    assert(w.find(shown));
    const auto at=w.find(shown)->signalTime;
    assert(w.find(shown)->onChannel);
    auto near=shown;
    near[0x40]|=0x40;
    memset(&near[0x30],0xff,4);
    near[0x30]=uint8_t(-51);
    w.beacon(near,at+1);
    auto far=near;
    far[0x40]&=~0x40;
    far[0x30]=uint8_t(-82);
    w.beacon(far,at+10000001);
    assert(w.find(shown)->rssi==-51);
    w.beacon(far,at+11000001);
    assert(w.find(shown)->rssi==-82);
    w.reap(at+41000001,{});
    assert(w.find(shown));
    w.reap(at+42000001,{});
    assert(!w.find(shown));
    timer+=42000001000ULL;
    assert(!s.associations && !s.access.authRequests);
    s.requestScan({161});
    s.tick(16);
    const auto *choice=w.find(shown);
    assert(choice);
    const auto join=commandFor(choice->row.data()+0x29);
    s.request([&]{assert(!s.requestJoin(join));});
    for (unsigned step=0; step<40 && !s.associations; ++step) s.tick();
    s.announce();
    s.tick();
    assert(s.access.authRequests==1 && s.access.joins==1 && s.associations==1);
    assert(linkUp);
    assert(s.waitingForIp);
    s.exercise();
    s.sleep();
}

// 25G332 accepts SET 51 first. GET 51 and channels must agree by event 11.
template<class Backend> void countryChanges() {
    auto model=networkHost<Backend>();
    auto &s=*model;
    auto &e=s.e;
    auto read=[&] {
        apple80211_country_code_data reply{};
        assert(!e.countryCode(&reply) && reply.version==1 && !reply.cc[2] && !reply.cc[3]);
        return reply;
    };
#ifdef WA_AWDL
    unsigned virtualNotices=0;
    e.direct.sink.context=&virtualNotices;
    e.direct.sink.event=[](void *ctx,unsigned event,void *bytes,size_t n) {
        assert(event==11 && !bytes && !n);
        ++*static_cast<unsigned *>(ctx);
        return true;
    };
#endif
    auto change=[&](const char *input,const char *expected) {
        const auto notices=s.countryEvents;
        const auto before=read();
        const char code[]={input[0],input[1]};
        s.request([&] {
            assert(e.setCountry(1,code)==kIOReturnSuccess);
            assert(!memcmp(before.cc,read().cc,2) && posted.empty());
        });
        s.tick(2);
        assert(!memcmp(read().cc,expected,2));
        assert(s.countryEvents==notices+unsigned(memcmp(before.cc,expected,2)!=0));
    };
    change("US","US");
    // 25G332 WiFiLocaleManager recognizes only special codes such as XZ as default.
    change("xz","XZ");
    change("00","XZ");
    // Observed five and nine matching region reports on cold boots. Scan results alone cannot authorize a domain change.
    const auto waiting=read();
    auto &host=s.wcl;
    assert(!host.localeFromScan(waiting.cc,{"CN","CN"}));
    assert(!host.localeFromScan(waiting.cc,{"CN","JP","CN","JP"}));
    const auto *selected=host.localeFromScan(waiting.cc,{"CN","CN","CN","CN","CN"});
    assert(selected && !memcmp(selected,"CN",2) && !memcmp(read().cc,"XZ",2));
    change(selected,"CN");
    assert(!host.localeFromScan(read().cc,{"JP","JP","JP"}));
    change("cn","CN");
    assert(e.map().permits(149));
    change("JP","JP");
    assert(!e.map().permits(149));
    change("US","US");
    change("X2","GB");
    change("X3","JP");
    change("XB","CA");
    change("X0","US");
    change("XA","US");
    s.request([&] {
        const char bad[]={'X','9'}, good[]={'C','N'};
        assert(e.setCountry(1,bad)==kIOReturnBadArgument);
        assert(e.setCountry(0,good)==kIOReturnBadArgument);
        apple80211_country_channel_data query{1,0,{'x','3'},{}};
        assert(!e.countryChannels(&query) && query.version==1 && query.num_channels>0);
        bool first=false;
        for (unsigned i=0;i<query.num_channels;++i) {
            auto &ch=query.supported_channels[i];
            assert(ch.version==1 && ch.channel!=149);
            if (ch.channel==36) first=ch.flags&APPLE80211_C_FLAG_ACTIVE;
        }
        assert(first && !memcmp(read().cc,"US",2));
        query.cc[0]='!';
        assert(e.countryChannels(&query)==kIOReturnBadArgument);
    });
#ifdef WA_AWDL
    assert(virtualNotices==s.countryEvents);
    e.direct.sink={};
#endif
    s.requestScan({1});
    s.request([&] {
        const char code[]={'C','N'};
        assert(e.setCountry(1,code)==kIOReturnBusy);
    });
    s.tick(8);
    s.access.channel=161;
    s.connect();
    const auto previous=s.countryEvents;
    s.request([&] {
        const char jp[]={'J','P'};
        assert(e.setCountry(1,jp)==kIOReturnBusy);
    });
    assert(s.countryEvents==previous && !memcmp(read().cc,"US",2));
    change("CN","CN");
    assert(linkUp);
    s.transmit(echo(s.localMac,false));
    s.sleep();
}

template<class Backend> void sharedScenarios() {
    countryChanges<Backend>();
#ifdef WA_AWDL
    discovery_tests::roleCases();
    discovery_tests::packetOwnership();
    discovery_tests::cacheRequests();
    discovery_tests::nativeOwnership();
    discovery_tests::directInterruption<Backend>();
    discovery_tests::sparseDirect<Backend>();
    discovery_tests::contextRecovery<Backend>();
    discovery_tests::twoDevices<Backend>();
    discovery_tests::directBandChange<Backend>();
    discovery_tests::alternatingPeers<Backend>();
    discovery_tests::independentBinding<Backend>();
    discovery_tests::sharedWindow<Backend>();
    discovery_tests::peerRotation<Backend>();
    discovery_tests::firstPacket<Backend>();
    discovery_tests::bandRecovery<Backend>();
    for (unsigned action=0;action<5;++action) discovery_tests::directRelease<Backend>(action);
    discovery_tests::directWhileLeaving<Backend>();
    discovery_tests::independentRetries<Backend>();
    discovery_tests::earlyCache<Backend>();
    discovery_tests::cacheMonitoring<Backend>();
    discovery_tests::cacheWithoutWindow<Backend>(true);
    discovery_tests::cacheWithoutWindow<Backend>(false);
    discovery_tests::cacheNeedsCapabilities<Backend>();
    discovery_tests::cacheBeforeRetry<Backend>();
    discovery_tests::cacheBeforePull<Backend>();
    discovery_tests::directReceiveBurst<Backend>(false);
    discovery_tests::directReceiveBurst<Backend>(true);
    discovery_tests::receiveOnHome<Backend>();
    discovery_tests::receiveBetweenWindows<Backend>();
    discovery_tests::continuousResidence<Backend>();
    discovery_tests::fullResidenceCycle<Backend>();
    discovery_tests::standaloneScanGaps<Backend>();
    discovery_tests::automaticVisits<Backend>(discovery_tests::Background::Observed);
    discovery_tests::automaticVisits<Backend>(discovery_tests::Background::Alternating);
    discovery_tests::automaticVisits<Backend>(discovery_tests::Background::Single);
    for (auto why:{discovery_tests::Urgent::Once,discovery_tests::Urgent::Selected,
                   discovery_tests::Urgent::Cache,discovery_tests::Urgent::Group})
        discovery_tests::explicitVisit<Backend>(why);
    discovery_tests::inboundAway<Backend>(false);
    discovery_tests::inboundAway<Backend>(true);
    discovery_tests::inboundAway<Backend>(true,true);
    discovery_tests::transferAway<Backend>(149);
    discovery_tests::transferAway<Backend>(6);
    for (auto reason:{discovery_tests::Departure::NoAck,discovery_tests::Departure::Revoke,
                      discovery_tests::Departure::Late,discovery_tests::Departure::RevokeOnAck})
        discovery_tests::departureInterrupted<Backend>(reason);
    for (bool cancel:{false,true}) discovery_tests::pendingStationFrame<Backend>(cancel);
    for (bool granted:{false,true})
        for (bool success:{false,true}) discovery_tests::wakeConfirmation<Backend>(granted,success);
    discovery_tests::repeatedAway<Backend>();
    discovery_tests::scanDuringTransfer<Backend>();
    discovery_tests::replaySequences<Backend>();
    discovery_tests::replayRestrictedChannels<Backend>();
    discovery_tests::replayCounters<Backend>();
    discovery_tests::replayWindowLoss<Backend>();
    discovery_tests::replayBystander<Backend>();
    discovery_tests::replaySync<Backend>();
    discovery_tests::replayInactivity<Backend>(true);
    discovery_tests::replayInactivity<Backend>(false);
    discovery_tests::replayDelayedReturn<Backend>();
    discovery_tests::field::replay<Backend>();
    discovery_tests::phone::run<Backend>();
    discovery_tests::linkedAwayTailRxAndTxCap<Backend>(149);
    discovery_tests::linkedAwayTailRxAndTxCap<Backend>(6);
    discovery_tests::direct_speed::scenarios<Backend>();
    discovery_tests::directTransfer<Backend>();
    discovery_tests::dataLane<Backend>();
    discovery_tests::packetExchange<Backend>();
    discovery_tests::directReceipts<Backend>();
    discovery_tests::parentCases(Backend::defaults());
    discovery_tests::configureCases(Backend::defaults());
    discovery_tests::interruptedTransition(Backend::defaults());
    discovery_tests::windows<Backend>();
    discovery_tests::nativeCapabilities<Backend>();
    discovery_tests::paddedInput<Backend>();
    discovery_tests::syncTransition<Backend>();
    discovery_tests::interruptions<Backend>();
    discovery_tests::followMaster<Backend>();
    discovery_tests::electedParent<Backend>();
#ifdef WA_EVENT_PROBE
    discovery_tests::timingHandoff<Backend>();
    discovery_tests::actionTimestamps<Backend>();
    discovery_tests::linkedTimeline<Backend>();
    discovery_tests::managerObservations<Backend>();
    discovery_tests::infraAccounting<Backend>();
    discovery_tests::combinedMonitor<Backend>();
#endif
    discovery_tests::gapsOnInfra<Backend>();
    discovery_tests::stationAddressChange<Backend>();
    discovery_tests::refusedIdentity<Backend>();
    discovery_tests::lateCompletion<Backend>();
    discovery_tests::callbacks<Backend>();
    discovery_tests::sameChannel<Backend>();
    puts("AWDL discovery passed roles and templates, unassociated tuning, real windows, clock tracking, preemption, address changes and late completions");
    puts("AWDL data passed peer isolation, independent retry, firmware rejection, unicast completion, TX/RX ownership and rebuild after wake");
#endif
    cardQueries<Backend>();
    systemScanState<Backend>();
    scanDeadline<Backend>();
    ipNotificationOrder<Backend>();
    concurrentPeers<Backend>();
    puts("Two other on-channel peers transmitted under saturated traffic. Stale and duplicate completions left new credits intact");
    descriptionContract<Backend>();
    puts("Verified capability intersection, missing cipher suite reporting and identity across sleep and wake");
    scanAndConnect<Backend>();
    candidateBeforeJoin<Backend>();
    partialScan<Backend>();
    leaveWhileAway<Backend>();
    faultWhileAway<Backend>();
    puts("Local disconnect, peer departure and device failure during scanning each completed once. No stale traffic after reconnect");
    candidateSelection<Backend>();
    missingFirmwareNotice<Backend>();
    {
        auto scenario=networkHost<Backend>();
        auto &s=*scenario;
        s.access.channel=1;
        s.connect();
        delayedReturns(s,[&](const Bytes &packet) { s.receive(packet); });
        s.sleep();
    }
    pendingPriority<Backend>();
    puts("ARP and DHCP kept priority after TX ring congestion. Neither pending class survived shutdown into a new connection");
    queueTiming<Backend>();
    eventService<Backend>();
    nativeSlices<Backend>();
    firstHome<Backend>();
    queuedFirstHome<Backend>();
    cancelFirstHome<Backend>();
    lateFirstSlice<Backend>();
    quietSubsets<Backend>();
    repeatedSubsets<Backend>();
    connectedSlices<Backend>();
    queuedAfterReturn<Backend>();
    deviceDeparture<Backend>();
    wideVisit<Backend>();
    linkedVisit<Backend>();
    futureVisit<Backend>();
    drainVisit<Backend>();
    interruptedVisit<Backend>();
    managedVisit<Backend>();
    discoveryVisit<Backend>();
    standaloneVisit<Backend>();
    puts("Visits on 161 and simulated 149 passed timing, scan waits, peer changes, standalone operation and return failures");
    outputOrder();
    systemClasses<Backend>();
    stationPolicy<Backend>();
    independentSettings<Backend>();
    systemNeighbours<Backend>();
    roamingRequests<Backend>();
    roamOpen<Backend>();
    puts("Dual-band queries, preferred channels, roam lock, reassociation, scan preemption and manual network switching passed");
    advertisedElements<Backend>();
    scanIdentity<Backend>();
    autoJoinActiveScan<Backend>();
    systemKeepalive<Backend>();
    puts("Four TX classes passed shared slots, delayed completions, ordered downgrades on one TID and fallback on reopen");
    qosNegotiation<Backend>();
    htNegotiation<Backend>();
    stationRetry<Backend>();
    automaticBlockAck<Backend>();
    limitedAggregation<Backend>();
    scanDuringNegotiation<Backend>();
    blockAckBeforeDeparture<Backend>();
    openReorder<Backend>();
    agreementOwners<Backend>();
    negotiateBlockAck<Backend>();
    waitForPeer<Backend>();
    standaloneWaitForPeer<Backend>();
    puts("Event wake passed first idle packet, timer replacement, lost edges, budget continuation, shutdown and polling comparison");
    pullBatches<Backend>();
    puts("Per-packet preemption reduced 33 refill wakeups to 5. The final free slot still triggered its own wakeup");
    lostWake<Backend>();
    outputLifecycle<Backend>();
    staleAddress<Backend>();
    puts("Shared scenarios passed cancel and rescan, first beacon, firmware notification, address changes, dual-band wake reconnect and IP round trips");
    puts("ARP and DHCP round trips, per-frame refill and ordered delivery of 80 packets passed with delayed completions");
    puts("System queues passed scans under 513-packet load, both wake orders, missing signals, throttling, startup and shutdown failures and cross-session cleanup");
}
}

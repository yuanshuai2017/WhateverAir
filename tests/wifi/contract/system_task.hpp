#pragma once
#include "platform.hpp"
#include "desktop.hpp"
#include <initializer_list>
#include <memory>
#include "frontends/apple/tahoe/identity.hpp"
#include "wcl_model.hpp"

namespace wa::tahoe {
struct Notice { unsigned id; bool ready; uint32_t status; std::vector<uint8_t> bss; };
static std::vector<Notice> posted;
static bool refuseResult=false;
static bool linkUp=false, refuseNotice=false, refuseFirmware=false, refuseCarrier=false, partialUp=false;
static unsigned down=0;
}
inline IOReturn IO80211PostOffice::sendMail(IO80211SkywalkInterface *infra, unsigned id,
                             void *data, unsigned long n, bool wcl) {
    using namespace wa::tahoe;
    assert(parent->primary==infra && parent->queue.locked);
    assert(wcl==(id!=1) && ((id==1 || id==11 || id==214) ? !n&&!data : n&&data));
    if (id==49) {
        assert(n==4 && wcl && *static_cast<const uint32_t *>(data)==1);
        if (refuseFirmware) { refuseFirmware=false; return kIOReturnError; }
    }
    if (id==55) {
        assert(n==0xf8 && wcl);
        const auto *p=static_cast<const uint8_t *>(data);
        const bool up=p[8];
        uint8_t expected[0xf8]{};
        expected[0]=3;
        expected[8]=up;
        expected[16]=up ? 3 : 4;
        expected[17]=0x18;
        expected[18]=0x82;
        expected[19]=0xe0;
        assert(!memcmp(p,expected,n));
        if (refuseNotice) { refuseNotice=false; return kIOReturnError; }
    }
    // Keep the delivered contents. Driver state may change before the recipient handles them.
    if (id==213) assert(n==sizeof(events::Completion));
    const bool ready=(id==55 && static_cast<const uint8_t *>(data)[8]) ||
                     (id==213 && !static_cast<const events::Completion *>(data)->status);
    uint32_t status=0;
    if (id==80) assert(n==168);
    if (id==237) {
        assert(wcl && n==sizeof status && data);
        memcpy(&status,data,sizeof status);
    }
    Notice note{id,ready,status,{}};
    if (id==216 || id==213 || id==80) {
        // Keep the link address and success result as delivered. Never reread the driver's BSSID when handling mail.
        const auto *b=static_cast<const uint8_t *>(data);
        assert(n==(id==216 ? 16u : id==80 ? 168u : 0xa4u));
        note.bss.assign(b,b+n);
    }
    if (id==201) {
        assert(wcl && data && n>=0x44 && n<=0x844);
        const auto *b=static_cast<const uint8_t *>(data);
        assert(b[0x26]<=32 && (b[0]|(unsigned(b[1])<<8))+0x44==n && !b[2] && !b[3]);
        if (refuseResult) { refuseResult=false; return kIOReturnError; }
        note.bss.assign(b,b+n);
    }
    posted.push_back(std::move(note));
    return kIOReturnSuccess;
}
namespace wa::tahoe {
static IOReturn enter(void *gate,OSObject *owner,GateAction action,void *ctx,void *x,void *y,void *z) {
    auto *queue=static_cast<IOWorkLoop *>(gate);
    assert(!queue->locked);
    ++queue->controlEntries;
    timer+=queue->nextWaitNs;
    queue->nextWaitNs=0;
    queue->locked=true;
    auto result=action(owner,ctx,x,y,z);
    queue->locked=false;
    return result;
}
static bool change(IO80211Controller *parent,bool up) {
    assert(!parent->queue.locked);
    if (refuseCarrier) { refuseCarrier=false; return false; }
    if (!parent->medium.publishCarrier(up)) return false;
    const auto status=parent->medium.status;
    assert(status&media::kIONetworkLinkValid);
    up=bool(status&media::kIONetworkLinkActive);
    if (up==linkUp) return true;
    auto *iface=static_cast<IO80211InfraProtocol *>(parent->primary);
    if (auto *net=iface->getBSDInterface()) net->link(up);
    linkUp=up;
    down+=!up;
    if (partialUp) { assert(up); partialUp=false; return false; }
    return true;
}
}

namespace {
// This is the state IPConfiguration submits to WCL, independent of DHCP traffic and firmware state.
enum class IpResult { Waiting, Manual, Dhcp, V6 };

template<class Backend>
struct SystemTask : Backend {
    using Backend::access;
    using Backend::address;
    using Backend::injectFrame;
    IOService owner;
    IO80211Controller controller;
    IO80211InfraProtocol infra;
    IOEthernetInterface bsd;
    Net net;
    std::unique_ptr<typename Backend::Setup> setup=std::make_unique<typename Backend::Setup>();
    Endpoint e;
    // Like the kernel, keep persistent RX and TX queues off the stack and reuse them across reconnects.
    std::unique_ptr<StationIO> queues=std::make_unique<StationIO>(*this);
    StationIO &io=*queues;
    MacAddress cached{};
    WclModel wcl;
    uint8_t fastLaneFlags[2]{};
    MacAddress linkPeer{};
    std::vector<Bytes> moves;
    unsigned movedLinks=0,countryEvents=0;
    bool hold454=false;
    uint64_t ipRound=0;
    bool waitingForIp=false;
    // Exercise the ordinary 25G332 network path with IP protection as needed. System policy supplies all values.
    bool protectIp=false,allowSaving=false;
    void protection(bool on) {
        uint32_t fields[]={on ? 12u : 6u,on ? 32u : 2347u,0,0,uint32_t(!on && allowSaving),0x13000000u};
        assert(!e.configureLink(443,fields,sizeof fields));
    }
    IpResult ipResult=IpResult::Waiting;
    bool rejectCurrentBss=false;
    unsigned committedBss=0;
    const uint8_t *localMac=net.cached.bytes;
    unsigned associations=0, readyWithoutAddress=0, fwReplays=0;
    std::vector<uint32_t> scanStatus;
    std::vector<Bytes> beacons;
    unsigned scanResults=0;
    bool missNextFirmware=false, missNextAvailability=false;
    // Follow WCLSystemStateManager on 25G332. Event 55(0) enters DEFER. Event 49 only sets a pending flag there.
    // Wait for 55(1) before replaying 0x1a0003 and querying the permanent MAC.
    bool wclDeferred=false, fwLoadedDeferred=false;
    std::function<void(Cause)> onStop;
    // Track hardware availability only through backend start/stop callbacks. Never read inHardware. Issue a new token per sleep.
    bool hardwareActive=false;
    uintptr_t sleepSerial=0;
    Runtime *boot(Host &front) override {
        assert(!controller.queue.locked);
        this->owners=setup->owners;
        auto *r=setup->apply(Backend::boot(front),Backend::stationScans());
        if (r) hardwareActive=true;
        return r;
    }
    bool stop(Cause cause) override {
        assert(!controller.queue.locked);
        if (cause==Cause::Sleep) assert(!ack); // Sleep acknowledgement must wait for hardware shutdown.
        const bool ok=Backend::stop(cause);
        if (onStop) onStop(cause);
        hardwareActive=false;
        return ok;
    }
    bool updateRegion(const Region &next) override {
        assert(!controller.queue.locked && task.active);
        return Backend::updateRegion(next);
    }
    void observe() override {
        assert(!controller.queue.locked);
        Backend::observe();
    }
#ifdef WA_RUNTIME_MSI
    static constexpr bool defaultEvents=true;
#else
    static constexpr bool defaultEvents=false;
#endif
    explicit SystemTask(bool skipFirstFirmware=false,bool events=defaultEvents) : missNextFirmware(skipFirstFirmware) {
        // This system model shares one clock, mailbox and device work queue. The sleeping device retains its queue.
        assert(!task.target && !linkUp && posted.empty());
        down=0;
        controller.primary=&infra;
        owner.busy=bsd.busy=&controller.queue.locked;
        infra.controller=&controller;
        assert(io.prepare());
        // Check the defaults promised by the target manifest before letting individual cases override the simulation.
#ifdef WA_SCHEDULE
        const bool msi=!strcmp(WA_SCHEDULE,"msi") || !strcmp(WA_SCHEDULE,"slices") ||
                       !strcmp(WA_SCHEDULE,"ht20-single") || !strcmp(WA_SCHEDULE,"ht20-tx") ||
                       !strcmp(WA_SCHEDULE,"ht20") || !strcmp(WA_SCHEDULE,"vht80") ||
                       !strcmp(WA_SCHEDULE,"he80") || !strcmp(WA_SCHEDULE,"discovery");
        const bool first=!strcmp(WA_SCHEDULE,"poll-first");
        assert(msi || first || !strcmp(WA_SCHEDULE,"poll"));
        assert(e.eventMode==msi && (io.wakeMode==StationIO::Wake::First)==first);
#else
        assert(!e.eventMode && io.wakeMode==StationIO::Wake::First);
#endif
        assert(e.eventMode==defaultEvents);
        e.eventMode=events;
        assert(io.startRadio() && e.setup(owner,controller,infra,enter,io,change));
        memcpy(controller.permanent.bytes,address,6);
        assert(controller.medium.prepareMedia());
        assert(StationIO::configureOutput(bsd));
        bsd.outputStart=[this] { return e.outputStart(&bsd); };
        IOEthernetAddress initial{};
        assert(!controller.getHardwareAddress(&initial));
        e.routed=true;
        assert(!e.sync(Endpoint::Action::Pair,&net));
        memcpy(net.address,initial.bytes,6);
        memcpy(bsd.mac,initial.bytes,6);
        memcpy(infra.mac,initial.bytes,6);
        bsd.freeze();
        net.attach();
        io.attach(&bsd,&net,&infra);
        e.available=true;
        e.mark(5);
        e.begin();
        struct CardCapabilities { uint32_t version; uint8_t capabilities[21]; } reply{};
        static_assert(sizeof reply==0x1c);
        assert(canPublish(this->description()));
        capabilityMessage(reply,this->description());
        memcpy(wcl.caps,reply.capabilities,sizeof wcl.caps);
        assert(reply.version==1 && reply.capabilities[0]==0x0a &&
               reply.capabilities[1]==0x40 && reply.capabilities[5]==0xc0 &&
               reply.capabilities[17]==(this->description().enabled.he ? 0x80 : 0));
        e.capabilitiesRead();
        tick();
        assert(!e.announced && !e.menu.trace.readyPosts);
        e.mark(6);
        tick();
        assert(e.open() && io.runtime && owner.stamps);
        assert(e.menu.trace.readyPosts==1 && e.menu.trace.availabilityReceived==1);
        assert(e.menu.trace.firmwarePosts==1 && e.menu.trace.firmwareReceived==unsigned(!skipFirstFirmware));
        assert(readyWithoutAddress==unsigned(skipFirstFirmware));
        if (!skipFirstFirmware) assert(cached==net.cached && !memcmp(cached.bytes,address,6));
    }
    template<class F> void request(F op) {
        assert(!controller.queue.locked);
        controller.queue.locked=true;
        op();
        controller.queue.locked=false;
    }
    MacAddress hardwareQuery() {
        uint8_t reply[14];
        memset(reply,0xff,sizeof reply);
        assert(!hardwareAddress(e,reply+1));
        assert(reply[0]==255 && reply[13]==255 && reply[1]==1 && !reply[2] && !reply[3] &&
               !reply[4] && !reply[11] && !reply[12]);
        MacAddress result{};
        memcpy(result.bytes,reply+5,6);
        assert(result.valid());
        return result;
    }
    // WAIT_FOR_IP for a personal network. Never synthesize 444 without an IP notification.
    bool reportIp(uint64_t round,IpResult result) {
        if (round!=ipRound || !waitingForIp || !net.active || result==IpResult::Waiting)
            return false;
        request([&] {
            if (protectIp) protection(false);
            uint8_t traffic[4]{};
            assert(!e.lowLatency(traffic));
            assert(!e.linkUpDone());
        });
        waitingForIp=false;
        ipResult=result;
        return true;
    }
    void tick(unsigned times=1) {
        while (times--) {
            bsd.service();
            assert(task.target==&e && !task.active && task.deadline && !controller.queue.locked);
            if (timer<task.deadline) timer=task.deadline;
            task.deadline=0;
            task.active=true;
            task.fn(task.target,nullptr);
            task.active=false;
            bsd.service();
            request([&] {
                for (auto &[id,ready,status,bss]:posted) {
                    if (id==201) {
                        ++scanResults;
                        wcl.beacon(bss,timer/1000);
                        beacons.push_back(std::move(bss));
                    }
                    if (id==11) ++countryEvents;
                    if (id==237) scanStatus.push_back(status);
                    // Drop the first 49 or 55(1). The driver posted it, but the system never received it and cannot infer the permanent address.
                    if (id==49 && missNextFirmware) { missNextFirmware=false; continue; }
                    if (id==55 && ready && missNextAvailability) { missNextAvailability=false; continue; }
                    e.menu.received(id);
                    if (id==49) {
                        if (wclDeferred) fwLoadedDeferred=true;
                        else cached=hardwareQuery();
                    }
                    if (id==55) {
                        if (!ready) {
                            // On 25G332, WCLSystemStateManager handles repeated 55(0) in DEFER via handleIgnore,
                            // preserving the existing fwLoadedDeferred value.
                            if (!wclDeferred) {
                                wclDeferred=true;
                                fwLoadedDeferred=false;
                            }
                        } else {
                            if (wclDeferred) {
                                wclDeferred=false;
                                if (fwLoadedDeferred) {
                                    fwLoadedDeferred=false;
                                    ++fwReplays;
                                    cached=hardwareQuery();
                                }
                            }
                            if (!cached.valid()) ++readyWithoutAddress;
                        }
                    }
                    if (id==211) ++associations;
                    if (id==80) {
                        assert(bss.size()==168);
                        if (!bss[0]) {
                            assert(linkPeer.valid() && !memcmp(linkPeer.bytes,bss.data()+0x5e,6));
                            assert(!hold454 && movedLinks);
                        }
                        moves.push_back(bss);
                        wcl.awaitCompletion=false;
                    }
                    if (id==216 && bss[6] && linkPeer.valid()) {
                        uint8_t current[0x844]{}, ext[0x214]{};
                        assert(!e.currentBss(current) && !e.extendedBss(ext));
                        assert(!memcmp(current+0x29,bss.data(),6) && current[0x27] && ext[0]==1);
                        assert(net.active && linkUp);
                        memcpy(linkPeer.bytes,bss.data(),6);
                        ++movedLinks;
                        if (!hold454) {
                            ++committedBss;
                            assert(!e.updateFastLane(fastLaneFlags));
                            assert(infra.fastlaneCapable==bool(fastLaneFlags[0]));
                        }
                        continue;
                    }
                    if (id==216 || (id==55 && !ready)) {
                        waitingForIp=false;
                        ipResult=IpResult::Waiting;
                        linkPeer={};
                        if (id==216 && bss[6]) memcpy(linkPeer.bytes,bss.data(),6);
                    }
                    // 25G332 writes two identical flags when committing the current BSS. If this fails,
                    // the system requests an immediate leave. An earlier Connect alone cannot establish success.
                    if (id==213 && ready) {
                        assert(linkPeer.valid() && !memcmp(linkPeer.bytes,bss.data()+4,6));
                        // Inject a WCL current BSS update failure independently. Without a commit, 502 must never follow.
                        if (rejectCurrentBss) {
                            assert(!e.leave(false));
                            continue;
                        }
                        ++committedBss;
                        if (e.updateFastLane(fastLaneFlags)) {
                            assert(!e.leave(false));
                        } else {
                            assert(infra.fastlaneCapable==bool(fastLaneFlags[0]));
                            ++ipRound;
                            waitingForIp=true;
                            if (protectIp) protection(true);
                        }
                    }
                }
                posted.clear();
            });
        }
    }
    void requestScan(std::initializer_list<uint8_t> channels={}) {
        apple80211ScanRequest requestData{};
        assert(wcl.makeScan(requestData,channels,1,linkPeer.valid()));
        request([&] { assert(!e.scan(&requestData)); });
    }
    // Follow the 25G332 join sequence. The system stops calling subsequent entries after any failure.
    IOReturn requestJoin(const Bytes &blob,const uint8_t *mac=nullptr) {
        uint8_t response[6];
        memset(response,0x5a,sizeof response);
        auto result=e.lowLatency(response+1);
        assert(response[0]==0x5a && response[5]==0x5a);
        if (result) return result;
        assert(!(response[1]|response[2]|response[3]|response[4]));
        if (mac && (result=e.changeAddress(mac,6))) return result;
        return e.associate(blob.data());
    }
    // Without a private address, 25G332 uses the value cached at firmware completion. The MAC Agent rejects
    // zero and multicast addresses before the driver's address setter can run.
    IOReturn joinFromCache(const Bytes &blob) {
        if (!cached.valid()) return kIOReturnBadArgument;
        return requestJoin(blob,cached.bytes);
    }
    void announce() { injectFrame(access.advertisement()); }
    void connect(bool failFlags=false) {
        auto blob=commandFor(access.address);
        request([&] { assert(!requestJoin(blob)); });
        tick(16);
        assert(e.menu.pending() && e.menu.aid==32 && !linkUp);
        net.failFlags=failFlags;
        announce();
        tick();
        if (failFlags) {
            assert(io.stats.flags==12 && io.active && !io.announced && !linkUp);
            announce();
            tick();
            assert(!io.stats.flags && io.announced==io.active && !net.refs);
        }
        assert(e.menu.connected() && linkUp && infra.quality>0 && (net.flags&IFF_RUNNING));
    }
    void sleep() {
        ack=nullptr;
        void *token=reinterpret_cast<void *>(++sleepSerial);
        IOPowerStateChangeNotification note{token,0};
        const bool expectAck=hardwareActive;
        assert(!Endpoint::powerNotice(&e,nullptr,kIOMessageSystemWillSleep,nullptr,&note,sizeof note));
        assert(!ack && bool(note.returnValue)==expectAck);
        tick();
        assert(!hardwareActive && ack==(expectAck ? token : nullptr));
        assert(!task.deadline && !e.inHardware && !io.runtime && !linkUp);
        assert(!e.open() && !e.menu.pending() && !e.menu.current());
        assert(!e.announced);
    }
    void wake(bool proceed=true) {
        // macOS sends WillPowerOn first. The driver ignores it as unsupported and waits for HasPoweredOn before starting.
        assert(Endpoint::powerNotice(&e,nullptr,kIOMessageSystemWillPowerOn,nullptr,nullptr,0)==kIOReturnUnsupported);
        assert(!hardwareActive);
        assert(!Endpoint::powerNotice(&e,nullptr,kIOMessageSystemHasPoweredOn,nullptr,nullptr,0));
        tick();
        assert(e.open() && hardwareActive==proceed && bool(io.runtime)==proceed && e.announced==proceed);
    }
    ~SystemTask() {
        e.shutdown();
        io.detach();
        assert(!bsd.running && bsd.pending.empty() && bsd.freed==bsd.pulled);
        assert(!e.sync(Endpoint::Action::Unpair,&net));
        tick();
        assert(!e.inHardware && !net.refs && !task.deadline && !infra.net);
        assert(task.target==&e && !task.active);
        task={};
    }
};
}

#pragma once
#include "port.hpp"
#include "control.hpp"
#include "reorder.hpp"

namespace wa {
enum class Output : uint8_t { Skip, Second, Fourth, Group, Failure };
struct Answer {
    uint64_t floor;
    uint16_t length;
    uint8_t pair, group, slot, protect, tkipGroup, reserved;
    uint8_t temporal[16], gtk[32], message[160];
};
static_assert(sizeof(Answer) == 224 && offsetof(Answer,message)==64);
struct Authenticator {
    virtual bool start(const Profile &, const uint8_t *, const Credential &, bool reuse=false) = 0;
    virtual Output respond(const uint8_t *, unsigned, bool, Answer &) = 0;
    virtual bool commit() = 0;
    virtual unsigned openGroup(const uint8_t *, unsigned, uint8_t *, unsigned, Security &) {
        return 0;
    }
    virtual void clear() = 0;
protected:
    ~Authenticator() = default;
};

struct ClientStats {
    uint32_t attempts = 0, auth = 0, associate = 0, associated = 0, links = 0, ends = 0;
    uint32_t pair = 0, group = 0, renewals = 0, keyErrors = 0, keyRx = 0, keyTx = 0;
    uint32_t receive = 0, send = 0, good = 0, failed = 0, drops = 0, ignored = 0;
    uint32_t first = 0, lastReason = 0, lastStatus = 0, lastPhase = 0;
    uint32_t arpIn = 0, arpOut = 0, ipIn = 0, ipOut = 0, dhcpIn = 0, dhcpOut = 0;
};

// Current association only. Count TX on admission and RX air flags after validation, reordering and
// delivery.
struct LinkTrace {
    uint32_t wmm=0, htMcs=0, txBa=0, rxBa=0;
    uint32_t txRequest=0, txGranted=0, txRefused=0, txExpired=0;
    uint32_t rxRequest=0, rxGranted=0, rxRefused=0;
    uint32_t txQos=0, txEligible=0, rxQos=0, rxWindow=0, rxDiscarded=0;
    uint32_t rxDetails=0, rxAmpdu=0, rxHt20=0;
    uint32_t phyMode=0, widthMHz=0, centerChannel=0, streams=0;
    uint32_t htMcs2=0, vhtRxMcs=0, vhtTxMcs=0;
    uint32_t rxVht=0, rxWide40=0, rxWide80=0, rxTwoStream=0;
    uint32_t heRxMcs=0, heTxMcs=0, bssColor=0, rxHe=0;
    uint32_t txBudget=0; // Optional backend field at the end of the legacy snapshot. Unused by common TX.
};

// Run all methods on one device task. Collect current frames and completions here and request hardware
// operations in tick.
class Client {
    Control &control;
    StationRadio &radio;
    Authenticator &auth;
    Delivery &front;
#if defined(WA_BA_PROBE) || defined(WA_EVENT_PROBE)
    DeliveryProbes &diagnostics=front.probes();
#endif
    Counters &ids;
    const Region &region;
    const RadioDescription &device;
    const uint8_t *local;
    uint64_t owner = 0;
    Profile ap{};
    FrameElements association{};
    ChannelSpec operating{};
    LinkPhy phy{};
    uint8_t offerWidth=20, offerStreams=1;
    bool offerVht=false, offerHe=false;
    Wmm wmm{}, pendingWmm{};
    uint16_t qosSequence[8]{};
    Mlme mlme{};
    Reply reply{};
    Replay replay{};
    RxStream *incoming[8]{};
    uint64_t lastRx[8]{};
    unsigned streams=0;
    HostReorder *reorder=nullptr;
    // Only host negotiation needs state per direction and TID, independent of hardware table indices.
    struct BaSession {
        Agreement a{};
        uint64_t since=0;
        uint16_t timeout=0;
        uint8_t dialog=0;
        enum State : uint8_t { Idle, Request, Waiting, Active, Retiring } state=Idle;
        uint8_t retiringReason=0;
        bool clipped=false;
        uint32_t requestSerial=0;
        bool busy() const { return state!=Idle && state!=Active; }
        bool expires(uint64_t now) const {
            const uint64_t us=state==Waiting || state==Request ? 1000000 : uint64_t(timeout)*1024;
            return baExpired(now,since,us);
        }
    };
    struct HostBa {
        AggregationPolicy policy{};
        uint8_t clamp(unsigned n) const {
            return uint8_t(policy.window && policy.window<n ? policy.window : n);
        }
        bool incompatible(const BaSession &s) const {
            if (s.state==BaSession::Idle || s.state==BaSession::Retiring) return false;
            return (s.a.transmit && policy.disableTx) || clamp(s.a.width)<s.a.width ||
                   (s.clipped && (!policy.window || policy.window>s.a.width));
        }
        LinkTrace counters{};
        BaSession send[8]{}, receive[8]{};
        unsigned flights[8]{};
        uint64_t refusedUntil[8]{};
        uint8_t ready=0;
        struct Reserved { RxStream *storage; uint8_t width; } reserved[8]{};
        BaMessage notices[8]{}, out{};
        unsigned head=0, count=0;
        bool sending=false;
        bool pending() const {
            if (count || sending) return true;
            for (const auto &s:send) if (s.busy() || incompatible(s)) return true;
            for (const auto &r:receive) if (r.busy() || incompatible(r)) return true;
            return false;
        }
    } ba{};
    bool sendAction(uint64_t now);
    bool handleAction(BaMessage m,uint64_t now);
    bool serviceBa(uint64_t now,bool initiate);
    bool endAgreement(BaSession &,uint8_t reason);
    bool beginRx(BaMessage m,uint64_t now);
    bool claimRx(Flow,uint64_t,ChannelSpec,uint16_t,unsigned,RxStream &);
    bool releaseRx(Flow,uint64_t);
    bool deliverLane(RxStream &lane);
    void clearRx();
    // Outstanding completions for this connection. Index by sequence and validate all protocol-relevant
    // fields. Track ownership without allocating port resources beyond IDs. Invalidate on connection
    // release.
    struct Receipt {
        uint32_t serial; Kind kind; Payload payload; uint8_t tid; bool withoutTid;
#ifdef WA_EVENT_PROBE
        uint64_t echo=0;
#endif
    };
    static constexpr unsigned receiptCount=8*64; // One full completion window for each of eight TIDs.
    Receipt receipts[receiptCount]{};
    uint32_t serial = 0;
    Offer submit(Ticket task,uint64_t now,unsigned n);
    uint16_t aid = 0, sequence = 0;
    bool closing = false, associated = false, depart = false;
    uint8_t rx[1536]{}, tx[1600]{};
    uint8_t decoded[1552]{}; // 30-byte header plus a 1512-byte payload rounded up to AES blocks.
    struct Incoming {
        uint16_t length;
        bool protectedFrame;
        uint8_t message[1500];
    } inbox[4]{};
    unsigned head = 0, messages = 0;
    Answer answer{};
    Output output = Output::Skip;
    uint32_t awaiting = 0;
    uint64_t keyDeadline = 0, publishedAt = 0;
    enum class Sent { None, Pending, Done, Retry } sent = Sent::None;
    bool issue(Action action, Kind kind, uint64_t now, bool &queued);
    bool install(bool group);
    bool keys(uint64_t now);
    MacAddress previous{};
    bool trial=false;
    void clearAssociation();
    bool attach(uint64_t,const Profile &,StationMode,HostReorder *,bool);
    void failure(Cause cause, uint16_t status);
    bool drain(uint64_t now);
    void traffic(Payload kind, bool output);
public:
    ClientStats stats{};
    Client(Control &c, StationRadio &r, Authenticator &a, Delivery &d, Counters &i,
           const Region &map, const RadioDescription &description, const uint8_t *mac)
        : control(c), radio(r), auth(a), front(d), ids(i), region(map), device(description), local(mac) {}
    Client(const Client &) = delete;
    bool start(uint64_t id, const Profile &p, const Join &join, StationMode mode=StationMode::Legacy,
               HostReorder *storage=nullptr);
    bool changingAp() const { return trial; }
    bool retryOriginal() const { return trial && closing; }
    bool switchAp(const Profile &,StationMode,HostReorder *,bool rollback);
    void abandonTrial();
    const LinkPhy &linkPhy() const { return phy; }
    void limitAggregation(AggregationPolicy p) { ba.policy=p; }
    bool hasTxBa(Ac ac) const {
        if (!online()) return false;
        for (uint8_t tid=0;tid<8;++tid)
            if (ba.send[tid].state==BaSession::Active && Path{Interface::Station,0,tid}.category()==ac)
                return true;
        return false;
    }
    bool tick(uint64_t now,bool initiate=false);
    void beacon(uint64_t now, const Profile &profile, const uint8_t *p, unsigned n);
    void receive(const uint8_t *p,unsigned n,uint8_t ch,const Security &sec,uint64_t now,RxFormat format={});
    void frame(const uint8_t *p, unsigned n, uint8_t channel, const Security &security,RxFormat format={});
    LinkTrace negotiation() const;
    bool startTx(Flow f,unsigned width,uint64_t now);
    bool reserveRx(Flow f,unsigned width,RxStream &storage);
    bool blocked(Flow f) const {
        if (f.path.tid>=8) return true;
        const auto state=ba.send[f.path.tid].state;
        return state==BaSession::Request || state==BaSession::Retiring || ba.incompatible(ba.send[f.path.tid]);
    }
    bool openRx(Flow f,uint64_t epoch,ChannelSpec home,uint16_t first,unsigned width,RxStream &storage);
    bool closeRx(Flow f,uint64_t epoch);
    bool flushRx(uint64_t now=0);
    bool rxPending() const;
    bool encryptedGroup(const uint8_t *p, unsigned n, uint8_t channel);
    bool complete(Ticket t,TxResult result);
    // Backend station frames share sequence numbers with management and non-QoS data.
    uint16_t nextSequence() { return sequence++; }
    bool route(Flow &flow) const;
    bool changingQueues() const { return pendingWmm.active; }
    Offer send(Flow flow, uint64_t now, const uint8_t *p, unsigned n,const LinkPolicy &policy={});
    void close(Cause why, bool notifyPeer = true);
    void reset(Cause why);
    bool active() const { return owner != 0; }
    bool online() const { return !closing && mlme.phase == Phase::Online; }
    uint32_t initialHomeLeft(uint64_t now,uint32_t us) const {
        if (!us || !online() || now<publishedAt || now-publishedAt>=us) return 0;
        return us-uint32_t(now-publishedAt);
    }
    bool needsHome() const {
        if (closing || reply.kind==Received::Leave) return true;
        for (unsigned i=0; i<messages; ++i)
            if (inbox[(head+i)%4].protectedFrame) return true;
        return false;
    }
    bool canPull() const {
        return !owner || (online() && !messages && !awaiting && !keyDeadline);
    }
    bool canScan() const { return canPull() && (!ap.ht.active() || !ba.pending()); }
    ChannelSpec home() const { return associated ? operating : ChannelSpec{}; }
    uint64_t id() const { return owner; }
    Phase state() const { return mlme.phase; }
    const Profile &current() const { return ap; }
};
}

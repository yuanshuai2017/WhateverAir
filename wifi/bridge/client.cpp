#include "client.hpp"

namespace wa {
void Candidates::record(uint64_t now, const Profile &p) {
    auto *slot = entries;
    for (auto &e : entries) {
        if (e.seen && e.ap.channel == p.channel && !__builtin_memcmp(e.ap.bssid,p.bssid,6)) {
            // Hidden networks may later advertise an empty name. Keep a directed response's name only with
            // matching security settings.
            if (!p.length && e.ap.length && e.ap.protection == p.protection &&
                p.rsnBytes == e.ap.rsnBytes && p.rsnBytes <= sizeof p.rsn &&
                !__builtin_memcmp(e.ap.rsn,p.rsn,p.rsnBytes)) return;
            slot = &e;
            break;
        }
        if (e.seen < slot->seen) slot = &e;
    }
    *slot = {now,p};
}

void Candidates::neighbors(Neighbors &out,const Profile &ap,const Region &region) const {
    out.count=0;
    if (!ap.length || ap.length>sizeof ap.name || ap.protection==Protection::Other) return;
    for (const auto &e:entries) {
        const auto &p=e.ap;
        if (!e.seen || p.length!=ap.length || p.protection!=ap.protection ||
            __builtin_memcmp(p.name,ap.name,ap.length) || !__builtin_memcmp(p.bssid,ap.bssid,6) ||
            !region.permits(p.channel)) continue;
        auto &row=out.rows[out.count++];
        row.seen=e.seen;
        row.channel=p.channel;
        row.signal=p.signal;
        __builtin_memcpy(row.bssid,p.bssid,6);
    }
}

Cause Candidates::choose(uint64_t now, const Join &j, const Region &r, Profile &out) const {
    Cause reason = Cause::NoMatch;
    int best = -256;
    for (const auto &e : entries) {
        const auto &p = e.ap;
        if (!e.seen || e.seen > now || now-e.seen > Neighbors::lifetime || !j.matches(p)) continue;
        if (!r.permits(p.channel) || p.protection == Protection::Other || p.protection != j.protection) {
            if (reason != Cause::None) reason = Cause::Unsupported;
            continue;
        }
        const auto score = p.signal + (j.channel == p.channel ? 8 : 0) + (p.channel > 14 ? 4 : 0);
        if (score > best) {
            best = score;
            out = p;
            reason = Cause::None;
        }
    }
    return reason;
}

bool Client::start(uint64_t id, const Profile &p, const Join &j, StationMode mode,HostReorder *storage) {
    if (owner || !id || !radio.empty() || !j.matches(p) || !device.permits(region,p.channel) ||
        j.extras.association.used>sizeof association.data ||
        p.protection == Protection::Other ||
        j.protection != p.protection) return false;
    const bool secure = p.protection == Protection::Personal;
    ++stats.attempts;
    if (secure ? !auth.start(p,local,j.secret) : j.secret.form != Secret::None) {
        auth.clear();
        front.ended(id,Cause::Credentials,0);
        return true;
    }
    association=j.extras.association;
    return attach(id,p,mode,storage,false);
}

bool Client::switchAp(const Profile &p,StationMode mode,HostReorder *storage,bool rollback) {
    if (!owner || !radio.empty() || p.protection!=ap.protection || p.length!=ap.length ||
        __builtin_memcmp(p.name,ap.name,p.length) || !device.permits(region,p.channel)) return false;
    if (!radio.clear()) return false;
    const auto id=owner;
    previous={};
    if (!rollback) __builtin_memcpy(previous.bytes,ap.bssid,6);
    clearAssociation();
    trial=!rollback;
    ++stats.attempts;
    return attach(id,p,mode,storage,true);
}

bool Client::attach(uint64_t id,const Profile &p,StationMode mode,HostReorder *storage,bool moving) {
    const bool secure=p.protection==Protection::Personal;
    owner=id;
    ap=p;
    operating = ChannelSpec(p.channel);
    phy = LinkPhy::legacy(operating);
    offerWidth = 20;
    offerStreams = 1;
    offerVht = false;
    offerHe = false;
    if (mode==StationMode::Legacy) ap.wmm=0;
    const bool wideMode=mode==StationMode::Vht80 || mode==StationMode::He80;
    if (!ap.wmm || !device.phy.htEnabled ||
        (mode!=StationMode::Ht20 && mode!=StationMode::Ht && !wideMode)) {
        ap.ht={};
        ap.offer={};
    } else if (mode!=StationMode::Ht20) {
        const uint8_t capW = device.enabled.widthMHz;
        const uint8_t capS = device.enabled.streams;
        offerWidth = (wideMode && capW >= 80 && region.supportsWidth(p.channel,80)) ? 80 :
                     (capW >= 40 && region.supportsWidth(p.channel,40)) ? 40 : 20;
        offerStreams = capS >= 2 ? 2 : 1;
        offerVht = wideMode && p.channel>14 && device.phy.vht() && ap.offer.vhtValid!=0;
        offerHe = mode==StationMode::He80 && device.enabled.he && ap.offer.heValid!=0 &&
                  (p.channel<=14 || offerVht);
    }
    const bool htCandidate = ap.wmm && (ap.ht.active() ||
        (ap.offer.htValid!=0 && ap.offer.htValid<=offerStreams));
#ifdef WA_BA_PROBE
    diagnostics.ba={};
    diagnostics.ba.offered=htCandidate ? (ap.ht.mask ? ap.ht.mask : ap.offer.htMcs[0]) : 0;
#endif
    reorder=htCandidate && device.blockAck.rx==BlockAckPolicy::Host ? storage : nullptr;
    mlme.phase = Phase::Auth;
    mlme.secure = secure;
    if (!control.apply(moving ? Step::Rejoin : Step::Join,owner,0,operating)) return false;
    if (moving && secure && !auth.start(ap,local,{},true)) {
        failure(Cause::Credentials,0);
        return true;
    }
    return radio.prepare({owner},ap,operating) &&
           control.apply(Step::Tuned,owner,0,operating);
}

void Client::failure(Cause cause, uint16_t status) {
    if (!owner || closing) return;
    closing = true;
#ifdef WA_BA_PROBE
    diagnostics.ba={};
#endif
    clearRx();
    ++stats.ends;
    stats.lastReason = unsigned(cause);
    stats.lastStatus = status;
    stats.lastPhase = unsigned(mlme.phase);
    if (!trial) {
        auth.clear();
        front.ended(owner,cause,status);
    }
}

void Client::abandonTrial() {
    if (trial && closing) {
        auth.clear();
        front.ended(owner,Cause::Aborted,0);
    }
    trial=false;
}

void Client::close(Cause why, bool notifyPeer) {
    if (!owner || closing) return;
    depart = notifyPeer && associated;
    failure(why,0);
}

void Client::reset(Cause why) {
    abandonTrial();
    failure(why,0);
    auth.clear();
    previous={};
    erase(&association,sizeof association);
    clearAssociation();
}

void Client::clearAssociation() {
    clearRx();
    for (auto &id:lastRx) id=0;
    erase(&ap,sizeof ap);
    erase(&replay,sizeof replay);
    operating={};
    phy={};
    offerWidth=20;
    offerStreams=1;
    offerVht=false;
    offerHe=false;
    wmm=pendingWmm={};
    reorder=nullptr;
    for (auto &s:qosSequence) s=0;
    erase(&inbox,sizeof inbox);
    erase(&answer,sizeof answer);
    erase(rx,sizeof rx);
    erase(tx,sizeof tx);
    owner = keyDeadline = publishedAt = 0;
    erase(receipts,sizeof receipts);
    awaiting = messages = head = 0;
    output = Output::Skip;
    sent = Sent::None;
    closing = associated = depart = false;
    aid = 0;
    mlme = {};
    reply = {};
}

bool Client::drain(uint64_t now) {
    if (trial || !radio.empty()) return true;
    if (depart) {
        bool queued;
        if (!issue(Action::Leave,Kind::Leave,now,queued)) return false;
        if (queued) depart = false;
        return true;
    }
    if (!radio.clear() || !control.apply(associated ? Step::Leave : Step::AbortJoin,owner))
        return false;
    reset(Cause::None);
    return true;
}

void Client::beacon(uint64_t now, const Profile &p, const uint8_t *bytes, unsigned n) {
    if (closing || !associated || p.channel != ap.channel ||
        __builtin_memcmp(p.bssid,ap.bssid,6) ||
        (p.length && (p.length != ap.length || __builtin_memcmp(p.name,ap.name,ap.length))) ||
        (p.capability & 0x13) != (ap.capability & 0x13)) return;
    ap.signal = p.signal;
    const bool accepted=front.heard(owner,ap,bytes,n);
    if (!mlme.lastBeacon) {
        if (!accepted) { ++stats.ignored; return; }
        if (!control.apply(Step::Beacon,owner)) return;
#ifdef WA_BA_PROBE
        if (n>=36) diagnostics.ba.beacon=wa_wifi_ht_evidence(bytes+36,n-36,ap.channel);
#endif
        ++stats.first;
    }
    mlme.lastBeacon = now;
    if (wmm.active && n>=36) {
        Wmm next{};
        if (wa_wifi_wmm(bytes+36,n-36,&next)==2)
            pendingWmm=next.count==wmm.count ? Wmm{} : next;
    }
}

bool Client::encryptedGroup(const uint8_t *p, unsigned n, uint8_t channel) {
    if (!online() || !associated || !mlme.secure || channel!=ap.channel ||
        reply.kind==Received::Leave) return false;
    Security sec{};
    const unsigned size=auth.openGroup(p,n,decoded,sizeof decoded,sec);
    if (!size || size>sizeof decoded) return false;
    frame(decoded,size,channel,sec);
    erase(decoded,size);
    return true;
}

void Client::frame(const uint8_t *p, unsigned n, uint8_t channel, const Security &sec,RxFormat format) {
    if (!owner || closing || channel != ap.channel) return;
    const auto r = wa_wifi_read(&ap,local,p,n,&sec,&replay,rx,sizeof rx);
    switch (r.kind) {
    case Received::Auth:
    case Received::Associate:
        if (reply.kind == Received::Skip && mlme.attempts &&
            ((r.kind == Received::Auth && mlme.phase == Phase::Auth) ||
             (r.kind == Received::Associate && mlme.phase == Phase::Associate &&
              (p[0]&0xf0)==(previous.valid() ? 0x30 : 0x10)))) {
            reply = r;
#ifdef WA_BA_PROBE
            if (r.kind==Received::Associate && !r.status && n>=30)
                diagnostics.ba.association=wa_wifi_ht_evidence(p+30,n-30,ap.channel);
#endif
            if (r.kind==Received::Associate && !r.status && ap.wmm && n>=30) {
                wa_wifi_wmm(p+30,n-30,&wmm);
                const auto base=ChannelSpec(ap.channel);
                if (wmm.active && ap.offer.htValid) {
                    auto allow=[](const void *ctx,uint32_t spec) -> bool {
                        return static_cast<const Region *>(ctx)->permits(ChannelSpec::unpack(spec));
                    };
                    wa_wifi_negotiate(&ap.offer,p+30,n-30,base.packed(),
                                      &device.phy,offerWidth,offerStreams,offerVht,offerHe,allow,&region,&phy);
                } else phy=LinkPhy::legacy(base);
                operating=phy.operating();
                ap.ht=phy.asHt();
                ap.wmm=wmm.active;
            }
        }
        break;
    case Received::Leave:
        reply = r;
        break;
    case Received::Key:
        // One DMA batch may include association and the first handshake message. Save it until association
        // succeeds.
        if (mlme.secure && (associated || mlme.phase == Phase::Wait ||
            (reply.kind == Received::Associate && !reply.status)) &&
            messages < 4 && r.bytes <= sizeof inbox[0].message) {
            auto &slot = inbox[(head+messages)%4];
            slot.length = r.bytes;
            slot.protectedFrame = r.encrypted;
            __builtin_memcpy(slot.message,rx,r.bytes);
            ++messages;
            ++stats.keyRx;
        } else ++stats.ignored;
        break;
    case Received::Data: {
        const bool allowed=online() && reply.kind!=Received::Leave && control.apply(Step::Receive,owner,0,operating);
        if (allowed && front.ethernet(owner,rx,r.bytes,r.tid<8 ? Path{Interface::Station,0,r.tid}.category()
                                                   : Ac::BestEffort)) {
            ++stats.receive;
#ifdef WA_EVENT_PROBE
            if (const auto tag=EchoTrace::key(rx,r.bytes,true)) {
                auto &d=diagnostics.timing;
                const auto *lane=!r.group && r.tid<8 ? incoming[r.tid] : nullptr;
                // Only synchronous RX without reordering may use this frame's timestamp. Retry and More Data come
                // from frame control. More Data only conveys the AP's intent.
                const auto flags=uint8_t((p[1]&0x28)|(lane && lane->expiredBatch ? EchoTrace::Expired : 0));
                d.echo.note(EchoTrace::Deliver,owner,tag,0,d.stamp(),flags,r.sequence,0,0,
                            lane ? nullptr : &d.reception);
            }
#endif
            if (!r.group && r.tid<8) {
                ++ba.counters.rxQos;
                ba.counters.rxDetails+=format.aggregation!=RxFormat::Unknown;
                ba.counters.rxAmpdu+=format.aggregation==RxFormat::Aggregate;
                ba.counters.rxHt20+=format.ht20;
                ba.counters.rxVht+=format.mode==PhyMode::Vht;
                ba.counters.rxWide40+=format.widthMHz==40;
                ba.counters.rxWide80+=format.widthMHz==80;
                ba.counters.rxTwoStream+=format.streams>=2;
                ba.counters.rxHe+=format.mode==PhyMode::He;
            }
            traffic(wa_wifi_traffic(rx,r.bytes),false);
        } else {
#ifdef WA_EVENT_PROBE
            auto &d=diagnostics.timing;
            d.reception.reject=allowed ? EchoReception::Delivery : EchoReception::Permission;
            // Asynchronous reorder delivery belongs to a different RXD.
            if (r.group || r.tid>=8 || !incoming[r.tid])
                d.reception.rejectedTag=d.echo.offered(owner,EchoTrace::key(rx,r.bytes,true));
#endif
            ++stats.drops;
        }
        break;
    }
    default:
        ++stats.ignored;
    }
}

Offer Client::submit(Ticket task,uint64_t now,unsigned n) {
    // One device task serializes submission and completion. Skip occupied sequence slots on out-of-order
    // returns.
    for (unsigned i=0;i<receiptCount;++i) {
        if (!++serial) ++serial;
        auto &r=receipts[serial%receiptCount];
        if (r.serial) continue;
        task.serial=serial;
        const auto result=radio.send(task,now,operating,tx,n);
        if (result==Offer::Queued)
            r={serial,task.kind,task.payload,task.path.tid,task.withoutTid};
        return result;
    }
    return Offer::Busy;
}

bool Client::complete(Ticket task,TxResult result) {
    if (!owner || task.owner!=owner || !task.serial || !task.path.valid() ||
        task.path.interface!=Interface::Station) return false;
    auto &r=receipts[task.serial%receiptCount];
    if (r.serial!=task.serial || r.kind!=task.kind || r.payload!=task.payload ||
        r.tid!=task.path.tid || r.withoutTid!=task.withoutTid) return false;
#ifdef WA_EVENT_PROBE
    const auto echo=r.echo;
#endif
    r={};
    const bool ok=result==TxResult::Confirmed;
    const bool known=ok || result==TxResult::Failed;
    const auto tid=task.path.tid;
#ifdef WA_BA_PROBE
    if (known && task.kind==Kind::Action && task.baRequest && !closing)
        ++(ok ? diagnostics.ba.txOk : diagnostics.ba.txFail);
#endif
    if (task.kind==Kind::Action && result==TxResult::Failed) {
        // Replies can use the same TID. Complete only the agreement waiting for this request.
        auto &s=ba.send[tid];
        if (s.state==BaSession::Waiting && task.serial==s.requestSerial) s={};
    }
    if (task.kind==Kind::Network && !task.withoutTid && ap.ht.active() && ba.flights[tid]) {
        --ba.flights[tid];
        // Record TIDs with successfully completed data only. RX and completion callbacks cannot issue
        // commands.
        if (ok && device.blockAck.tx==BlockAckPolicy::Host && ba.send[tid].state==BaSession::Idle)
            ba.ready|=uint8_t(1u<<tid);
    }
    if (task.kind == Kind::Network || task.kind == Kind::Address) {
#ifdef WA_EVENT_PROBE
        // Elapsed time from submission to local completion including failures. This does not time AP
        // acknowledgments or peer reception.
        const auto done=diagnostics.timing.stamp();
        diagnostics.timing.stats.txReturn.record(task.submittedUs,done);
        diagnostics.timing.echo.note(EchoTrace::Complete,owner,echo,task.submittedUs,done,uint8_t(result));
#endif
        if (known) ++(ok ? stats.good : stats.failed);
        if (ok && online()) front.transmitted(owner,task.payload);
    }
    if (awaiting && task.serial == awaiting && sent == Sent::Pending) {
        sent = ok ? Sent::Done : Sent::Retry;
        awaiting = 0;
    }
    return true;
}

bool Client::issue(Action action, Kind kind, uint64_t now, bool &queued) {
    auto n = wa_wifi_manage_wide(&ap,local,action,sequence++,&device.phy,offerWidth,offerStreams,
                                       offerVht,offerHe,tx,sizeof tx,previous.valid() ? previous.bytes : nullptr);
    if (!n || n>sizeof tx) return false;
    if (action==Action::Associate && association.used) {
        if (association.used>sizeof tx-n) return false;
        __builtin_memcpy(tx+n,association.data,association.used);
        n+=association.used;
    }
    const auto r = submit({owner,0,kind},now,unsigned(n));
    queued = r == Offer::Queued;
    return queued || r == Offer::Busy;
}

bool Client::install(bool group) {
    const auto id = ++ids.install;
    const uint8_t slot = group ? answer.slot : 0;
    if (!control.apply(group ? Step::Group : Step::Pair,owner,id)) return false;
    // Keep vendor hardware key tables CCMP-only: TKIP group frames arrive undecrypted and open in software.
    const bool hardware = !group || !answer.tkipGroup;
    if ((hardware && !radio.install(group,slot,group ? answer.gtk : answer.temporal)) ||
        !wa_wifi_installed(&replay,group,slot,group ? answer.floor : 0)) {
        control.apply(Step::Rejected,owner,id);
        ++stats.keyErrors;
        return false;
    }
    if (!control.apply(Step::Installed,owner,id)) return false;
    if (!group) clearRx(); // Discard buffered traffic across PTK changes. GTK updates leave unicast RX windows intact.
    ++(group ? stats.group : stats.pair);
    if (group && online()) ++stats.renewals;
    return true;
}

bool Client::keys(uint64_t now) {
    if (sent == Sent::Done) {
        // Install keys only after transmitting message four. Repeated replies cannot reinstall keys or roll
        // back PN.
        if ((answer.pair && !install(false)) || (answer.group && !install(true)) ||
            !auth.commit()) return false;
        if (answer.pair && !control.apply(Step::Handshake,owner)) return false;
        erase(&answer,sizeof answer);
        sent = Sent::None;
        output = Output::Skip;
        keyDeadline = 0;
    }
    if (keyDeadline && now >= keyDeadline) { close(Cause::KeyTimeout); return true; }
    if (sent == Sent::Pending) return true;
    if (output == Output::Skip) {
        if (!messages) return true;
        auto &entry = inbox[head];
        output = auth.respond(entry.message,entry.length,entry.protectedFrame,answer);
        erase(&entry,sizeof entry);
        head = (head+1)%4;
        --messages;
        if (output == Output::Skip) return true;
        if (output == Output::Failure) { ++stats.keyErrors; close(Cause::KeyFailure); return true; }
        keyDeadline = now + 3000000;
    }
    if (!control.apply(Step::Eapol,owner,0,operating) || !answer.length ||
        answer.length > sizeof answer.message) return false;
    const auto n = wa_wifi_send(&ap,local,answer.message,answer.length,true,answer.protect,
                                  sequence++,tx,sizeof tx);
    if (!n) return false;
    const auto kind = output == Output::Second ? Kind::Eapol :
                      output == Output::Fourth ? Kind::Confirm : Kind::GroupAck;
    const auto result = submit({owner,0,kind},now,unsigned(n));
    if (result == Offer::Busy) return true;
    if (result != Offer::Queued) return false;
    ++stats.keyTx;
    awaiting = serial;
    sent = Sent::Pending;
    return true;
}

bool Client::tick(uint64_t now,bool initiate) {
    if (!owner) return true;
    if (closing) return drain(now);
    const auto event = reply;
    reply = {};
    if (event.kind != Received::Leave && associated && mlme.secure && !keys(now)) {
        if (!trial) return false;
        failure(Cause::KeyFailure,0);
    }
    if (closing) return drain(now);
    const bool report = associated && !online() && control.apply(Step::Report,owner);
    const auto work = wa_wifi_next(&mlme,now,&event,report);
    switch (work) {
    case Work::Auth:
    case Work::Associate: {
        bool queued;
        const bool first = work == Work::Auth;
        if (!issue(first ? Action::Auth : Action::Associate,first ? Kind::Auth : Kind::Associate,
                   now,queued)) return false;
        if (queued) {
            wa_wifi_sent(&mlme,now);
            ++(first ? stats.auth : stats.associate);
#ifdef WA_EVENT_PROBE
            if (!first && previous.valid()) ++diagnostics.reassociations;
#endif
        }
        return true;
    }
    case Work::Bind:
        aid = event.aid;
        if (!radio.bind(aid,wmm,phy) ||
            !control.apply(mlme.secure ? Step::Secure : Step::Open,owner,0,operating))
            return false;
        ++stats.associated;
        associated = true;
        front.associated(owner,ap,aid,phy);
        return true;
    case Work::Publish:
        if (ap.ht.active() && reorder) {
            for (uint8_t tid=0;tid<8;++tid)
                if (!reserveRx({owner,{Interface::Station,0,tid}},64,reorder->tid[tid])) return false;
        }
        trial=false;
        previous={};
        publishedAt = now;
        ++stats.links;
        front.joined(owner,ap,aid,phy);
        return true;
    case Work::Reject:
        if (event.kind==Received::Associate && previous.valid()) {
            previous={};
            mlme.attempts=0;
            mlme.due=0;
            return true;
        }
        failure(Cause::Rejected,event.status);
        break;
    case Work::Left: failure(Cause::PeerLeft,event.status); break;
    case Work::NoReply: close(Cause::NoReply,false); break;
    case Work::NoKey: close(Cause::KeyTimeout); break;
    case Work::NoBeacon: close(Cause::NoBeacon); break;
    case Work::None:
        if (online() && ap.ht.active() && canPull() &&
            control.apply(Step::Data,owner,0,operating) && !serviceBa(now,initiate)) return false;
        // Record parameters during RX. Change queues back home after key installation and all earlier
        // completions.
        if (changingQueues() && canScan() && radio.empty() &&
            control.apply(Step::Data,owner,0,operating)) {
            if (!radio.contention(pendingWmm)) return false;
            wmm=pendingWmm;
            pendingWmm={};
        }
        return true;
    default: return false;
    }
    return drain(now);
}

void Client::traffic(Payload kind, bool outgoing) {
    if (kind==Payload::Arp) ++(outgoing ? stats.arpOut : stats.arpIn);
    if (kind==Payload::Other || kind==Payload::Arp) return;
    ++(outgoing ? stats.ipOut : stats.ipIn);
    if (outgoing && kind==Payload::Configure) ++stats.dhcpOut;
    if (!outgoing && kind==Payload::Lease) ++stats.dhcpIn;
}

bool Client::route(Flow &flow) const {
    if (!flow.valid() || flow.path.interface!=Interface::Station || flow.owner!=owner) return false;
    if (!wmm.active) return !flow.path.tid;
    wmm.admit(flow.path);
    return true;
}

Offer Client::send(Flow flow, uint64_t now, const uint8_t *p, unsigned n,const LinkPolicy &policy) {
    const auto id=flow.owner;
    if (!online() || !route(flow) || !p || n < 14 || reply.kind == Received::Leave)
        return Offer::Drop;
    if (changingQueues()) return Offer::Busy;
    const auto kind = wa_wifi_traffic(p,n);
    const bool address = priority(kind);
    if (!address && blocked(flow)) return Offer::Busy;
    if (!control.apply(address ? Step::Address : Step::Data,id,0,operating)) return Offer::Busy;
    // Follow the regular frame path in the archived ieee80211_output.c. Reserve ADDBA SSN for the next QoS
    // frame. Pending traffic uses the regular queue and shares non-QoS numbering with address maintenance.
    const auto path=address ? Path{} : flow.path;
    const bool withoutTid=!address && ba.send[path.tid].state==BaSession::Waiting;
    const bool qos=wmm.active && !address && !withoutTid;
    auto &seq=qos ? qosSequence[path.tid] : sequence;
    const auto size = wa_wifi_send(&ap,local,p,n,false,mlme.secure,seq,tx,sizeof tx,qos ? path.tid : 16);
    if (!size) return Offer::Drop;
    Ticket task{id,0,address ? Kind::Address : Kind::Network,kind,path,withoutTid};
    if (policy.owner==id && policy.rts!=LinkPolicy::unspecified && size>policy.rts)
        task.attempts=policy.longAttempts;
#ifdef WA_EVENT_PROBE
    task.submittedUs=diagnostics.timing.stamp();
#endif
    const auto result = submit(task,now,unsigned(size));
    if (result == Offer::Queued) {
#ifdef WA_EVENT_PROBE
        receipts[serial%receiptCount].echo=EchoTrace::key(p,n,false);
#endif
#ifdef WA_BA_PROBE
        if (withoutTid) ++diagnostics.ba.singles;
#endif
        if (qos) ++ba.counters.txQos;
        if (qos && ap.ht.active()) {
            ba.counters.txEligible+=ba.send[path.tid].state==BaSession::Active;
            ++ba.flights[path.tid];
            ba.send[path.tid].since=now;
        }
        ++seq;
        ++stats.send;
        front.submitted(id,path.category(),n);
        traffic(kind,true);
    }
    return result;
}
}

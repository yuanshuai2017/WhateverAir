//! Single 20 MHz client's candidate checks and management frames. Read untrusted frames bytewise.
#![forbid(unsafe_code)]

use whateverair_core::{Channel, management::Bss, phy::PeerOffer};

pub const OPEN: u8 = 1;
pub const PERSONAL: u8 = 2;
#[path = "association_ie.rs"]
mod ie;
use ie::{client_rsn, tkip_group};
#[path = "rsn_ie.rs"]
mod choice;
use choice::{le, personal};
const RATES: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];

#[repr(C)]
pub struct Profile {
    pub bssid: [u8; 6],
    pub name: [u8; 32],
    pub channel: u8,
    signal: i8,
    pub length: u8,
    dtim: u8,
    pub protection: u8,
    transition: u8,
    interval: u16,
    capability: u16,
    // Use RATES order without chip-specific bit layouts in the protocol layer.
    rates: u16,
    basic_rates: u16,
    pub rsn_bytes: u16,
    pub rsn: [u8; 257],
    pub wmm: u8,
    pub ht: crate::ht::Ht,
    pub offer: PeerOffer,
}

pub fn profile(frame: &[u8], channel: u8, signal: i8, out: &mut Profile) -> Option<()> {
    let bss = Bss::parse(frame, channel, signal)?;
    out.bssid = bss.bssid;
    out.name.fill(0);
    out.name
        .get_mut(..bss.ssid.len())?
        .copy_from_slice(bss.ssid);
    out.length = bss.ssid.len() as u8;
    out.channel = channel;
    out.signal = signal;
    out.interval = bss.interval;
    out.capability = bss.capability;
    out.dtim = 1;
    out.rates = 0;
    out.basic_rates = 0;
    out.transition = 0;
    out.rsn_bytes = 0;
    out.rsn.fill(0);
    out.protection = 0;
    out.wmm = u8::from(crate::qos::decode(bss.ies, None).unwrap_or(0) != 0);

    out.ht = if out.wmm != 0 {
        crate::ht::peer(bss.ies, channel).unwrap_or_default()
    } else {
        crate::ht::Ht::default()
    };
    out.offer = PeerOffer::default();
    if out.wmm != 0 {
        let home = u32::from_le_bytes([channel, channel, if channel <= 14 { 2 } else { 5 }, 20]);
        if let Some(ch) = Channel::decode(home) {
            PeerOffer::parse_into(ch, bss.ies, false, &mut out.offer);
        }
    }

    let mut rest = bss.ies;
    let mut supported = true;
    let mut wpa = false;
    let mut basic = false;
    while !rest.is_empty() {
        let h = rest.first_chunk::<2>()?;
        let (ie, tail) = rest.split_at_checked(2 + usize::from(h[1]))?;
        rest = tail;
        let body = ie.get(2..)?;
        match h[0] {
            1 | 50 => {
                if h[0] == 1 {
                    supported &= !basic && (1..=8).contains(&body.len());
                    basic = true;
                }
                for &rate in body {
                    let idx = RATES.iter().position(|x| *x == rate & 127);
                    match idx {
                        Some(i) if i >= 4 || channel <= 14 => {
                            out.rates |= 1 << i;
                            if rate & 128 != 0 {
                                out.basic_rates |= 1 << i;
                            }
                        }
                        _ if rate & 128 != 0 => supported = false,
                        _ => (),
                    }
                }
            }
            5 => {
                if let Some(&v) = body.get(1) {
                    out.dtim = v.max(1)
                }
            }
            48 => {
                supported &= out.rsn_bytes == 0;
                out.rsn.get_mut(..ie.len())?.copy_from_slice(ie);
                out.rsn_bytes = ie.len() as u16;
                match personal(body) {
                    Some(sae) => out.transition = u8::from(sae),
                    None => supported = false,
                }
            }
            221 if body.starts_with(&[0, 80, 242, 1]) => wpa = true,
            _ => (),
        }
    }
    if supported
        && basic
        && out.rates != 0
        && bss.capability & 3 == 1
        && frame.get(10..16)? == out.bssid
    {
        out.protection = match (bss.capability & 16 != 0, out.rsn_bytes != 0) {
            (false, false) if !wpa => OPEN,
            (true, true) => PERSONAL,
            _ => 0,
        };
    }
    Some(())
}

#[inline(always)]
pub fn header(
    dst: &mut [u8],
    ap: &Profile,
    local: &[u8; 6],
    fc: [u8; 2],
    addr: &[u8; 6],
    seq: u16,
) -> Option<()> {
    let h = dst.first_chunk_mut::<24>()?;
    h[..2].copy_from_slice(&fc);
    h[2..4].fill(0);
    h[4..10].copy_from_slice(&ap.bssid);
    h[10..16].copy_from_slice(local);
    h[16..22].copy_from_slice(addr);
    h[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
    Some(())
}

fn append(dst: &mut [u8], used: &mut usize, bytes: &[u8]) -> Option<()> {
    let end = *used + bytes.len();
    dst.get_mut(*used..end)?.copy_from_slice(bytes);
    *used = end;
    Some(())
}

pub fn manage_wide(
    ap: &Profile,
    local: &[u8; 6],
    action: u8,
    seq: u16,
    caps: &whateverair_core::phy::LocalPhy,
    max_width: u8,
    max_streams: u8,
    allow_vht: bool,
    allow_he: bool,
    out: &mut [u8],
    previous: Option<&[u8; 6]>,
) -> Option<usize> {
    if !matches!(ap.protection, OPEN | PERSONAL) {
        return None;
    }
    let fc = match action {
        1 => [0xb0, 0],
        2 => [if previous.is_some() { 0x20 } else { 0 }, 0],
        3 => [0xc0, 0],
        4 => [0x48, 17],
        5 => [0x48, 1],
        _ => return None,
    };
    header(out, ap, local, fc, &ap.bssid, seq)?;
    let mut n = 24;
    match action {
        1 => append(out, &mut n, &[0, 0, 1, 0, 0, 0])?,
        2 => {
            if ap.length == 0 {
                return None;
            }
            let capability = 1 | (ap.capability & 0x0430);
            append(out, &mut n, &capability.to_le_bytes())?;
            append(out, &mut n, &[10, 0])?;
            if let Some(current_ap) = previous {
                append(out, &mut n, current_ap)?;
            }
            append(out, &mut n, &[0, ap.length])?;
            append(out, &mut n, ap.name.get(..usize::from(ap.length))?)?;
            if ap.channel <= 14 {
                append(
                    out,
                    &mut n,
                    &[1, 8, 2, 4, 11, 22, 12, 18, 24, 36, 50, 4, 48, 72, 96, 108],
                )?;
            } else {
                append(out, &mut n, &[1, 8, 12, 18, 24, 36, 48, 72, 96, 108])?;
            }
            if ap.protection == PERSONAL {
                let rsn = ap.rsn.get(..usize::from(ap.rsn_bytes))?;
                append(out, &mut n, client_rsn(tkip_group(rsn)))?;
            }
            let has_ht = ap.wmm != 0
                && (ap.ht.mask != 0
                    || (ap.offer.ht_valid != 0 && ap.offer.ht_valid <= max_streams));
            if has_ht {
                let ht_ie = crate::ht::offer(caps, max_width >= 40, max_streams)?;
                append(out, &mut n, &ht_ie)?;
                let has_vht = allow_vht && ap.channel > 14 && ap.offer.vht_valid != 0;
                if has_vht {
                    let vht_ie = caps.vht_offer(max_width >= 80, max_streams)?;
                    append(out, &mut n, &vht_ie)?;
                }
                if allow_he && ap.offer.he_compatible(max_streams, caps.he) && (ap.channel <= 14 || has_vht) {
                    let band = if ap.channel <= 14 {
                        whateverair_core::Band::Ghz2
                    } else {
                        whateverair_core::Band::Ghz5
                    };
                    let he_ie = caps.he_offer(band, max_width, max_streams)?;
                    append(out, &mut n, &he_ie)?;
                }
            }
            if ap.wmm != 0 {
                // Omit U-APSD. Require complete association response parameters before enabling QoS.
                append(out, &mut n, &[221, 7, 0, 80, 242, 2, 0, 1, 0])?;
            }
        }
        3 => append(out, &mut n, &[3, 0])?,
        _ => (),
    }
    Some(n)
}

#[repr(C)]
#[derive(Default)]
pub struct Reply {
    pub status: u16,
    pub aid: u16,
    pub bytes: u16,
    pub sequence: u16,
    pub kind: u8,
    pub group: u8,
    pub tid: u8,
    pub encrypted: u8,
}

pub fn management_reply(ap: &Profile, local: &[u8; 6], frame: &[u8]) -> Option<Reply> {
    let h = frame.first_chunk::<24>()?;
    if h[1] & 0xc7 != 0 || h[22] & 15 != 0 || h[10..16] != ap.bssid || h[16..22] != ap.bssid {
        return None;
    }
    let direct = h[4..10] == *local;
    let body = frame.get(24..)?;
    let mut r = Reply::default();
    match h[0] {
        0xb0 if direct && body.starts_with(&[0, 0, 2, 0]) => {
            r.kind = 1;
            r.status = le(body.get(4..)?)?;
        }
        0x10 | 0x30 if direct => {
            r.kind = 2;
            r.status = le(body.get(2..)?)?;
            r.aid = le(body.get(4..)?)? & 0x3fff;
            if r.status == 0 && !(1..=2007).contains(&r.aid) {
                return None;
            }
            let mut tail = body.get(6..)?;
            while !tail.is_empty() {
                let n = 2 + usize::from(*tail.get(1)?);
                tail = tail.get(n..)?;
            }
        }
        0xa0 | 0xc0 if direct || h[4..10] == [255; 6] => {
            r.kind = 3;
            r.status = le(body)?;
        }
        _ => return None,
    }
    Some(r)
}

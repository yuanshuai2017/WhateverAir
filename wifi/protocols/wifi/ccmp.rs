//! Authenticate one multicast or broadcast MSDU from the current WPA2 BSS. Preserve MAC headers for the
//! same port, source, LLC and replay checks as hardware RX. Leave PN advancement to the caller.
#![forbid(unsafe_code)]
use super::{crypto, rsn::Exchange};

pub fn open(s: &Exchange, frame: &[u8], out: &mut [u8]) -> Option<(usize, u64, u8)> {
    let h = frame.first_chunk::<24>()?;
    if h[1] & 0x47 != 0x42 || h[4] & 1 == 0 || h[10..16] != s.peer || h[22] & 15 != 0 {
        return None;
    }
    let (start, tid, aad_len) = match h[0] {
        8 if h[1] & 128 == 0 => (24, 0, 22),
        0x88 => {
            let q = *frame.get(24)?;
            if q & 128 != 0 {
                return None;
            }
            (if h[1] & 128 != 0 { 30 } else { 26 }, q & 15, 24)
        }
        _ => return None,
    };
    let (mac, body) = frame.split_at_checked(start)?;
    let (iv, sealed) = body.split_first_chunk::<8>()?;
    let (cipher, tag) = sealed.split_last_chunk::<8>()?;
    if iv[2] != 0 || iv[3] & 0x3f != 0x20 || !(8..=1512).contains(&cipher.len()) {
        return None;
    }
    if s.tkip_group() {
        return None;
    }
    let slot = iv[3] >> 6;
    let key = s.group_key(slot)?.first_chunk::<16>()?;
    let pn = u64::from_le_bytes([iv[0], iv[1], iv[4], iv[5], iv[6], iv[7], 0, 0]);
    if pn == 0 {
        return None;
    }
    // Three-address data. Mask Retry, Power Management, More Data, sequence and QoS HTC out of
    // authentication.
    let mut aad = [0u8; 24];
    aad[0] = h[0];
    aad[1] = 0x42;
    aad[2..20].copy_from_slice(&h[4..22]);
    aad[22] = tid;
    let mut nonce = [0u8; 13];
    nonce[0] = tid;
    nonce[1..7].copy_from_slice(&s.peer);
    nonce[7..].copy_from_slice(&pn.to_be_bytes()[2..]);
    let (header, plain) = out.split_at_mut_checked(start)?;
    if !crypto::open(key, &nonce, aad.get(..aad_len)?, cipher, tag, plain) {
        return None;
    }
    header.copy_from_slice(mac);
    Some((start + cipher.len(), pn, slot))
}

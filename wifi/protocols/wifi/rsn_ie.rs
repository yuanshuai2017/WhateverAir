//! Select viable WPA2 suites with one policy for WCL requests and advertisements.
const TKIP: [u8; 4] = [0, 15, 172, 2];
const CCMP: [u8; 4] = [0, 15, 172, 4];
const PSK: [u8; 4] = [0, 15, 172, 2];
const SAE: [u8; 4] = [0, 15, 172, 8];
#[inline(always)]
pub fn le(p: &[u8]) -> Option<u16> {
    Some(u16::from_le_bytes(*p.first_chunk()?))
}

fn list(input: &mut &[u8]) -> Option<(bool, bool, bool)> {
    let n = usize::from(le(input)?);
    let (values, tail) = input.get(2..)?.split_at_checked(n * 4)?;
    *input = tail;
    let (mut ccmp, mut psk, mut sae) = (false, false, false);
    for s in values.chunks_exact(4) {
        ccmp |= s == CCMP;
        psk |= s == PSK;
        sae |= s == SAE;
    }
    Some((ccmp, psk, sae))
}

/// RSN with CCMP-128 pairwise, CCMP-128 or TKIP group, and ordinary PSK only. No open fallback for
/// mandatory PMF or SAE-only networks.
pub fn personal(rsn: &[u8]) -> Option<bool> {
    let group = rsn.get(2..6)?;
    if le(rsn)? != 1 || (group != CCMP && group != TKIP) {
        return None;
    }
    let mut tail = rsn.get(6..)?;
    if !list(&mut tail)?.0 {
        return None;
    }
    let (_, psk, sae) = list(&mut tail)?;
    if !psk {
        return None;
    }
    if !tail.is_empty() {
        let caps = le(tail)?;
        if caps & 0x42 != 0 {
            return None;
        }
        tail = tail.get(2..)?;
        if !tail.is_empty() {
            let n = usize::from(le(tail)?);
            tail = tail.get(2 + n * 16..)?;
            if !matches!(tail.len(), 0 | 4) {
                return None;
            }
        }
    }
    Some(sae)
}

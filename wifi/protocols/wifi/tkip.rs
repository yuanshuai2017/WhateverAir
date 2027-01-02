//! Decrypt and authenticate one TKIP multicast or broadcast MSDU from a WPA2 mixed-mode BSS
//! (Pairwise CCMP-128 + Group TKIP). Preserve MAC headers for the same port, source, LLC and replay
//! checks as hardware RX. Leave TSC advancement to the caller.
#![forbid(unsafe_code)]
use super::{crypto, rsn::Exchange};

// IEEE 802.11-2020 Table 12-4 / Linux net/mac80211/tkip.c / hostap wlantest/tkip.c S-box.
const SBOX: [u16; 256] = [
    0xC6A5, 0xF884, 0xEE99, 0xF68D, 0xFF0D, 0xD6BD, 0xDEB1, 0x9154,
    0x6050, 0x0203, 0xCEA9, 0x567D, 0xE719, 0xB562, 0x4DE6, 0xEC9A,
    0x8F45, 0x1F9D, 0x8940, 0xFA87, 0xEF15, 0xB2EB, 0x8EC9, 0xFB0B,
    0x41EC, 0xB367, 0x5FFD, 0x45EA, 0x23BF, 0x53F7, 0xE496, 0x9B5B,
    0x75C2, 0xE11C, 0x3DAE, 0x4C6A, 0x6C5A, 0x7E41, 0xF502, 0x834F,
    0x685C, 0x51F4, 0xD134, 0xF908, 0xE293, 0xAB73, 0x6253, 0x2A3F,
    0x080C, 0x9552, 0x4665, 0x9D5E, 0x3028, 0x37A1, 0x0A0F, 0x2FB5,
    0x0E09, 0x2436, 0x1B9B, 0xDF3D, 0xCD26, 0x4E69, 0x7FCD, 0xEA9F,
    0x121B, 0x1D9E, 0x5874, 0x342E, 0x362D, 0xDCB2, 0xB4EE, 0x5BFB,
    0xA4F6, 0x764D, 0xB761, 0x7DCE, 0x527B, 0xDD3E, 0x5E71, 0x1397,
    0xA6F5, 0xB968, 0x0000, 0xC12C, 0x4060, 0xE31F, 0x79C8, 0xB6ED,
    0xD4BE, 0x8D46, 0x67D9, 0x724B, 0x94DE, 0x98D4, 0xB0E8, 0x854A,
    0xBB6B, 0xC52A, 0x4FE5, 0xED16, 0x86C5, 0x9AD7, 0x6655, 0x1194,
    0x8ACF, 0xE910, 0x0406, 0xFE81, 0xA0F0, 0x7844, 0x25BA, 0x4BE3,
    0xA2F3, 0x5DFE, 0x80C0, 0x058A, 0x3FAD, 0x21BC, 0x7048, 0xF104,
    0x63DF, 0x77C1, 0xAF75, 0x4263, 0x2030, 0xE51A, 0xFD0E, 0xBF6D,
    0x814C, 0x1814, 0x2635, 0xC32F, 0xBEE1, 0x35A2, 0x88CC, 0x2E39,
    0x9357, 0x55F2, 0xFC82, 0x7A47, 0xC8AC, 0xBAE7, 0x322B, 0xE695,
    0xC0A0, 0x1998, 0x9ED1, 0xA37F, 0x4466, 0x547E, 0x3BAB, 0x0B83,
    0x8CCA, 0xC729, 0x6BD3, 0x283C, 0xA779, 0xBCE2, 0x161D, 0xAD76,
    0xDB3B, 0x6456, 0x744E, 0x141E, 0x92DB, 0x0C0A, 0x486C, 0xB8E4,
    0x9F5D, 0xBD6E, 0x43EF, 0xC4A6, 0x39A8, 0x31A4, 0xD337, 0xF28B,
    0xD532, 0x8B43, 0x6E59, 0xDAB7, 0x018C, 0xB164, 0x9CD2, 0x49E0,
    0xD8B4, 0xACFA, 0xF307, 0xCF25, 0xCAAF, 0xF48E, 0x47E9, 0x1018,
    0x6FD5, 0xF088, 0x4A6F, 0x5C72, 0x3824, 0x57F1, 0x73C7, 0x9751,
    0xCB23, 0xA17C, 0xE89C, 0x3E21, 0x96DD, 0x61DC, 0x0D86, 0x0F85,
    0xE090, 0x7C42, 0x71C4, 0xCCAA, 0x90D8, 0x0605, 0xF701, 0x1C12,
    0xC2A3, 0x6A5F, 0xAEF9, 0x69D0, 0x1791, 0x9958, 0x3A27, 0x27B9,
    0xD938, 0xEB13, 0x2BB3, 0x2233, 0xD2BB, 0xA970, 0x0789, 0x33A7,
    0x2DB6, 0x3C22, 0x1592, 0xC920, 0x8749, 0xAAFF, 0x5078, 0xA57A,
    0x038F, 0x59F8, 0x0980, 0x1A17, 0x65DA, 0xD731, 0x84C6, 0xD0B8,
    0x82C3, 0x29B0, 0x5A77, 0x1E11, 0x7BCB, 0xA8FC, 0x6DD6, 0x2C3A,
];

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

#[inline(always)]
fn tkip_s(v: u16) -> u16 {
    SBOX[usize::from(v & 0xff)] ^ SBOX[usize::from(v >> 8)].swap_bytes()
}

fn phase1(tk: &[u8; 16], ta: &[u8; 6], iv32: u32) -> [u16; 5] {
    let tk_w = [
        u16::from_le_bytes([tk[0], tk[1]]),
        u16::from_le_bytes([tk[2], tk[3]]),
        u16::from_le_bytes([tk[4], tk[5]]),
        u16::from_le_bytes([tk[6], tk[7]]),
        u16::from_le_bytes([tk[8], tk[9]]),
        u16::from_le_bytes([tk[10], tk[11]]),
        u16::from_le_bytes([tk[12], tk[13]]),
        u16::from_le_bytes([tk[14], tk[15]]),
    ];
    let mut ttak = [
        (iv32 & 0xffff) as u16,
        (iv32 >> 16) as u16,
        u16::from_le_bytes([ta[0], ta[1]]),
        u16::from_le_bytes([ta[2], ta[3]]),
        u16::from_le_bytes([ta[4], ta[5]]),
    ];
    for i in 0u16..8 {
        let j = usize::from(i & 1);
        ttak[0] = ttak[0].wrapping_add(tkip_s(ttak[4] ^ tk_w[j]));
        ttak[1] = ttak[1].wrapping_add(tkip_s(ttak[0] ^ tk_w[2 + j]));
        ttak[2] = ttak[2].wrapping_add(tkip_s(ttak[1] ^ tk_w[4 + j]));
        ttak[3] = ttak[3].wrapping_add(tkip_s(ttak[2] ^ tk_w[6 + j]));
        ttak[4] = ttak[4]
            .wrapping_add(tkip_s(ttak[3] ^ tk_w[j]))
            .wrapping_add(i);
    }
    ttak
}

fn phase2(tk: &[u8; 16], ttak: &[u16; 5], iv16: u16) -> [u8; 16] {
    let tk0 = u16::from_le_bytes([tk[0], tk[1]]);
    let mut ppk = [
        ttak[0],
        ttak[1],
        ttak[2],
        ttak[3],
        ttak[4],
        ttak[4].wrapping_add(iv16),
    ];
    ppk[0] = ppk[0].wrapping_add(tkip_s(ppk[5] ^ tk0));
    ppk[1] = ppk[1].wrapping_add(tkip_s(ppk[0] ^ u16::from_le_bytes([tk[2], tk[3]])));
    ppk[2] = ppk[2].wrapping_add(tkip_s(ppk[1] ^ u16::from_le_bytes([tk[4], tk[5]])));
    ppk[3] = ppk[3].wrapping_add(tkip_s(ppk[2] ^ u16::from_le_bytes([tk[6], tk[7]])));
    ppk[4] = ppk[4].wrapping_add(tkip_s(ppk[3] ^ u16::from_le_bytes([tk[8], tk[9]])));
    ppk[5] = ppk[5].wrapping_add(tkip_s(ppk[4] ^ u16::from_le_bytes([tk[10], tk[11]])));

    ppk[0] = ppk[0].wrapping_add((ppk[5] ^ u16::from_le_bytes([tk[12], tk[13]])).rotate_right(1));
    ppk[1] = ppk[1].wrapping_add((ppk[0] ^ u16::from_le_bytes([tk[14], tk[15]])).rotate_right(1));
    ppk[2] = ppk[2].wrapping_add(ppk[1].rotate_right(1));
    ppk[3] = ppk[3].wrapping_add(ppk[2].rotate_right(1));
    ppk[4] = ppk[4].wrapping_add(ppk[3].rotate_right(1));
    ppk[5] = ppk[5].wrapping_add(ppk[4].rotate_right(1));

    let hi = (iv16 >> 8) as u8;
    let [p0l, p0h] = ppk[0].to_le_bytes();
    let [p1l, p1h] = ppk[1].to_le_bytes();
    let [p2l, p2h] = ppk[2].to_le_bytes();
    let [p3l, p3h] = ppk[3].to_le_bytes();
    let [p4l, p4h] = ppk[4].to_le_bytes();
    let [p5l, p5h] = ppk[5].to_le_bytes();
    [
        hi,
        (hi | 0x20) & 0x7f,
        (iv16 & 0xff) as u8,
        (((ppk[5] ^ tk0) >> 1) & 0xff) as u8,
        p0l,
        p0h,
        p1l,
        p1h,
        p2l,
        p2h,
        p3l,
        p3h,
        p4l,
        p4h,
        p5l,
        p5h,
    ]
}

const RC4_INIT: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        table[i] = i as u8;
        i += 1;
    }
    table
};

fn rc4_apply(key: &[u8; 16], plain: &mut [u8], mic: &mut [u8; 8], icv: &mut [u8; 4]) {
    let mut state = RC4_INIT;
    let mut j = 0u8;
    for i in 0..256usize {
        j = j.wrapping_add(state[i]).wrapping_add(key[i & 0x0f]);
        state.swap(i, usize::from(j));
    }
    let mut i = 0u8;
    j = 0;
    for byte in plain
        .iter_mut()
        .chain(mic.iter_mut())
        .chain(icv.iter_mut())
    {
        i = i.wrapping_add(1);
        j = j.wrapping_add(state[usize::from(i)]);
        state.swap(usize::from(i), usize::from(j));
        let k = state[usize::from(state[usize::from(i)].wrapping_add(state[usize::from(j)]))];
        *byte ^= k;
    }
    crypto::erase(&mut state);
}

fn crc32(plain: &[u8], mic: &[u8; 8]) -> [u8; 4] {
    let mut crc = 0xffff_ffffu32;
    for &b in plain.iter().chain(mic.iter()) {
        crc = CRC32_TABLE[usize::from((crc as u8) ^ b)] ^ (crc >> 8);
    }
    (!crc).to_le_bytes()
}

#[inline(always)]
fn michael_block(l: &mut u32, r: &mut u32) {
    *r ^= l.rotate_left(17);
    *l = l.wrapping_add(*r);
    *r ^= ((*l & 0x00ff_00ff) << 8) | ((*l & 0xff00_ff00) >> 8);
    *l = l.wrapping_add(*r);
    *r ^= l.rotate_left(3);
    *l = l.wrapping_add(*r);
    *r ^= l.rotate_right(2);
    *l = l.wrapping_add(*r);
}

fn michael_mic(key: &[u8; 8], da: &[u8; 6], sa: &[u8; 6], tid: u8, data: &[u8]) -> [u8; 8] {
    let mut l = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
    let mut r = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
    let hdr_words = [
        u32::from_le_bytes([da[0], da[1], da[2], da[3]]),
        u32::from_le_bytes([da[4], da[5], sa[0], sa[1]]),
        u32::from_le_bytes([sa[2], sa[3], sa[4], sa[5]]),
        u32::from_le_bytes([tid, 0, 0, 0]),
    ];
    for w in hdr_words {
        l ^= w;
        michael_block(&mut l, &mut r);
    }
    let mut chunks = data.chunks_exact(4);
    for word in &mut chunks {
        if let Some(&b) = word.first_chunk::<4>() {
            l ^= u32::from_le_bytes(b);
            michael_block(&mut l, &mut r);
        }
    }
    let mut tail = [0u8; 4];
    let rem = chunks.remainder();
    for (d, s) in tail.iter_mut().zip(rem.iter()) {
        *d = *s;
    }
    if let Some(mark) = tail.get_mut(rem.len()) {
        *mark = 0x5a;
    }
    l ^= u32::from_le_bytes(tail);
    michael_block(&mut l, &mut r);
    michael_block(&mut l, &mut r);
    let [l0, l1, l2, l3] = l.to_le_bytes();
    let [r0, r1, r2, r3] = r.to_le_bytes();
    [l0, l1, l2, l3, r0, r1, r2, r3]
}

pub fn open(s: &Exchange, frame: &[u8], out: &mut [u8]) -> Option<(usize, u64, u8)> {
    if !s.tkip_group() {
        return None;
    }
    let h = frame.first_chunk::<24>()?;
    if h[1] & 0x47 != 0x42 || h[4] & 1 == 0 || h[10..16] != s.peer || h[22] & 15 != 0 {
        return None;
    }
    let (start, tid) = match h[0] {
        8 if h[1] & 128 == 0 => (24, 0),
        0x88 => {
            let q = *frame.get(24)?;
            if q & 128 != 0 {
                return None;
            }
            (if h[1] & 128 != 0 { 30 } else { 26 }, q & 15)
        }
        _ => return None,
    };
    let (mac, body) = frame.split_at_checked(start)?;
    let (iv, sealed) = body.split_first_chunk::<8>()?;
    let (cipher_and_mic, icv_enc) = sealed.split_last_chunk::<4>()?;
    let (cipher, mic_enc) = cipher_and_mic.split_last_chunk::<8>()?;
    if iv[3] & 0x3f != 0x20 || !(8..=1512).contains(&cipher.len()) {
        return None;
    }
    let slot = iv[3] >> 6;
    let key = s.group_key(slot)?;
    let tsc = u64::from_le_bytes([iv[2], iv[0], iv[4], iv[5], iv[6], iv[7], 0, 0]);
    if tsc == 0 {
        return None;
    }
    let iv16 = u16::from_le_bytes([iv[2], iv[0]]);
    let iv32 = u32::from_le_bytes([iv[4], iv[5], iv[6], iv[7]]);
    let tk = key.first_chunk::<16>()?;
    // Per IEEE 802.11-2020 §12.7.1.4 and hostap wpa_supplicant_install_gtk, bytes 16..24 of the
    // wire TKIP GTK KDE hold the Authenticator-TX / Supplicant-RX Michael MIC key.
    let mic_key = key.get(16..24)?.first_chunk::<8>()?;
    let (header, rest) = out.split_at_mut_checked(start)?;
    let plain = rest.get_mut(..cipher.len())?;
    for (d, src) in plain.iter_mut().zip(cipher.iter()) {
        *d = *src;
    }
    let mut rx_mic = *mic_enc;
    let mut rx_icv = *icv_enc;

    let ttak = phase1(tk, &s.peer, iv32);
    let mut rc4key = phase2(tk, &ttak, iv16);
    rc4_apply(&rc4key, plain, &mut rx_mic, &mut rx_icv);
    crypto::erase(&mut rc4key);

    let calc_icv = crc32(plain, &rx_mic);
    let da = h.get(4..10)?.first_chunk::<6>()?;
    let sa = h.get(16..22)?.first_chunk::<6>()?;
    let mut calc_mic = michael_mic(mic_key, da, sa, tid, plain);
    let ok = crypto::equal(&calc_icv, &rx_icv) && crypto::equal(&calc_mic, &rx_mic);
    crypto::erase(&mut rx_mic);
    crypto::erase(&mut rx_icv);
    crypto::erase(&mut calc_mic);
    if !ok {
        crypto::erase(plain);
        return None;
    }
    for (d, src) in header.iter_mut().zip(mac.iter()) {
        *d = *src;
    }
    Some((start + cipher.len(), tsc, slot))
}

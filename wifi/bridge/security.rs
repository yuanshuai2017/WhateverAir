//! Fixed WPA2 boundary. Supply aligned, zeroed, disjoint storage for exclusive device-task use throughout
//! the exchange.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[path = "../protocols/wifi/association_ie.rs"]
mod ie;
#[path = "../protocols/wifi/ccmp.rs"]
mod ccmp;
#[path = "../protocols/wifi/rsn.rs"]
mod rsn;
#[path = "../protocols/wifi/tkip.rs"]
mod tkip;
use core::{mem, slice};
use rsn::{Exchange, FAILURE};

#[repr(C)]
pub struct Answer {
    floor: u64,
    length: u16,
    pair: u8,
    group: u8,
    slot: u8,
    protect: u8,
    tkip_group: u8,
    reserved: u8,
    temporal: [u8; 16],
    gtk: [u8; 32],
    message: [u8; 160],
}
const _: () = {
    assert!(mem::size_of::<Exchange>() <= 2048 && mem::align_of::<Exchange>() <= 8);
    assert!(mem::size_of::<Answer>() == 224 && mem::offset_of!(Answer, message) == 64);
};

mod crypto {
    unsafe extern "C" {
        fn wa_pmk(
            password: *const u8,
            length: usize,
            name: *const u8,
            n: usize,
            out: *mut u8,
        ) -> i32;
        fn wa_random(out: *mut u8);
        fn wa_equal(a: *const u8, b: *const u8, n: usize) -> i32;
        fn wa_erase(out: *mut u8, n: usize);
        fn wa_ptk(key: *const u8, context: *const u8, out: *mut u8) -> i32;
        fn wa_mic(ptk: *const u8, frame: *const u8, size: usize, out: *mut u8) -> i32;
        fn wa_unwrap(kek: *const u8, data: *const u8, n: usize, out: *mut u8) -> i32;
        fn wa_ccm_open(
            key: *const u8,
            nonce: *const u8,
            aad: *const u8,
            aad_len: usize,
            cipher: *const u8,
            n: usize,
            tag: *const u8,
            out: *mut u8,
            cap: usize,
        ) -> i32;
    }
    pub fn open(
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        cipher: &[u8],
        tag: &[u8; 8],
        out: &mut [u8],
    ) -> bool {
        unsafe {
            wa_ccm_open(
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                cipher.as_ptr(),
                cipher.len(),
                tag.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
            ) == 0
        }
    }
    pub fn pmk(pass: &[u8], name: &[u8], out: &mut [u8; 32]) -> bool {
        unsafe {
            wa_pmk(
                pass.as_ptr(),
                pass.len(),
                name.as_ptr(),
                name.len(),
                out.as_mut_ptr(),
            ) == 0
        }
    }
    pub fn random(out: &mut [u8; 32]) {
        unsafe { wa_random(out.as_mut_ptr()) }
    }
    pub fn erase(out: &mut [u8]) {
        unsafe { wa_erase(out.as_mut_ptr(), out.len()) }
    }
    pub fn equal<const N: usize>(left: &[u8; N], right: &[u8; N]) -> bool {
        unsafe { wa_equal(left.as_ptr(), right.as_ptr(), N) == 1 }
    }
    pub fn equal_slice(left: &[u8], right: &[u8]) -> bool {
        left.len() == right.len() && unsafe { wa_equal(left.as_ptr(), right.as_ptr(), left.len()) == 1 }
    }
    pub fn ptk(key: &[u8; 32], ctx: &[u8; 76], out: &mut [u8; 48]) -> bool {
        unsafe { wa_ptk(key.as_ptr(), ctx.as_ptr(), out.as_mut_ptr()) == 0 }
    }
    pub fn mic(key: &[u8; 48], p: &[u8], out: &mut [u8; 16]) -> bool {
        unsafe { wa_mic(key.as_ptr(), p.as_ptr(), p.len(), out.as_mut_ptr()) == 0 }
    }
    pub fn unwrap(key: &[u8; 48], p: &[u8], out: &mut [u8; 1400]) -> Option<usize> {
        if p.len() < 24 || p.len() > out.len() {
            return None;
        }
        let ok =
            unsafe { wa_unwrap(key[16..32].as_ptr(), p.as_ptr(), p.len(), out.as_mut_ptr()) == 0 };
        ok.then_some(p.len() - 8)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_rsn_start(
    storage: *mut u8,
    cap: usize,
    local: &[u8; 6],
    peer: &[u8; 6],
    name: *const u8,
    n: usize,
    ie: *const u8,
    ie_len: usize,
    form: u8,
    key: *const u8,
    bytes: usize,
    saved: Option<&mut [u8; 32]>,
) -> u8 {
    let ptr = storage.cast::<Exchange>();
    if !ptr.is_aligned()
        || ptr.is_null()
        || cap < mem::size_of::<Exchange>()
        || name.is_null()
        || key.is_null()
        || ie.is_null()
        || !(1..=32).contains(&n)
        || !(20..=257).contains(&ie_len)
        || bytes > 64
        || local == peer
    {
        return 0;
    }
    let s = unsafe { &mut *ptr };
    let Some(dest) = s.ie.get_mut(..ie_len) else {
        return 0;
    };
    dest.copy_from_slice(unsafe { slice::from_raw_parts(ie, ie_len) });
    s.ie_len = ie_len as u16;
    s.local = *local;
    s.peer = *peer;
    let input = unsafe { slice::from_raw_parts(key, bytes) };
    match form {
        1 if crypto::pmk(input, unsafe { slice::from_raw_parts(name, n) }, &mut s.pmk) => (),
        2 if bytes == 32 => s.pmk.copy_from_slice(input),
        _ => return 0,
    }
    if let Some(out) = saved {
        out.copy_from_slice(&s.pmk);
    }
    s.step = 1;
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_rsn_reply(
    s: &mut Exchange,
    p: *const u8,
    n: usize,
    enc: bool,
    out: &mut Answer,
) -> u8 {
    if p.is_null() || n > 1500 {
        return FAILURE;
    }
    s.respond(unsafe { slice::from_raw_parts(p, n) }, enc, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn wa_rsn_commit(s: &mut Exchange) -> u8 {
    s.commit() as u8
}

/// # Safety
/// Returned RX input and exclusive client scratch output must be disjoint with valid lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_rsn_group(
    s: &Exchange,
    p: *const u8,
    n: usize,
    dst: *mut u8,
    cap: usize,
    number: &mut u64,
    index: &mut u8,
) -> usize {
    if p.is_null() || dst.is_null() || !(48..=1562).contains(&n) || cap > 4096 {
        return 0;
    }
    let frame = unsafe { slice::from_raw_parts(p, n) };
    let out = unsafe { slice::from_raw_parts_mut(dst, cap) };
    let opened = if s.tkip_group() {
        tkip::open(s, frame, out)
    } else {
        ccmp::open(s, frame, out)
    };
    let Some((size, pn, slot)) = opened else {
        return 0;
    };
    *number = pn;
    *index = slot;
    size
}

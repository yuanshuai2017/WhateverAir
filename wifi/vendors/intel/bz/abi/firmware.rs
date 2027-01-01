#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[path = "../firmware.rs"]
#[allow(dead_code, unused_attributes)]
mod firmware;

use core::ptr;
use firmware::{HardwareType, MAX_LMAC_SECTIONS, MAX_PAGING_SECTIONS, MAX_UMAC_SECTIONS};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BzFwChunk {
    pub offset: u32,
    pub data: *const u8,
    pub len: u32,
}

#[repr(C)]
pub struct BzUcodeTable {
    pub core_release: u32,
    pub build: u32,
    pub phy_config: u32,
    pub calib_flow_trigger: u32,
    pub calib_event_trigger: u32,
    pub umac_err_addr: u32,
    pub lmac_err_addr: u32,
    pub iml: *const u8,
    pub iml_len: u32,
    pub embedded_pnvm: *const u8,
    pub embedded_pnvm_len: u32,
    pub fragmented_pnvm: u32,
    pub lmac_count: u32,
    pub umac_count: u32,
    pub paging_count: u32,
    pub lmac: [BzFwChunk; MAX_LMAC_SECTIONS],
    pub umac: [BzFwChunk; MAX_UMAC_SECTIONS],
    pub paging: [BzFwChunk; MAX_PAGING_SECTIONS],
}

#[repr(C)]
pub struct BzPnvmPair {
    pub chunk0: *const u8,
    pub len0: u32,
    pub chunk1: *const u8,
    pub len1: u32,
    pub version: u32,
    pub reduced_cap: u32,
}

/// # Safety
/// `data` must point to `size` readable bytes that outlive `out`, and `out` must be a valid
/// writable `BzUcodeTable`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_bz_parse_ucode(
    data: *const u8,
    size: usize,
    out: *mut BzUcodeTable,
) -> i32 {
    if data.is_null() || out.is_null() || size == 0 || size > (16 * 1024 * 1024) {
        return 0;
    }
    let slice = unsafe { core::slice::from_raw_parts(data, size) };
    let dst = unsafe { &mut *out };
    dst.core_release = 0;
    dst.build = 0;
    dst.phy_config = 0;
    dst.calib_flow_trigger = 0;
    dst.calib_event_trigger = 0;
    dst.umac_err_addr = 0;
    dst.lmac_err_addr = 0;
    dst.iml = ptr::null();
    dst.iml_len = 0;
    dst.embedded_pnvm = ptr::null();
    dst.embedded_pnvm_len = 0;
    dst.fragmented_pnvm = 0;
    dst.lmac_count = 0;
    dst.umac_count = 0;
    dst.paging_count = 0;

    struct TableSink<'a> {
        dst: &'a mut BzUcodeTable,
    }
    impl<'a> firmware::SectionSink<'a> for TableSink<'_> {
        #[inline(always)]
        fn push(&mut self, kind: u8, sec: firmware::Section<'a>) -> Result<(), firmware::Error> {
            if sec.data.len() > u32::MAX as usize {
                return Err(firmware::Error::TlvLength);
            }
            let chunk = BzFwChunk {
                offset: sec.offset,
                data: sec.data.as_ptr(),
                len: sec.data.len() as u32,
            };
            let (slot, count) = match kind {
                0 => (&mut self.dst.lmac, &mut self.dst.lmac_count),
                1 => (&mut self.dst.umac, &mut self.dst.umac_count),
                _ => (&mut self.dst.paging, &mut self.dst.paging_count),
            };
            let idx = *count as usize;
            if idx >= MAX_LMAC_SECTIONS {
                return Err(firmware::Error::SectionCount);
            }
            slot[idx] = chunk;
            *count += 1;
            Ok(())
        }
    }

    let mut sink = TableSink { dst };
    let res = firmware::visit_ucode(slice, &mut sink);

    match res {
        Ok(meta)
            if meta.iml.len() <= u32::MAX as usize
                && meta.embedded_pnvm.len() <= u32::MAX as usize =>
        {
            dst.core_release = meta.core_release;
            dst.build = meta.build;
            dst.phy_config = meta.phy_config;
            dst.calib_flow_trigger = meta.calib_flow_trigger;
            dst.calib_event_trigger = meta.calib_event_trigger;
            dst.umac_err_addr = meta.umac_err_addr;
            dst.lmac_err_addr = meta.lmac_err_addr;
            dst.iml = meta.iml.as_ptr();
            dst.iml_len = meta.iml.len() as u32;
            dst.embedded_pnvm = if meta.embedded_pnvm.is_empty() {
                ptr::null()
            } else {
                meta.embedded_pnvm.as_ptr()
            };
            dst.embedded_pnvm_len = meta.embedded_pnvm.len() as u32;
            dst.fragmented_pnvm = u32::from(meta.fragmented_pnvm);
            1
        }
        _ => 0,
    }
}

/// # Safety
/// `data` must point to `size` readable bytes that outlive `out`, and `out` must be a valid
/// writable `BzPnvmPair`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wa_bz_select_pnvm(
    data: *const u8,
    size: usize,
    sku0: u32,
    sku1: u32,
    sku2: u32,
    mac_type: u16,
    rf_id: u16,
    out: *mut BzPnvmPair,
) -> i32 {
    if data.is_null() || out.is_null() || size == 0 || size > (4 * 1024 * 1024) {
        return 0;
    }
    let slice = unsafe { core::slice::from_raw_parts(data, size) };
    let dst = unsafe { &mut *out };
    dst.chunk0 = ptr::null();
    dst.len0 = 0;
    dst.chunk1 = ptr::null();
    dst.len1 = 0;
    dst.version = 0;
    dst.reduced_cap = 0;

    let hw = HardwareType { mac_type, rf_id };
    match firmware::select_pnvm_pair(slice, [sku0, sku1, sku2], hw) {
        Ok((c0, c1, ver, reduced))
            if c0.len() <= u32::MAX as usize && c1.len() <= u32::MAX as usize =>
        {
            dst.chunk0 = c0.as_ptr();
            dst.len0 = c0.len() as u32;
            dst.chunk1 = c1.as_ptr();
            dst.len1 = c1.len() as u32;
            dst.version = ver;
            dst.reduced_cap = u32::from(reduced);
            1
        }
        _ => 0,
    }
}

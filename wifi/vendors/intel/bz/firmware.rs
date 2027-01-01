//! Parse Intel BE200 (BZ / gl-c0-fm-c0) TLV ucode and PNVM images without allocation.
//! Aligns with upstream Linux drivers/net/wireless/intel/iwlwifi/{iwl-drv.c,fw/file.h,fw/pnvm.c,pcie/ctxt-info-v2.c}.
#![no_std]
#![forbid(unsafe_code)]

/// Magic value identifying TLV-formatted Intel ucode (`IWL_TLV_UCODE_MAGIC`).
pub const TLV_MAGIC: u32 = 0x0a4c_5749;
/// Fixed length of `struct iwl_tlv_ucode_header`.
pub const HEADER_LEN: usize = 88;
/// Section offset separating CPU1 (LMAC) and CPU2 (UMAC) images.
pub const CPU1_CPU2_SEPARATOR: u32 = 0xffff_cccc;
/// Section offset separating UMAC and paging (virtual) images.
pub const PAGING_SEPARATOR: u32 = 0xaaaa_bbbb;
/// Deprecated separator ignored inside PNVM `SEC_RT` TLVs.
pub const PNVM_DEPRECATED_SEPARATOR: u32 = 0xdddd_eeee;
/// `IWL_CFG_RF_TYPE_FM` (Gale Peak / BE200 RF module ID).
pub const RF_TYPE_FM: u16 = 0x0112;
/// `IWL_PNVM_REDUCED_CAP_BIT` in `sku_id[0]`.
pub const PNVM_REDUCED_CAP_BIT: u32 = 1 << 25;
/// `FW_ADDR_CACHE_CONTROL` MSB mask stripped from SRAM error-table pointers (`fw/img.h:127`).
pub const FW_ADDR_CACHE_CONTROL: u32 = 0xc000_0000;

/// Context Info v2 DRAM map limits (`IWL_MAX_DRAM_ENTRY = 64` in `fw/api/ctxt-info.h`).
pub const MAX_LMAC_SECTIONS: usize = 64;
pub const MAX_UMAC_SECTIONS: usize = 64;
pub const MAX_PAGING_SECTIONS: usize = 64;
/// Maximum PNVM DRAM payload chunks (`IPC_DRAM_MAP_ENTRY_NUM_MAX`).
pub const MAX_PNVM_CHUNKS: usize = 32;

const MAX_API_WORDS: usize = 4;
const MAX_CAPA_WORDS: usize = 6;

const TLV_SEC_RT: u32 = 19;
const TLV_DEF_CALIB: u32 = 22;
const TLV_PHY_SKU: u32 = 23;
const TLV_NUM_OF_CPU: u32 = 27;
const TLV_API_CHANGES_SET: u32 = 29;
const TLV_ENABLED_CAPABILITIES: u32 = 30;
const TLV_PAGING: u32 = 32;
const TLV_FW_VERSION: u32 = 36;
const TLV_CMD_VERSIONS: u32 = 48;
const TLV_IML: u32 = 52;
const TLV_UMAC_DEBUG_ADDRS: u32 = 54;
const TLV_LMAC_DEBUG_ADDRS: u32 = 55;
const TLV_HW_TYPE: u32 = 58;
const TLV_PNVM_VERSION: u32 = 62;
const TLV_PNVM_SKU: u32 = 64;
const TLV_PNVM_DATA: u32 = 74;
const TLV_FW_NUM_STATIONS: u32 = 0x100;
const TLV_FW_NUM_LINKS: u32 = 0x101;
const TLV_FW_NUM_BEACONS: u32 = 0x102;
const TLV_FW_NUM_MCAST_KEY_ENTRIES: u32 = 0x103;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Size,
    Magic,
    TlvLength,
    SectionCount,
    SectionOrder,
    MissingIml,
    MissingSections,
    UnsupportedCpuCount,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareType {
    pub mac_type: u16,
    pub rf_id: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section<'a> {
    pub offset: u32,
    pub data: &'a [u8],
}

impl<'a> Section<'a> {
    const EMPTY: Self = Self {
        offset: 0,
        data: &[],
    };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SectionPhase {
    Lmac,
    Umac,
    Paging,
}

pub struct Image<'a> {
    core_release: u32,
    build: u32,
    num_cpus: u32,
    phy_config: u32,
    calib_flow_trigger: u32,
    calib_event_trigger: u32,
    umac_err_addr: u32,
    lmac_err_addr: u32,
    paging_mem_size: u32,
    hw_type: Option<HardwareType>,
    num_stations: u32,
    num_links: u32,
    num_beacons: u32,
    num_mcast_keys: u32,
    iml: &'a [u8],
    embedded_pnvm: Option<&'a [u8]>,
    cmd_versions: &'a [u8],
    api_bits: [u32; MAX_API_WORDS],
    capa_bits: [u32; MAX_CAPA_WORDS],
    lmac: [Section<'a>; MAX_LMAC_SECTIONS],
    lmac_count: usize,
    umac: [Section<'a>; MAX_UMAC_SECTIONS],
    umac_count: usize,
    paging: [Section<'a>; MAX_PAGING_SECTIONS],
    paging_count: usize,
}

pub struct PnvmImage<'a> {
    sku_id: [u32; 3],
    version: u32,
    hw_type: HardwareType,
    reduced_cap: bool,
    chunks: [&'a [u8]; MAX_PNVM_CHUNKS],
    chunk_count: usize,
}

fn le16(bytes: &[u8], start: usize) -> Result<u16, Error> {
    let raw: [u8; 2] = bytes
        .get(start..)
        .and_then(|s| s.first_chunk())
        .copied()
        .ok_or(Error::Size)?;
    Ok(u16::from_le_bytes(raw))
}

fn le32(bytes: &[u8], start: usize) -> Result<u32, Error> {
    let raw: [u8; 4] = bytes
        .get(start..)
        .and_then(|s| s.first_chunk())
        .copied()
        .ok_or(Error::Size)?;
    Ok(u32::from_le_bytes(raw))
}

fn next_tlv<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<Option<(u32, &'a [u8])>, Error> {
    if *pos == bytes.len() {
        return Ok(None);
    }
    let remaining = bytes.len() - *pos;
    if remaining < 8 {
        return Err(Error::Size);
    }
    let tlv_type = le32(bytes, *pos)?;
    let tlv_len = le32(bytes, *pos + 4)? as usize;
    let payload_start = *pos + 8;
    let padded = tlv_len
        .checked_add(3)
        .map(|n| n & !3)
        .ok_or(Error::TlvLength)?;
    if bytes.len() - payload_start < tlv_len || bytes.len() - payload_start < padded {
        return Err(Error::TlvLength);
    }
    let payload = &bytes[payload_start..payload_start + tlv_len];
    *pos = payload_start + padded;
    Ok(Some((tlv_type, payload)))
}

impl<'a> Image<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() <= HEADER_LEN {
            return Err(Error::Size);
        }
        if le32(bytes, 0)? != 0 || le32(bytes, 4)? != TLV_MAGIC {
            return Err(Error::Magic);
        }
        let mut image = Self {
            core_release: le32(bytes, 72)?,
            build: le32(bytes, 76)?,
            num_cpus: 1,
            phy_config: 0,
            calib_flow_trigger: 0,
            calib_event_trigger: 0,
            umac_err_addr: 0,
            lmac_err_addr: 0,
            paging_mem_size: 0,
            hw_type: None,
            num_stations: 0,
            num_links: 0,
            num_beacons: 0,
            num_mcast_keys: 0,
            iml: &[],
            embedded_pnvm: None,
            cmd_versions: &[],
            api_bits: [0; MAX_API_WORDS],
            capa_bits: [0; MAX_CAPA_WORDS],
            lmac: [Section::EMPTY; MAX_LMAC_SECTIONS],
            lmac_count: 0,
            umac: [Section::EMPTY; MAX_UMAC_SECTIONS],
            umac_count: 0,
            paging: [Section::EMPTY; MAX_PAGING_SECTIONS],
            paging_count: 0,
        };

        let mut phase = SectionPhase::Lmac;
        let mut pos = HEADER_LEN;
        while let Some((tlv_type, payload)) = next_tlv(bytes, &mut pos)? {
            match tlv_type {
                TLV_SEC_RT => {
                    if payload.len() < 4 {
                        return Err(Error::TlvLength);
                    }
                    let offset = le32(payload, 0)?;
                    let data = &payload[4..];
                    if offset == CPU1_CPU2_SEPARATOR {
                        if phase != SectionPhase::Lmac || image.lmac_count == 0 {
                            return Err(Error::SectionOrder);
                        }
                        phase = SectionPhase::Umac;
                    } else if offset == PAGING_SEPARATOR {
                        if phase != SectionPhase::Umac || image.umac_count == 0 {
                            return Err(Error::SectionOrder);
                        }
                        phase = SectionPhase::Paging;
                    } else {
                        if data.is_empty() {
                            return Err(Error::TlvLength);
                        }
                        let sec = Section { offset, data };
                        match phase {
                            SectionPhase::Lmac => {
                                if image.lmac_count >= MAX_LMAC_SECTIONS {
                                    return Err(Error::SectionCount);
                                }
                                image.lmac[image.lmac_count] = sec;
                                image.lmac_count += 1;
                            }
                            SectionPhase::Umac => {
                                if image.umac_count >= MAX_UMAC_SECTIONS {
                                    return Err(Error::SectionCount);
                                }
                                image.umac[image.umac_count] = sec;
                                image.umac_count += 1;
                            }
                            SectionPhase::Paging => {
                                if image.paging_count >= MAX_PAGING_SECTIONS {
                                    return Err(Error::SectionCount);
                                }
                                image.paging[image.paging_count] = sec;
                                image.paging_count += 1;
                            }
                        }
                    }
                }
                TLV_DEF_CALIB => {
                    if payload.len() < 12 {
                        return Err(Error::TlvLength);
                    }
                    if le32(payload, 0)? == 0 {
                        image.calib_flow_trigger = le32(payload, 4)?;
                        image.calib_event_trigger = le32(payload, 8)?;
                    }
                }
                TLV_PHY_SKU => {
                    if payload.len() != 4 {
                        return Err(Error::TlvLength);
                    }
                    image.phy_config = le32(payload, 0)?;
                }
                TLV_NUM_OF_CPU => {
                    if payload.len() != 4 {
                        return Err(Error::TlvLength);
                    }
                    image.num_cpus = le32(payload, 0)?;
                    if image.num_cpus != 2 {
                        return Err(Error::UnsupportedCpuCount);
                    }
                }
                TLV_API_CHANGES_SET => {
                    if payload.len() != 8 {
                        return Err(Error::TlvLength);
                    }
                    let index = le32(payload, 0)? as usize;
                    let flags = le32(payload, 4)?;
                    if index < MAX_API_WORDS {
                        image.api_bits[index] |= flags;
                    }
                }
                TLV_ENABLED_CAPABILITIES => {
                    if payload.len() != 8 {
                        return Err(Error::TlvLength);
                    }
                    let index = le32(payload, 0)? as usize;
                    let flags = le32(payload, 4)?;
                    if index < MAX_CAPA_WORDS {
                        image.capa_bits[index] |= flags;
                    }
                }
                TLV_PAGING => {
                    if payload.len() != 4 {
                        return Err(Error::TlvLength);
                    }
                    image.paging_mem_size = le32(payload, 0)?;
                }
                TLV_FW_VERSION => {
                    if payload.len() < 8 {
                        return Err(Error::TlvLength);
                    }
                    image.core_release = le32(payload, 0)?;
                    image.build = le32(payload, 4)?;
                }
                TLV_CMD_VERSIONS => {
                    image.cmd_versions = payload;
                }
                TLV_IML => {
                    if payload.is_empty() {
                        return Err(Error::MissingIml);
                    }
                    image.iml = payload;
                }
                TLV_UMAC_DEBUG_ADDRS => {
                    if payload.len() < 8 {
                        return Err(Error::TlvLength);
                    }
                    image.umac_err_addr = le32(payload, 0)? & !FW_ADDR_CACHE_CONTROL;
                }
                TLV_LMAC_DEBUG_ADDRS => {
                    if payload.len() < 32 {
                        return Err(Error::TlvLength);
                    }
                    image.lmac_err_addr = le32(payload, 0)? & !FW_ADDR_CACHE_CONTROL;
                }
                TLV_HW_TYPE => {
                    if payload.len() < 4 {
                        return Err(Error::TlvLength);
                    }
                    image.hw_type = Some(HardwareType {
                        mac_type: le16(payload, 0)?,
                        rf_id: le16(payload, 2)?,
                    });
                }
                TLV_PNVM_DATA => {
                    if !payload.is_empty() {
                        image.embedded_pnvm = Some(payload);
                    }
                }
                TLV_FW_NUM_STATIONS => {
                    if payload.len() != 4 {
                        return Err(Error::TlvLength);
                    }
                    image.num_stations = le32(payload, 0)?;
                }
                TLV_FW_NUM_LINKS => {
                    if payload.len() != 4 {
                        return Err(Error::TlvLength);
                    }
                    image.num_links = le32(payload, 0)?;
                }
                TLV_FW_NUM_BEACONS => {
                    if payload.len() != 4 {
                        return Err(Error::TlvLength);
                    }
                    image.num_beacons = le32(payload, 0)?;
                }
                TLV_FW_NUM_MCAST_KEY_ENTRIES => {
                    if payload.len() != 4 {
                        return Err(Error::TlvLength);
                    }
                    image.num_mcast_keys = le32(payload, 0)?;
                }
                _ => {}
            }
        }

        if image.iml.is_empty() {
            return Err(Error::MissingIml);
        }
        if image.lmac_count == 0 || image.umac_count == 0 {
            return Err(Error::MissingSections);
        }
        Ok(image)
    }

    pub fn core_release(&self) -> u32 {
        self.core_release
    }

    pub fn build(&self) -> u32 {
        self.build
    }

    pub fn num_cpus(&self) -> u32 {
        self.num_cpus
    }

    pub fn phy_config(&self) -> u32 {
        self.phy_config
    }

    pub fn calib_flow_trigger(&self) -> u32 {
        self.calib_flow_trigger
    }

    pub fn calib_event_trigger(&self) -> u32 {
        self.calib_event_trigger
    }

    pub fn umac_err_addr(&self) -> u32 {
        self.umac_err_addr
    }

    pub fn lmac_err_addr(&self) -> u32 {
        self.lmac_err_addr
    }

    pub fn embedded_pnvm(&self) -> Option<&'a [u8]> {
        self.embedded_pnvm
    }

    pub fn paging_mem_size(&self) -> u32 {
        self.paging_mem_size
    }

    pub fn hw_type(&self) -> Option<HardwareType> {
        self.hw_type
    }

    pub fn num_stations(&self) -> u32 {
        self.num_stations
    }

    pub fn num_links(&self) -> u32 {
        self.num_links
    }

    pub fn num_beacons(&self) -> u32 {
        self.num_beacons
    }

    pub fn num_mcast_keys(&self) -> u32 {
        self.num_mcast_keys
    }

    pub fn iml(&self) -> &'a [u8] {
        self.iml
    }

    pub fn cmd_versions(&self) -> &'a [u8] {
        self.cmd_versions
    }

    pub fn lmac_sections(&self) -> &[Section<'a>] {
        &self.lmac[..self.lmac_count]
    }

    pub fn umac_sections(&self) -> &[Section<'a>] {
        &self.umac[..self.umac_count]
    }

    pub fn paging_sections(&self) -> &[Section<'a>] {
        &self.paging[..self.paging_count]
    }

    pub fn has_api(&self, bit: u32) -> bool {
        let word = (bit / 32) as usize;
        word < MAX_API_WORDS && (self.api_bits[word] & (1u32 << (bit % 32))) != 0
    }

    pub fn has_capa(&self, bit: u32) -> bool {
        let word = (bit / 32) as usize;
        word < MAX_CAPA_WORDS && (self.capa_bits[word] & (1u32 << (bit % 32))) != 0
    }

    pub fn select_embedded_pnvm(
        &self,
        sku_id: [u32; 3],
        hw: HardwareType,
    ) -> Result<PnvmImage<'a>, Error> {
        let raw = self.embedded_pnvm.ok_or(Error::NotFound)?;
        PnvmImage::parse(raw, sku_id, hw)
    }
}

impl<'a> PnvmImage<'a> {
    pub fn parse(bytes: &'a [u8], sku_id: [u32; 3], hw: HardwareType) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::Size);
        }
        let mut pos = 0usize;
        let mut matched: Option<Self> = None;

        while let Some((tlv_type, payload)) = next_tlv(bytes, &mut pos)? {
            if tlv_type != TLV_PNVM_SKU {
                continue;
            }
            if payload.len() < 12 {
                return Err(Error::TlvLength);
            }
            let entry_sku = [le32(payload, 0)?, le32(payload, 4)?, le32(payload, 8)?];
            if entry_sku != sku_id {
                continue;
            }

            let mut candidate = Self {
                sku_id,
                version: 0,
                hw_type: hw,
                reduced_cap: (sku_id[0] & PNVM_REDUCED_CAP_BIT) != 0 && hw.rf_id == RF_TYPE_FM,
                chunks: [&[]; MAX_PNVM_CHUNKS],
                chunk_count: 0,
            };
            let mut hw_match = false;
            let mut sub_pos = pos;
            while let Some((sub_type, sub_payload)) = next_tlv(bytes, &mut sub_pos)? {
                match sub_type {
                    TLV_PNVM_SKU => break,
                    TLV_PNVM_VERSION => {
                        if sub_payload.len() >= 4 {
                            candidate.version = le32(sub_payload, 0)?;
                        }
                    }
                    TLV_HW_TYPE => {
                        if !hw_match && sub_payload.len() >= 4 {
                            let mac_type = le16(sub_payload, 0)?;
                            let rf_id = le16(sub_payload, 2)?;
                            if mac_type == hw.mac_type && rf_id == hw.rf_id {
                                hw_match = true;
                            }
                        }
                    }
                    TLV_SEC_RT => {
                        if sub_payload.len() < 4 {
                            return Err(Error::TlvLength);
                        }
                        if le32(sub_payload, 0)? == PNVM_DEPRECATED_SEPARATOR {
                            continue;
                        }
                        let data = &sub_payload[4..];
                        if data.is_empty() {
                            return Err(Error::TlvLength);
                        }
                        if candidate.chunk_count >= MAX_PNVM_CHUNKS {
                            return Err(Error::SectionCount);
                        }
                        candidate.chunks[candidate.chunk_count] = data;
                        candidate.chunk_count += 1;
                    }
                    _ => {}
                }
            }
            if hw_match && candidate.chunk_count > 0 && matched.is_none() {
                matched = Some(candidate);
            }
        }

        matched.ok_or(Error::NotFound)
    }

    pub fn sku_id(&self) -> [u32; 3] {
        self.sku_id
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn hw_type(&self) -> HardwareType {
        self.hw_type
    }

    pub fn reduced_cap(&self) -> bool {
        self.reduced_cap
    }

    pub fn chunks(&self) -> &[&'a [u8]] {
        &self.chunks[..self.chunk_count]
    }

    pub fn total_bytes(&self) -> usize {
        let mut total = 0usize;
        for chunk in self.chunks() {
            total += chunk.len();
        }
        total
    }
}

pub trait SectionSink<'a> {
    fn push(&mut self, kind: u8, sec: Section<'a>) -> Result<(), Error>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UcodeMeta<'a> {
    pub core_release: u32,
    pub build: u32,
    pub phy_config: u32,
    pub calib_flow_trigger: u32,
    pub calib_event_trigger: u32,
    pub umac_err_addr: u32,
    pub lmac_err_addr: u32,
    pub iml: &'a [u8],
    pub embedded_pnvm: &'a [u8],
    pub fragmented_pnvm: bool,
}

/// Streaming TLV ucode parser for small kernel stacks: invokes `sink` in place without
/// constructing the full 4.6 KiB `Image` struct on the stack.
#[inline(always)]
pub fn visit_ucode<'a, S: SectionSink<'a>>(
    bytes: &'a [u8],
    sink: &mut S,
) -> Result<UcodeMeta<'a>, Error> {
    if bytes.len() <= HEADER_LEN {
        return Err(Error::Size);
    }
    if le32(bytes, 0)? != 0 || le32(bytes, 4)? != TLV_MAGIC {
        return Err(Error::Magic);
    }
    let mut core_release = le32(bytes, 72)?;
    let mut build = le32(bytes, 76)?;
    let mut phy_config = 0u32;
    let mut calib_flow_trigger = 0u32;
    let mut calib_event_trigger = 0u32;
    let mut umac_err_addr = 0u32;
    let mut lmac_err_addr = 0u32;
    let mut iml: &'a [u8] = &[];
    let mut embedded_pnvm: &'a [u8] = &[];
    let mut fragmented_pnvm = false;
    let mut lmac_count = 0usize;
    let mut umac_count = 0usize;
    let mut paging_count = 0usize;
    let mut phase = SectionPhase::Lmac;
    let mut pos = HEADER_LEN;

    while let Some((tlv_type, payload)) = next_tlv(bytes, &mut pos)? {
        match tlv_type {
            TLV_SEC_RT => {
                if payload.len() < 4 {
                    return Err(Error::TlvLength);
                }
                let offset = le32(payload, 0)?;
                let data = &payload[4..];
                if offset == CPU1_CPU2_SEPARATOR {
                    if phase != SectionPhase::Lmac || lmac_count == 0 {
                        return Err(Error::SectionOrder);
                    }
                    phase = SectionPhase::Umac;
                } else if offset == PAGING_SEPARATOR {
                    if phase != SectionPhase::Umac || umac_count == 0 {
                        return Err(Error::SectionOrder);
                    }
                    phase = SectionPhase::Paging;
                } else {
                    if data.is_empty() {
                        return Err(Error::TlvLength);
                    }
                    let sec = Section { offset, data };
                    let kind = match phase {
                        SectionPhase::Lmac => {
                            if lmac_count >= MAX_LMAC_SECTIONS {
                                return Err(Error::SectionCount);
                            }
                            lmac_count += 1;
                            0u8
                        }
                        SectionPhase::Umac => {
                            if umac_count >= MAX_UMAC_SECTIONS {
                                return Err(Error::SectionCount);
                            }
                            umac_count += 1;
                            1u8
                        }
                        SectionPhase::Paging => {
                            if paging_count >= MAX_PAGING_SECTIONS {
                                return Err(Error::SectionCount);
                            }
                            paging_count += 1;
                            2u8
                        }
                    };
                    sink.push(kind, sec)?;
                }
            }
            TLV_DEF_CALIB => {
                if payload.len() < 12 {
                    return Err(Error::TlvLength);
                }
                if le32(payload, 0)? == 0 {
                    calib_flow_trigger = le32(payload, 4)?;
                    calib_event_trigger = le32(payload, 8)?;
                }
            }
            TLV_PHY_SKU => {
                if payload.len() != 4 {
                    return Err(Error::TlvLength);
                }
                phy_config = le32(payload, 0)?;
            }
            TLV_NUM_OF_CPU => {
                if payload.len() != 4 {
                    return Err(Error::TlvLength);
                }
                if le32(payload, 0)? != 2 {
                    return Err(Error::UnsupportedCpuCount);
                }
            }
            TLV_FW_VERSION => {
                if payload.len() < 8 {
                    return Err(Error::TlvLength);
                }
                core_release = le32(payload, 0)?;
                build = le32(payload, 4)?;
            }
            TLV_IML => {
                if payload.is_empty() {
                    return Err(Error::MissingIml);
                }
                iml = payload;
            }
            TLV_UMAC_DEBUG_ADDRS => {
                if payload.len() < 8 {
                    return Err(Error::TlvLength);
                }
                umac_err_addr = le32(payload, 0)? & !FW_ADDR_CACHE_CONTROL;
            }
            TLV_LMAC_DEBUG_ADDRS => {
                if payload.len() < 32 {
                    return Err(Error::TlvLength);
                }
                lmac_err_addr = le32(payload, 0)? & !FW_ADDR_CACHE_CONTROL;
            }
            TLV_PNVM_DATA => {
                if !payload.is_empty() {
                    embedded_pnvm = payload;
                }
            }
            TLV_ENABLED_CAPABILITIES => {
                if payload.len() != 8 {
                    return Err(Error::TlvLength);
                }
                // IWL_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG = bit 32 (index 1, bit 0).
                if le32(payload, 0)? == 1 && (le32(payload, 4)? & 1) != 0 {
                    fragmented_pnvm = true;
                }
            }
            _ => {}
        }
    }

    if iml.is_empty() {
        return Err(Error::MissingIml);
    }
    if lmac_count == 0 || umac_count == 0 {
        return Err(Error::MissingSections);
    }
    Ok(UcodeMeta {
        core_release,
        build,
        phy_config,
        calib_flow_trigger,
        calib_event_trigger,
        umac_err_addr,
        lmac_err_addr,
        iml,
        embedded_pnvm,
        fragmented_pnvm,
    })
}

/// Streaming PNVM SKU selector returning the exact two unfragmented payload slices for BE200.
#[inline(always)]
pub fn select_pnvm_pair<'a>(
    bytes: &'a [u8],
    sku_id: [u32; 3],
    hw: HardwareType,
) -> Result<(&'a [u8], &'a [u8], u32, bool), Error> {
    if bytes.is_empty() {
        return Err(Error::Size);
    }
    let mut pos = 0usize;
    let mut found: Option<(&'a [u8], &'a [u8], u32, bool)> = None;

    while let Some((tlv_type, payload)) = next_tlv(bytes, &mut pos)? {
        if tlv_type != TLV_PNVM_SKU {
            continue;
        }
        if payload.len() < 12 {
            return Err(Error::TlvLength);
        }
        let entry_sku = [le32(payload, 0)?, le32(payload, 4)?, le32(payload, 8)?];
        if entry_sku != sku_id {
            continue;
        }
        let mut version = 0u32;
        let mut hw_match = false;
        let mut c0: &'a [u8] = &[];
        let mut c1: &'a [u8] = &[];
        let mut count = 0usize;
        let mut sub_pos = pos;
        while let Some((sub_type, sub_payload)) = next_tlv(bytes, &mut sub_pos)? {
            match sub_type {
                TLV_PNVM_SKU => break,
                TLV_PNVM_VERSION => {
                    if sub_payload.len() >= 4 {
                        version = le32(sub_payload, 0)?;
                    }
                }
                TLV_HW_TYPE => {
                    if !hw_match && sub_payload.len() >= 4 {
                        let mac_type = le16(sub_payload, 0)?;
                        let rf_id = le16(sub_payload, 2)?;
                        if mac_type == hw.mac_type && rf_id == hw.rf_id {
                            hw_match = true;
                        }
                    }
                }
                TLV_SEC_RT => {
                    if sub_payload.len() < 4 {
                        return Err(Error::TlvLength);
                    }
                    if le32(sub_payload, 0)? == PNVM_DEPRECATED_SEPARATOR {
                        continue;
                    }
                    let data = &sub_payload[4..];
                    if data.is_empty() {
                        return Err(Error::TlvLength);
                    }
                    if count == 0 {
                        c0 = data;
                    } else if count == 1 {
                        c1 = data;
                    } else {
                        return Err(Error::SectionCount);
                    }
                    count += 1;
                }
                _ => {}
            }
        }
        if hw_match && count == 2 && found.is_none() {
            let reduced = (sku_id[0] & PNVM_REDUCED_CAP_BIT) != 0 && hw.rf_id == RF_TYPE_FM;
            found = Some((c0, c1, version, reduced));
        }
    }

    found.ok_or(Error::NotFound)
}

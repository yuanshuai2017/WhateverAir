//! Verify Intel BE200 (gl-c0-fm-c0-c110) TLV ucode and PNVM parsing against pinned upstream binaries.
use firmware::{Error, HardwareType, Image, PnvmImage, Section};
use std::{env, fs};

const BE200_HW: HardwareType = HardwareType {
    mac_type: 0x0047,
    rf_id: 0x0112,
};

fn verify_sections(sections: &[Section<'_>]) {
    assert!(!sections.is_empty());
    for s in sections {
        assert!(!s.data.is_empty());
        assert!(s.data.len() <= 32768);
    }
}

fn verify_negative_ucode(ucode: &[u8]) {
    // Truncations at header and TLV boundaries.
    for len in [0, 4, 8, 87, 88, 92, ucode.len() - 1] {
        assert!(
            Image::parse(&ucode[..len]).is_err(),
            "expected truncation error at len={len}"
        );
    }

    // Non-zero first word must be rejected (distinguishes v1/v2 legacy format from TLV format).
    let mut bad_zero = ucode.to_vec();
    bad_zero[0] = 1;
    assert_eq!(Image::parse(&bad_zero).err(), Some(Error::Magic));

    // Corrupt TLV magic.
    let mut bad_magic = ucode.to_vec();
    bad_magic[4] ^= 0xff;
    assert_eq!(Image::parse(&bad_magic).err(), Some(Error::Magic));

    // Corrupt first TLV length to overflow buffer.
    let mut bad_tlv_len = ucode.to_vec();
    bad_tlv_len[92..96].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(Image::parse(&bad_tlv_len).err(), Some(Error::TlvLength));

    // Trailing unaligned junk bytes after valid stream must be rejected.
    let mut trailing = ucode.to_vec();
    trailing.extend_from_slice(&[0u8; 4]);
    assert_eq!(Image::parse(&trailing).err(), Some(Error::Size));

    // Synthetic stream missing IML must fail.
    let mut no_iml = vec![0u8; 88];
    no_iml[4..8].copy_from_slice(&0x0a4c_5749u32.to_le_bytes());
    no_iml[72..76].copy_from_slice(&110u32.to_le_bytes());
    // Add TLV_NUM_OF_CPU = 2 and one LMAC section, no IML.
    no_iml.extend_from_slice(&27u32.to_le_bytes());
    no_iml.extend_from_slice(&4u32.to_le_bytes());
    no_iml.extend_from_slice(&2u32.to_le_bytes());
    no_iml.extend_from_slice(&19u32.to_le_bytes());
    no_iml.extend_from_slice(&8u32.to_le_bytes());
    no_iml.extend_from_slice(&0x0020_0000u32.to_le_bytes());
    no_iml.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    assert_eq!(Image::parse(&no_iml).err(), Some(Error::MissingIml));

    // Synthetic stream with duplicate CPU1/CPU2 separator must fail.
    let mut dup_sep = no_iml.clone();
    for _ in 0..2 {
        dup_sep.extend_from_slice(&19u32.to_le_bytes());
        dup_sep.extend_from_slice(&8u32.to_le_bytes());
        dup_sep.extend_from_slice(&0xffff_ccccu32.to_le_bytes());
        dup_sep.extend_from_slice(&0u32.to_le_bytes());
    }
    assert_eq!(Image::parse(&dup_sep).err(), Some(Error::SectionOrder));
}

fn verify_negative_pnvm(pnvm: &[u8]) {
    let sku: [u32; 3] = [0x0005_1120, 0, 0];

    // Wrong SKU returns NotFound.
    assert_eq!(
        PnvmImage::parse(pnvm, [0xdead_beef, 0, 0], BE200_HW).err(),
        Some(Error::NotFound)
    );

    // Wrong HW type returns NotFound.
    assert_eq!(
        PnvmImage::parse(
            pnvm,
            sku,
            HardwareType {
                mac_type: 0x0047,
                rf_id: 0x9999,
            },
        )
        .err(),
        Some(Error::NotFound)
    );

    // Truncation at end fails cleanly.
    assert!(PnvmImage::parse(&pnvm[..pnvm.len() - 1], sku, BE200_HW).is_err());

    // Overflowing TLV length inside PNVM fails with TlvLength.
    let mut bad = pnvm.to_vec();
    bad[4..8].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
    assert_eq!(
        PnvmImage::parse(&bad, sku, BE200_HW).err(),
        Some(Error::TlvLength)
    );

    // Synthetic PNVM SKU matching HW but having zero SEC_RT payloads must fail (NotFound/EmptyPnvm).
    let mut empty_sku = Vec::new();
    empty_sku.extend_from_slice(&64u32.to_le_bytes());
    empty_sku.extend_from_slice(&12u32.to_le_bytes());
    empty_sku.extend_from_slice(&sku[0].to_le_bytes());
    empty_sku.extend_from_slice(&sku[1].to_le_bytes());
    empty_sku.extend_from_slice(&sku[2].to_le_bytes());
    empty_sku.extend_from_slice(&58u32.to_le_bytes());
    empty_sku.extend_from_slice(&4u32.to_le_bytes());
    empty_sku.extend_from_slice(&BE200_HW.mac_type.to_le_bytes());
    empty_sku.extend_from_slice(&BE200_HW.rf_id.to_le_bytes());
    assert_eq!(
        PnvmImage::parse(&empty_sku, sku, BE200_HW).err(),
        Some(Error::NotFound)
    );
}

fn main() {
    let args: Vec<_> = env::args().collect();
    assert_eq!(args.len(), 3, "usage: firmware-test <c110.ucode> <gl-c0-fm-c0.pnvm>");
    let ucode = fs::read(&args[1]).expect("read ucode");
    let pnvm = fs::read(&args[2]).expect("read pnvm");

    let img = Image::parse(&ucode).expect("parse c110 ucode");
    assert_eq!(img.core_release(), 110);
    assert_eq!(img.build(), 1_179_982_697);
    assert_eq!(img.num_cpus(), 2);
    assert_eq!(img.phy_config(), 0x0033_0018);
    assert_eq!(img.calib_flow_trigger(), 0x3d35_3fff);
    assert_eq!(img.calib_event_trigger(), 0x3822_52af);
    assert_eq!(img.umac_err_addr(), 0x0025_4ae0);
    assert_eq!(img.lmac_err_addr(), 0x002f_74a0);
    assert_eq!(img.embedded_pnvm().expect("embedded pnvm").len(), 295_636);
    assert_eq!(img.hw_type(), Some(BE200_HW));
    assert_eq!(img.iml().len(), 13_944);
    assert_eq!(img.paging_mem_size(), 565_248);
    assert_eq!(img.num_stations(), 15);
    assert_eq!(img.lmac_sections().len(), 29);
    assert_eq!(img.umac_sections().len(), 19);
    assert_eq!(img.paging_sections().len(), 19);
    assert_eq!(img.lmac_sections()[0].offset, 0x0020_0000);
    assert_eq!(img.lmac_sections()[0].data.len(), 1656);
    assert!(!img.cmd_versions().is_empty());
    verify_sections(img.lmac_sections());
    verify_sections(img.umac_sections());
    verify_sections(img.paging_sections());

    // Verify IWL_UCODE_TLV_API_NEW_VERSION (bit 20), IWL_UCODE_TLV_CAPA_UMAC_SCAN (bit 2),
    // and IWL_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG (bit 32, required by BE200 c110).
    assert!(img.has_api(20));
    assert!(img.has_capa(32));

    // Verify external PNVM SKU lookup for BE200.
    let ext_pnvm = PnvmImage::parse(&pnvm, [0x0005_1120, 0, 0], BE200_HW).expect("parse ext pnvm");
    assert_eq!(ext_pnvm.version(), 0x752b_e616);
    assert_eq!(ext_pnvm.chunks().len(), 2);
    assert_eq!(ext_pnvm.chunks()[0].len(), 1656);
    assert_eq!(ext_pnvm.chunks()[1].len(), 28_212);
    assert_eq!(ext_pnvm.total_bytes(), 1656 + 28_212);
    assert!(!ext_pnvm.reduced_cap());

    // Verify embedded PNVM (TLV 74) inside c110.ucode also parses cleanly for the same SKU.
    let emb_pnvm = img
        .select_embedded_pnvm([0x0005_1120, 0, 0], BE200_HW)
        .expect("parse embedded pnvm");
    assert_eq!(emb_pnvm.chunks().len(), 2);
    assert_eq!(emb_pnvm.chunks()[0].len(), 1656);

    verify_negative_ucode(&ucode);
    verify_negative_pnvm(&pnvm);

    // Verify streaming kernel-stack helpers match full Image / PnvmImage parsers identically.
    struct CountSink(usize, usize, usize);
    impl<'a> firmware::SectionSink<'a> for CountSink {
        fn push(&mut self, kind: u8, sec: Section<'a>) -> Result<(), Error> {
            assert!(!sec.data.is_empty() && sec.data.len() <= 32768);
            match kind {
                0 => self.0 += 1,
                1 => self.1 += 1,
                2 => self.2 += 1,
                _ => panic!("unexpected section kind"),
            }
            Ok(())
        }
    }
    let mut sink = CountSink(0, 0, 0);
    let meta = firmware::visit_ucode(&ucode, &mut sink).expect("visit_ucode");
    assert_eq!(meta.core_release, img.core_release());
    assert_eq!(meta.build, img.build());
    assert_eq!(meta.phy_config, 0x0033_0018);
    assert_eq!(meta.calib_flow_trigger, 0x3d35_3fff);
    assert_eq!(meta.calib_event_trigger, 0x3822_52af);
    assert_eq!(meta.umac_err_addr, 0x0025_4ae0);
    assert_eq!(meta.lmac_err_addr, 0x002f_74a0);
    assert_eq!(meta.iml, img.iml());
    assert_eq!(meta.embedded_pnvm, img.embedded_pnvm().unwrap());
    assert!(meta.fragmented_pnvm);
    assert_eq!(sink.0, img.lmac_sections().len());
    assert_eq!(sink.1, img.umac_sections().len());
    assert_eq!(sink.2, img.paging_sections().len());

    let (p0, p1, pver, preduced) =
        firmware::select_pnvm_pair(&pnvm, [0x0005_1120, 0, 0], BE200_HW).expect("select_pnvm_pair");
    assert_eq!(p0, ext_pnvm.chunks()[0]);
    assert_eq!(p1, ext_pnvm.chunks()[1]);
    assert_eq!(pver, ext_pnvm.version());
    assert_eq!(preduced, ext_pnvm.reduced_cap());
    assert!(firmware::select_pnvm_pair(&pnvm, [0xdead_beef, 0, 0], BE200_HW).is_err());

    println!(
        "BE200 c110 firmware check passed: core={} lmac={} umac={} paging={} iml={}B pnvm={}B",
        img.core_release(),
        img.lmac_sections().len(),
        img.umac_sections().len(),
        img.paging_sections().len(),
        img.iml().len(),
        ext_pnvm.total_bytes()
    );
}

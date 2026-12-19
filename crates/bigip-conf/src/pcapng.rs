// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! PCAPNG block reader/writer for `f5 pcap-remap` and `f5 enrich-pcapng`.
//!
//! PCAPNG is a chain of variably-sized blocks, each with
//! `[block_type:4][block_total_length:4][body...][block_total_length:4]`.
//! The `pcap-parser` crate reads the blocks. We decode SHB (sets section
//! endianness), IDB (gives the per-interface link-layer type) and EPB (the
//! packet); every other block is round-tripped byte-for-byte.
//!
//! The writer stays here: the `pcap-parser` writer needs the `cookie-factory`
//! crate and writes little-endian only, so a big-endian section would not
//! round-trip byte-for-byte.

use pcap_parser::pcapng::{
    BOM_MAGIC, DSB_MAGIC, EPB_MAGIC, IDB_MAGIC, NRB_MAGIC, SHB_MAGIC, parse_enhancedpacketblock_be,
    parse_enhancedpacketblock_le, parse_interfacedescriptionblock_be,
    parse_interfacedescriptionblock_le, parse_sectionheaderblock, parse_unknownblock_be,
    parse_unknownblock_le,
};

use crate::error::BigipError;

/// Section Header Block.
pub const BLOCK_TYPE_SHB: u32 = SHB_MAGIC;
/// Interface Description Block.
pub const BLOCK_TYPE_IDB: u32 = IDB_MAGIC;
/// Enhanced Packet Block.
pub const BLOCK_TYPE_EPB: u32 = EPB_MAGIC;
/// Name Resolution Block.
pub const BLOCK_TYPE_NRB: u32 = NRB_MAGIC;
/// Decryption Secrets Block.
pub const BLOCK_TYPE_DSB: u32 = DSB_MAGIC;

/// NRB record type: end-of-records sentinel.
pub const NRB_RECORD_END: u16 = 0x0000;
/// NRB record type: IPv4 address → name(s).
pub const NRB_RECORD_IPV4: u16 = 0x0001;
/// NRB record type: IPv6 address → name(s).
pub const NRB_RECORD_IPV6: u16 = 0x0002;

/// DSB secrets type: NSS-format TLS keylog text (`"TLSK"`).
pub const DSB_SECRETS_TYPE_TLS: u32 = 0x544C_534B;

/// Per-section endianness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    /// Little-endian section.
    Little,
    /// Big-endian section.
    Big,
}

impl Endian {
    fn u32_bytes(self, v: u32) -> [u8; 4] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }
    fn u16_bytes(self, v: u16) -> [u8; 2] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }
}

/// One raw block read from a PCAPNG file.
#[derive(Clone, Debug)]
pub struct PcapngBlock {
    /// Block type tag.
    pub block_type: u32,
    /// Body bytes between the two `block_total_length` fields.
    pub body: Vec<u8>,
    /// Section endianness in force for this block.
    pub endian: Endian,
    /// EPB only: interface id.
    pub interface_id: Option<u32>,
    /// EPB only: captured length.
    pub captured_len: Option<u32>,
    /// EPB only: original length.
    pub original_len: Option<u32>,
    /// EPB only: timestamp high half.
    pub timestamp_high: Option<u32>,
    /// EPB only: timestamp low half.
    pub timestamp_low: Option<u32>,
    /// EPB only: the captured packet bytes (mutated in place by the rewriter).
    pub packet_data: Option<Vec<u8>>,
    /// EPB only: trailing option bytes after the (padded) packet data.
    pub options: Option<Vec<u8>>,
    /// IDB only: the link-layer type.
    pub linktype: Option<u16>,
}

fn pad32(n: usize) -> usize {
    (n + 3) & !3
}

/// True iff `four_bytes` starts with the PCAPNG SHB block-type magic.
#[must_use]
pub fn is_pcapng_magic(four_bytes: &[u8]) -> bool {
    four_bytes.get(..4) == Some(SHB_MAGIC.to_le_bytes().as_slice())
}

/// Read every block from `data`.
///
/// # Errors
/// Returns [`BigipError::Pcapng`] on a malformed / truncated block stream.
pub fn read_blocks(data: &[u8]) -> Result<Vec<PcapngBlock>, BigipError> {
    if data.len() < 12 {
        return Err(BigipError::pcapng("pcapng: file too short for SHB"));
    }
    if !is_pcapng_magic(data) {
        let first = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        return Err(BigipError::pcapng(format!(
            "pcapng: first block must be SHB (0x0a0d0d0a), got 0x{first:08x}"
        )));
    }
    // The first block is an SHB, which sets the endianness before it is used.
    let mut endian = Endian::Little;
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let at = data.len() - rest.len();
        let (block, tail) = read_block(rest, endian)
            .map_err(|e| BigipError::pcapng(format!("pcapng: {e} at offset {at}")))?;
        endian = block.endian;
        out.push(block);
        rest = tail;
    }
    Ok(out)
}

/// Text for a `pcap-parser` error.
fn parse_error<E>(err: &pcap_parser::nom::Err<E>) -> String {
    match err {
        pcap_parser::nom::Err::Incomplete(_) => "truncated block".to_owned(),
        _ => "malformed block".to_owned(),
    }
}

/// Make sure that the two length fields agree and keep 32-bit alignment.
fn check_lengths(len1: u32, len2: u32) -> Result<(), String> {
    if !len1.is_multiple_of(4) {
        return Err(format!("invalid block_total_length {len1}"));
    }
    if len1 != len2 {
        return Err(format!("trailing length 0x{len2:x} != header 0x{len1:x}"));
    }
    Ok(())
}

/// Read one block from the start of `input`; return it and the bytes after it.
fn read_block(input: &[u8], endian: Endian) -> Result<(PcapngBlock, &[u8]), String> {
    if is_pcapng_magic(input) {
        // An SHB sets the endianness of its section from its own byte-order magic.
        let (tail, shb) = parse_sectionheaderblock(input).map_err(|e| match e {
            pcap_parser::nom::Err::Error(pcap_parser::PcapError::HeaderNotRecognized) => {
                format!("SHB byte-order magic not recognised (want 0x{BOM_MAGIC:08x})")
            }
            other => parse_error(&other),
        })?;
        check_lengths(shb.block_len1, shb.block_len2)?;
        let endian = if shb.big_endian() {
            Endian::Big
        } else {
            Endian::Little
        };
        let raw = &input[..input.len() - tail.len()];
        let body = raw[8..raw.len() - 4].to_vec();
        return Ok((block(BLOCK_TYPE_SHB, body, endian), tail));
    }

    // Generic framing: type, lengths and body, for every block type.
    let (tail, frame) = match endian {
        Endian::Little => parse_unknownblock_le(input),
        Endian::Big => parse_unknownblock_be(input),
    }
    .map_err(|e| parse_error(&e))?;
    check_lengths(frame.block_len1, frame.block_len2)?;
    // `pcap-parser` reads the type field as little-endian.
    let block_type = match endian {
        Endian::Little => frame.block_type,
        Endian::Big => frame.block_type.swap_bytes(),
    };
    let raw = &input[..input.len() - tail.len()];
    let mut b = block(block_type, frame.data.to_vec(), endian);

    if block_type == BLOCK_TYPE_IDB {
        let (_, idb) = match endian {
            Endian::Little => parse_interfacedescriptionblock_le(raw),
            Endian::Big => parse_interfacedescriptionblock_be(raw),
        }
        .map_err(|e| parse_error(&e))?;
        // The IDB link type is a 16-bit field.
        b.linktype = u16::try_from(idb.linktype.0).ok();
    } else if block_type == BLOCK_TYPE_EPB {
        let (_, epb) = match endian {
            Endian::Little => parse_enhancedpacketblock_le(raw),
            Endian::Big => parse_enhancedpacketblock_be(raw),
        }
        .map_err(|e| parse_error(&e))?;
        let cap_len = usize::try_from(epb.caplen).map_err(|_| "EPB length".to_owned())?;
        // `epb.data` holds the packet padded to 32 bits; options follow it.
        let packet = epb.data.get(..cap_len).ok_or("EPB length")?;
        let options = b
            .body
            .get(20 + epb.data.len()..)
            .unwrap_or_default()
            .to_vec();
        b.interface_id = Some(epb.if_id);
        b.timestamp_high = Some(epb.ts_high);
        b.timestamp_low = Some(epb.ts_low);
        b.captured_len = Some(epb.caplen);
        b.original_len = Some(epb.origlen);
        b.packet_data = Some(packet.to_vec());
        b.options = Some(options);
    }
    Ok((b, tail))
}

fn block(block_type: u32, body: Vec<u8>, endian: Endian) -> PcapngBlock {
    PcapngBlock {
        block_type,
        body,
        endian,
        interface_id: None,
        captured_len: None,
        original_len: None,
        timestamp_high: None,
        timestamp_low: None,
        packet_data: None,
        options: None,
        linktype: None,
    }
}

/// Serialise `block` to `out`.
///
/// # Errors
/// Returns [`BigipError::Pcapng`] when an EPB's mutated packet is not
/// length-preserving.
pub fn write_block(out: &mut Vec<u8>, block: &PcapngBlock) -> Result<(), BigipError> {
    let endian = block.endian;
    let rebuilt_epb = if block.block_type == BLOCK_TYPE_EPB
        && let Some(packet) = block.packet_data.as_ref()
        && let Some(captured) = block.captured_len
        && let Some(original) = block.original_len
        && let Some(options) = block.options.as_ref()
    {
        let cap_len = packet.len();
        // A length that does not fit in a u32 cannot match the stored
        // captured length and is reported as a (non-length-preserving) change.
        if u32::try_from(cap_len) != Ok(captured) {
            return Err(BigipError::pcapng(format!(
                "pcapng: EPB packet length changed ({cap_len} != {captured}); \
                 the rewriter must be length-preserving"
            )));
        }
        let mut b = Vec::new();
        b.extend_from_slice(&endian.u32_bytes(block.interface_id.unwrap_or(0)));
        b.extend_from_slice(&endian.u32_bytes(block.timestamp_high.unwrap_or(0)));
        b.extend_from_slice(&endian.u32_bytes(block.timestamp_low.unwrap_or(0)));
        // Equal to `captured` (a u32) by the length-preserving check above.
        b.extend_from_slice(&endian.u32_bytes(captured));
        b.extend_from_slice(&endian.u32_bytes(original));
        b.extend_from_slice(packet);
        b.resize(b.len() + (pad32(cap_len) - cap_len), 0);
        b.extend_from_slice(options);
        Some(b)
    } else {
        None
    };
    let body: Vec<u8> = rebuilt_epb.unwrap_or_else(|| block.body.clone());

    // PCAPNG block_total_length is a 32-bit field; a single block never
    // approaches 4 GiB in our remap workloads.
    let block_total_len = u32::try_from(12 + body.len()).expect("pcapng block fits in u32 length");
    out.extend_from_slice(&endian.u32_bytes(block.block_type));
    out.extend_from_slice(&endian.u32_bytes(block_total_len));
    out.extend_from_slice(&body);
    out.extend_from_slice(&endian.u32_bytes(block_total_len));
    Ok(())
}

/// Build a Name Resolution Block (NRB) from per-address name lists.
///
/// `v4_names` maps 4-byte big-endian IPv4 packed addresses to a list of UTF-8
/// names; `v6_names` maps 16-byte big-endian IPv6 packed addresses similarly.
/// The order of the slices is preserved. A terminating `nrb_record_end`
/// (type 0, length 0) record is always emitted, per the PCAPNG spec.
///
/// # Panics
/// Panics if a v4 address is not 4 bytes or a v6 address is not 16 bytes
/// (callers always pass packed addresses).
#[must_use]
pub fn build_nrb_block(
    endian: Endian,
    v4_names: &[([u8; 4], Vec<String>)],
    v6_names: &[([u8; 16], Vec<String>)],
) -> PcapngBlock {
    let mut body: Vec<u8> = Vec::new();

    let mut append_record = |rec_type: u16, addr: &[u8], names: &[String]| {
        let mut names_blob: Vec<u8> = Vec::new();
        for n in names {
            if n.is_empty() {
                continue;
            }
            names_blob.extend_from_slice(n.as_bytes());
            names_blob.push(0);
        }
        if names_blob.is_empty() {
            return;
        }
        let mut value: Vec<u8> = Vec::with_capacity(addr.len() + names_blob.len());
        value.extend_from_slice(addr);
        value.extend_from_slice(&names_blob);
        body.extend_from_slice(&endian.u16_bytes(rec_type));
        // An NRB record value (packed address + name blob) fits a 16-bit length.
        let value_len = u16::try_from(value.len()).expect("nrb record fits in u16 length");
        body.extend_from_slice(&endian.u16_bytes(value_len));
        body.extend_from_slice(&value);
        let pad = value.len().wrapping_neg() & 3;
        body.resize(body.len() + pad, 0);
    };

    for (addr, names) in v4_names {
        append_record(NRB_RECORD_IPV4, addr, names);
    }
    for (addr, names) in v6_names {
        append_record(NRB_RECORD_IPV6, addr, names);
    }

    // End-of-records sentinel — required even with no name records.
    body.extend_from_slice(&endian.u16_bytes(NRB_RECORD_END));
    body.extend_from_slice(&endian.u16_bytes(0));

    block(BLOCK_TYPE_NRB, body, endian)
}

/// Build a Decryption Secrets Block (DSB) carrying `secrets_data`.
#[must_use]
pub fn build_dsb_block(endian: Endian, secrets_type: u32, secrets_data: &[u8]) -> PcapngBlock {
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&endian.u32_bytes(secrets_type));
    // DSB secrets length is a 32-bit field; key-log payloads are far smaller.
    let secrets_len = u32::try_from(secrets_data.len()).expect("dsb secrets fit in u32 length");
    body.extend_from_slice(&endian.u32_bytes(secrets_len));
    body.extend_from_slice(secrets_data);
    let pad = secrets_data.len().wrapping_neg() & 3;
    body.resize(body.len() + pad, 0);
    block(BLOCK_TYPE_DSB, body, endian)
}

#[cfg(test)]
mod nrb_dsb_tests {
    use super::*;

    #[test]
    fn nrb_round_trips_with_records_and_sentinel() {
        let v4 = vec![(
            [10u8, 0, 0, 1],
            vec!["vs-a".to_owned(), "irule-b".to_owned()],
        )];
        let v6: Vec<([u8; 16], Vec<String>)> = vec![];
        let block = build_nrb_block(Endian::Little, &v4, &v6);
        assert_eq!(block.block_type, BLOCK_TYPE_NRB);
        // record: type(0001) len(0010) addr(4) "vs-a\0irule-b\0" = 4+5+8=17 -> pad to 20
        // The value length is 17 (not padded).
        let b = &block.body;
        // First record header.
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), NRB_RECORD_IPV4);
        assert_eq!(u16::from_le_bytes([b[2], b[3]]), 17);
        assert_eq!(&b[4..8], &[10, 0, 0, 1]);
        // Padded to a multiple of 4: 4(hdr)+17(value)=21 -> +3 pad = 24, then end sentinel(4).
        assert_eq!(b.len(), 24 + 4);
        // End sentinel.
        let tail = &b[b.len() - 4..];
        assert_eq!(u16::from_le_bytes([tail[0], tail[1]]), NRB_RECORD_END);
        assert_eq!(u16::from_le_bytes([tail[2], tail[3]]), 0);
    }

    #[test]
    fn dsb_carries_padded_secrets() {
        let block = build_dsb_block(Endian::Little, DSB_SECRETS_TYPE_TLS, b"abc");
        assert_eq!(block.block_type, BLOCK_TYPE_DSB);
        let b = &block.body;
        assert_eq!(
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            DSB_SECRETS_TYPE_TLS
        );
        assert_eq!(u32::from_le_bytes([b[4], b[5], b[6], b[7]]), 3);
        assert_eq!(&b[8..11], b"abc");
        // 3 bytes secrets -> 1 byte padding.
        assert_eq!(b.len(), 8 + 3 + 1);
        assert_eq!(b[11], 0);
    }

    #[test]
    fn empty_nrb_is_just_the_sentinel() {
        let block = build_nrb_block(Endian::Big, &[], &[]);
        assert_eq!(block.body, vec![0, 0, 0, 0]);
    }

    /// One block in `endian`.
    fn raw_block(endian: Endian, block_type: u32, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(12 + body.len()).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&endian.u32_bytes(block_type));
        out.extend_from_slice(&endian.u32_bytes(len));
        out.extend_from_slice(body);
        out.extend_from_slice(&endian.u32_bytes(len));
        out
    }

    /// SHB, IDB (Ethernet), an EPB with an option, and an unknown block.
    fn capture(endian: Endian) -> Vec<u8> {
        let mut shb = endian.u32_bytes(0x1A2B_3C4D).to_vec();
        shb.extend_from_slice(&endian.u16_bytes(1));
        shb.extend_from_slice(&endian.u16_bytes(0));
        shb.extend_from_slice(&[0xff; 8]);
        let mut idb = endian.u16_bytes(1).to_vec();
        idb.extend_from_slice(&[0, 0]);
        idb.extend_from_slice(&endian.u32_bytes(65535));
        let mut epb = Vec::new();
        for v in [0u32, 7, 9, 5, 60] {
            epb.extend_from_slice(&endian.u32_bytes(v));
        }
        epb.extend_from_slice(b"hello\0\0\0");
        epb.extend_from_slice(&endian.u16_bytes(1));
        epb.extend_from_slice(&endian.u16_bytes(1));
        epb.extend_from_slice(b"c\0\0\0");
        let mut out = raw_block(endian, BLOCK_TYPE_SHB, &shb);
        out.extend_from_slice(&raw_block(endian, BLOCK_TYPE_IDB, &idb));
        out.extend_from_slice(&raw_block(endian, BLOCK_TYPE_EPB, &epb));
        out.extend_from_slice(&raw_block(endian, 0x0000_0BAD, &[1, 2, 3, 4]));
        out
    }

    #[test]
    fn blocks_round_trip_in_both_endians() {
        for endian in [Endian::Little, Endian::Big] {
            let input = capture(endian);
            let blocks = read_blocks(&input).unwrap();
            let types: Vec<u32> = blocks.iter().map(|b| b.block_type).collect();
            assert_eq!(
                types,
                [BLOCK_TYPE_SHB, BLOCK_TYPE_IDB, BLOCK_TYPE_EPB, 0x0BAD]
            );
            assert!(blocks.iter().all(|b| b.endian == endian));
            assert_eq!(blocks[1].linktype, Some(1));
            let epb = &blocks[2];
            assert_eq!(epb.packet_data.as_deref(), Some(b"hello".as_slice()));
            assert_eq!((epb.timestamp_high, epb.timestamp_low), (Some(7), Some(9)));
            assert_eq!(epb.original_len, Some(60));
            assert_eq!(epb.options.as_ref().map(Vec::len), Some(8));
            let mut out = Vec::new();
            for b in &blocks {
                write_block(&mut out, b).unwrap();
            }
            assert_eq!(out, input);
        }
    }

    /// An EPB whose captured length points past the block is an error (the
    /// hand reader panicked here).
    #[test]
    fn epb_length_past_block_is_an_error() {
        let mut input = capture(Endian::Little);
        // The EPB captured length sits at 12 (block header) + 12 into the EPB.
        let epb_at = 28 + 20;
        input[epb_at + 20..epb_at + 24].copy_from_slice(&100u32.to_le_bytes());
        assert!(read_blocks(&input).is_err());
    }

    #[test]
    fn framing_errors() {
        let input = capture(Endian::Little);
        let text = |data: &[u8]| read_blocks(data).unwrap_err().to_string();
        assert!(text(&input[..input.len() - 2]).contains("truncated block"));
        let mut bad = input.clone();
        let last = bad.len() - 4;
        bad[last] ^= 4; // trailing length != header length
        assert!(text(&bad).contains("trailing length"));
        assert!(text(&input[28..]).contains("first block must be SHB"));
    }
}

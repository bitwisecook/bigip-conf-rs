// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Apply a [`RedactionMap`] to a PCAP capture file.
//!
//! Powers `f5 pcap-remap`. For each packet record it parses the link-layer
//! header, locates the IPv4 / IPv6 header, rewrites src/dst via the redaction map,
//! recomputes the IPv4 header checksum and the TCP / UDP / ICMP / ICMPv6
//! checksum (including the pseudo-header), and rewrites peer-IP fields in the
//! F5 Ethernet trailer at their schema-known offsets.
//!
//! Both classic libpcap (`0xa1b2c3d4` / `0xd4c3b2a1`, microsecond and
//! nanosecond variants) and PCAPNG are supported.

#![allow(
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::doc_markdown
)]

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use etherparse::{
    EtherType, Ethernet2HeaderSlice, IpNumber, Ipv4HeaderSlice, Ipv6HeaderSlice,
    Ipv6RawExtHeaderSlice, SingleVlanHeaderSlice, TcpHeaderSlice, UdpHeaderSlice,
};
use pcap_parser::nom::Err as NomErr;
use pcap_parser::{parse_pcap_frame, parse_pcap_frame_be, parse_pcap_header};

use crate::f5_trailer::{
    DPT_TLV_HDR_LEN, IpKind, SchemaOverlay, TrailerFmt, classify_v6_or_v4mapped, parse_trailer_with,
};
use crate::pcapng;
use crate::redact::{RedactionMap, apply_map, map_address, unmap_address};

// Link-layer types we know how to walk to the IP layer.
const LINKTYPE_ETHERNET: u16 = 1;
const LINKTYPE_RAW: u16 = 101;
const LINKTYPE_RAW_IPV4: u16 = 228;
const LINKTYPE_RAW_IPV6: u16 = 229;
const LINKTYPE_LINUX_SLL: u16 = 113;
const LINKTYPE_LINUX_SLL2: u16 = 276;
const LINKTYPE_F5_USER0: u16 = 147;

/// Length of a classic libpcap record header.
const PCAP_RECORD_HEADER_LEN: usize = 16;

/// Summary counts returned by [`remap_pcap`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PcapRemapResult {
    /// Total packets seen.
    pub packets_total: usize,
    /// Packets in which at least one byte changed.
    pub packets_rewritten: usize,
    /// Total addresses rewritten (IP layer + trailer).
    pub addresses_rewritten: usize,
    /// Total trailer TLVs parsed.
    pub trailer_tlvs_total: usize,
    /// Trailer TLVs in which at least one IP was rewritten.
    pub trailer_tlvs_rewritten: usize,
    /// Trailer TLVs structurally valid but lacking a registered IP schema.
    pub trailer_tlvs_unknown: usize,
}

/// Policy for trailer TLVs whose `(type, version)` has no registered schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnknownPolicy {
    /// Raise [`PcapError::UnknownTrailer`] (default).
    Error,
    /// Leave that TLV unchanged; report the count.
    Preserve,
    /// Byte-replace known IPs within just that TLV's data section.
    Sweep,
}

/// Error type for [`remap_pcap`].
#[derive(Debug)]
pub enum PcapError {
    /// An unknown trailer TLV under [`UnknownPolicy::Error`].
    UnknownTrailer {
        /// Trailer framing format (`"legacy"` / `"dpt"`).
        fmt: String,
        /// TLV type.
        type_: u16,
        /// TLV version.
        version: u16,
        /// TLV length.
        length: usize,
    },
    /// Any other malformed-input / value error.
    Value(String),
}

impl std::fmt::Display for PcapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PcapError::UnknownTrailer {
                fmt,
                type_,
                version,
                length,
            } => write!(
                f,
                "f5 trailer entry has no registered schema: \
                 format={fmt} type={type_} version={version} length={length}"
            ),
            PcapError::Value(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for PcapError {}

/// Packed IPv4 -> IPv4 byte lookup for the sweep fallback.
type V4Lookup = HashMap<[u8; 4], [u8; 4]>;
/// Packed IPv6 -> IPv6 byte lookup for the sweep fallback.
type V6Lookup = HashMap<[u8; 16], [u8; 16]>;

// checksum helpers

fn u16_at(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

fn set_u16(buf: &mut [u8], off: usize, value: u16) {
    buf[off] = (value >> 8) as u8;
    buf[off + 1] = (value & 0xFF) as u8;
}

/// Standard Internet checksum (RFC 1071) over `data`.
fn ones_complement_sum(data: &[u8]) -> u16 {
    let mut total: u32 = 0;
    let mut i = 0;
    let len = data.len();
    while i + 1 < len {
        total += ((data[i] as u32) << 8) | data[i + 1] as u32;
        total = (total & 0xFFFF) + (total >> 16);
        i += 2;
    }
    if len % 2 == 1 {
        total += (data[len - 1] as u32) << 8;
        total = (total & 0xFFFF) + (total >> 16);
    }
    (!total & 0xFFFF) as u16
}

fn ipv4_header_checksum(packet: &mut [u8], ip_off: usize, ihl_bytes: usize) -> u16 {
    let saved = (packet[ip_off + 10], packet[ip_off + 11]);
    packet[ip_off + 10] = 0;
    packet[ip_off + 11] = 0;
    let cksum = ones_complement_sum(&packet[ip_off..ip_off + ihl_bytes]);
    packet[ip_off + 10] = saved.0;
    packet[ip_off + 11] = saved.1;
    cksum
}

/// Most IPv6 extension headers that the walk goes past before it stops.
const IPV6_EXT_HEADER_LIMIT: usize = 16;

/// Locate the L4 header inside an IPv6 packet, walking extension headers.
///
/// Returns `(proto, l4_off, l4_len)` — the upper-layer protocol number, the
/// absolute offset of the L4 header, and the remaining L4 length — or `None`
/// when the chain is fragmented / encrypted / malformed, or the payload is
/// not all in the capture. Exposed for the flow extractor so there is a
/// single canonical walker.
///
/// `etherparse` slices each header. The walk goes past the generic extension
/// headers (hop-by-hop, routing, destination options, mobility, HIP, shim6)
/// in any order, and stops at a fragment, AH or ESP header: their L4 is not
/// recompute-safe.
#[must_use]
pub fn ipv6_l4_locator(packet: &[u8], ip_off: usize) -> Option<(u8, usize, usize)> {
    let header = Ipv6HeaderSlice::from_slice(packet.get(ip_off..)?).ok()?;
    let payload_start = ip_off + header.slice().len();
    let payload_end = payload_start + usize::from(header.payload_length());
    let mut rest = packet.get(payload_start..payload_end)?;
    let mut next_header = header.next_header();
    for _ in 0..IPV6_EXT_HEADER_LIMIT {
        if !Ipv6RawExtHeaderSlice::header_type_supported(next_header) {
            if matches!(
                next_header,
                IpNumber::IPV6_FRAGMENTATION_HEADER
                    | IpNumber::ENCAPSULATING_SECURITY_PAYLOAD
                    | IpNumber::AUTHENTICATION_HEADER
            ) {
                return None;
            }
            return Some((next_header.0, payload_end - rest.len(), rest.len()));
        }
        let ext = Ipv6RawExtHeaderSlice::from_slice(rest).ok()?;
        rest = &rest[ext.slice().len()..];
        next_header = ext.next_header();
    }
    None
}

/// IP/L4 layer descriptor for [`l4_checksum`], bundled to keep the arg count low.
struct L4Ctx {
    /// IP header offset.
    ip_off: usize,
    /// Upper-layer protocol number.
    proto: u8,
    /// IPv6 (`true`) or IPv4 (`false`).
    is_v6: bool,
    /// Absolute offset of the L4 header.
    l4_off: usize,
    /// L4 length (header and payload) from the IP header.
    l4_len: usize,
}

impl L4Ctx {
    /// Locate the L4 header of the IPv4 / IPv6 packet at `ip_off`, or `None`
    /// when its checksum cannot be recomputed (fragment, bad header).
    fn locate(packet: &[u8], ip_off: usize, is_v6: bool) -> Option<L4Ctx> {
        let (proto, l4_off, l4_len) = if is_v6 {
            ipv6_l4_locator(packet, ip_off)?
        } else {
            let header = Ipv4HeaderSlice::from_slice(packet.get(ip_off..)?).ok()?;
            if header.is_fragmenting_payload() {
                return None;
            }
            let l4_len = usize::from(header.payload_len().ok()?);
            (header.protocol().0, ip_off + header.slice().len(), l4_len)
        };
        Some(L4Ctx {
            ip_off,
            proto,
            is_v6,
            l4_off,
            l4_len,
        })
    }

    /// Absolute offset of the L4 checksum field, or `None` when the L4 header
    /// does not fit in the L4 length.
    fn checksum_offset(&self, packet: &[u8]) -> Option<usize> {
        let segment = packet.get(self.l4_off..self.l4_off + self.l4_len)?;
        let field = match IpNumber(self.proto) {
            IpNumber::TCP => {
                TcpHeaderSlice::from_slice(segment).ok()?;
                16
            }
            IpNumber::UDP => {
                UdpHeaderSlice::from_slice(segment).ok()?;
                6
            }
            // ICMPv4 / ICMPv6: type, code, checksum.
            IpNumber::ICMP | IpNumber::IPV6_ICMP if segment.len() >= 4 => 2,
            _ => return None,
        };
        Some(self.l4_off + field)
    }
}

/// Recompute the L4 checksum at `ctx`; return it with the offset of its field.
fn l4_checksum(packet: &mut [u8], ctx: &L4Ctx) -> Option<(usize, u16)> {
    let &L4Ctx {
        ip_off,
        proto,
        is_v6,
        l4_off,
        l4_len: payload_len,
    } = ctx;
    if payload_len == 0 {
        return None;
    }
    let cksum_off = ctx.checksum_offset(packet)?;

    let (src, dst): ([u8; 16], [u8; 16]);
    if is_v6 {
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s.copy_from_slice(&packet[ip_off + 8..ip_off + 24]);
        d.copy_from_slice(&packet[ip_off + 24..ip_off + 40]);
        src = s;
        dst = d;
    } else {
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s[..4].copy_from_slice(&packet[ip_off + 12..ip_off + 16]);
        d[..4].copy_from_slice(&packet[ip_off + 16..ip_off + 20]);
        src = s;
        dst = d;
    }

    if proto == 1 {
        // ICMPv4 — no pseudo-header.
        let saved = (packet[cksum_off], packet[cksum_off + 1]);
        packet[cksum_off] = 0;
        packet[cksum_off + 1] = 0;
        let cksum = ones_complement_sum(&packet[l4_off..l4_off + payload_len]);
        packet[cksum_off] = saved.0;
        packet[cksum_off + 1] = saved.1;
        return Some((cksum_off, cksum));
    }

    // TCP / UDP / ICMPv6 use a pseudo-header.
    let mut pseudo: Vec<u8> = Vec::with_capacity(40);
    if is_v6 || proto == 58 {
        // IPv6 pseudo-header: src + dst + length(4) + zero(3) + nh(1).
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&(payload_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, proto]);
    } else {
        // IPv4 TCP/UDP pseudo-header: src(4) + dst(4) + zero + proto + length.
        pseudo.extend_from_slice(&src[..4]);
        pseudo.extend_from_slice(&dst[..4]);
        pseudo.extend_from_slice(&[0, proto]);
        pseudo.extend_from_slice(&(payload_len as u16).to_be_bytes());
    }

    let saved = (packet[cksum_off], packet[cksum_off + 1]);
    packet[cksum_off] = 0;
    packet[cksum_off + 1] = 0;
    let mut sum_bytes = pseudo;
    sum_bytes.extend_from_slice(&packet[l4_off..l4_off + payload_len]);
    let mut cksum = ones_complement_sum(&sum_bytes);
    if proto == 17 && cksum == 0 {
        cksum = 0xFFFF; // UDP-on-IPv4 zero-cksum special case.
    }
    packet[cksum_off] = saved.0;
    packet[cksum_off + 1] = saved.1;
    Some((cksum_off, cksum))
}

/// Whether a full IP header fits at `off` — `rewrite_ip_layer` indexes the
/// fixed 20-byte IPv4 / 40-byte IPv6 header without further bounds checks, so a
/// candidate offset is only usable when the packet is long enough. A truncated
/// capture record (e.g. an Ethernet frame with an IPv4 ethertype but no
/// 20-byte IP header) is therefore reported as "no IP layer" and skipped rather
/// than triggering an out-of-bounds slice panic.
///
/// On such a truncated record the malformed packet is skipped (passed through
/// unmodified) rather than risking an out-of-bounds slice; well-formed captures
/// (the only shape any real device produces) carry full headers and are
/// unaffected.
fn ip_header_fits(packet: &[u8], off: usize, is_v6: bool) -> bool {
    let need = if is_v6 { 40 } else { 20 };
    off.checked_add(need).is_some_and(|end| end <= packet.len())
}

/// Map an ethertype to "is IPv6", or `None` when it is not IP.
fn ip_ethertype(ether_type: EtherType) -> Option<bool> {
    match ether_type {
        EtherType::IPV4 => Some(false),
        EtherType::IPV6 => Some(true),
        _ => None,
    }
}

/// Return `(offset, is_v6)` for the IP header inside `packet`, or `None`.
///
/// A candidate offset is only returned when a full IP header fits at it (see
/// [`ip_header_fits`]); truncated packets yield `None`. The IP header itself
/// is not validated here, so that the rewriter also redacts the addresses of
/// a malformed header.
///
/// `etherparse` slices the Ethernet and 802.1Q headers. The Linux cooked
/// headers are read here: `etherparse` rejects SLL frames from interfaces
/// other than Ethernet (for example loopback or tun), and has no SLL2.
#[must_use]
pub fn find_ip_offset(packet: &[u8], linktype: u16) -> Option<(usize, bool)> {
    // Funnel every candidate through the fixed-header length guard so callers
    // never index past a truncated capture record.
    let fit = |off: usize, is_v6: bool| ip_header_fits(packet, off, is_v6).then_some((off, is_v6));
    let version = packet.first().map(|b| b >> 4);

    if linktype == LINKTYPE_RAW || linktype == LINKTYPE_RAW_IPV4 {
        return if version == Some(4) {
            fit(0, false)
        } else {
            None
        };
    }
    if linktype == LINKTYPE_RAW_IPV6 {
        return if version == Some(6) {
            fit(0, true)
        } else {
            None
        };
    }

    if (linktype == LINKTYPE_ETHERNET || linktype == LINKTYPE_F5_USER0)
        && let Ok(eth) = Ethernet2HeaderSlice::from_slice(packet)
    {
        let eth_len = eth.slice().len();
        if let Some(is_v6) = ip_ethertype(eth.ether_type()) {
            return fit(eth_len, is_v6);
        }
        if eth.ether_type() == EtherType::VLAN_TAGGED_FRAME
            && let Ok(vlan) = SingleVlanHeaderSlice::from_slice(&packet[eth_len..])
            && let Some(is_v6) = ip_ethertype(vlan.ether_type())
        {
            return fit(eth_len + vlan.slice().len(), is_v6);
        }
    }

    // SLL: the protocol field is at 14 of a 16-byte header.
    if linktype == LINKTYPE_LINUX_SLL
        && packet.len() >= 16
        && let Some(is_v6) = ip_ethertype(EtherType(u16_at(packet, 14)))
    {
        return fit(16, is_v6);
    }

    // SLL2: the protocol field is at 0 of a 20-byte header.
    if linktype == LINKTYPE_LINUX_SLL2
        && packet.len() >= 20
        && let Some(is_v6) = ip_ethertype(EtherType(u16_at(packet, 0)))
    {
        return fit(20, is_v6);
    }

    if linktype == LINKTYPE_F5_USER0 {
        let limit = 64.min(packet.len().saturating_sub(1));
        for (off, &byte) in packet.iter().enumerate().take(limit) {
            let ver = byte >> 4;
            if (ver == 4 || ver == 6)
                && let Some(hit) = fit(off, ver == 6)
            {
                return Some(hit);
            }
        }
    }

    None
}

fn convert(rm: &mut RedactionMap, addr: &str, reverse: bool) -> String {
    if reverse {
        unmap_address(rm, addr)
    } else {
        map_address(rm, addr)
    }
}

/// Recompute the IPv4 header checksum and the L4 checksum after an address
/// change. A checksum is left as it is when `etherparse` cannot decode its
/// header.
fn refresh_checksums(packet: &mut [u8], ip_off: usize, is_v6: bool) {
    if !is_v6 {
        let Some(ihl_bytes) = packet
            .get(ip_off..)
            .and_then(|b| Ipv4HeaderSlice::from_slice(b).ok())
            .map(|h| h.slice().len())
        else {
            return;
        };
        let new_cksum = ipv4_header_checksum(packet, ip_off, ihl_bytes);
        set_u16(packet, ip_off + 10, new_cksum);
    }
    if let Some(ctx) = L4Ctx::locate(packet, ip_off, is_v6)
        && let Some((cksum_off, new_l4)) = l4_checksum(packet, &ctx)
    {
        set_u16(packet, cksum_off, new_l4);
    }
}

/// Rewrite IP src/dst at `ip_off`; return number of addresses changed.
fn rewrite_ip_layer(
    packet: &mut [u8],
    ip_off: usize,
    is_v6: bool,
    rm: &mut RedactionMap,
    reverse: bool,
) -> usize {
    // The addresses sit at fixed offsets and are rewritten even when the
    // header is malformed, so that no real address stays in the output.
    let mut changed = 0usize;

    if is_v6 {
        let mut src_b = [0u8; 16];
        let mut dst_b = [0u8; 16];
        src_b.copy_from_slice(&packet[ip_off + 8..ip_off + 24]);
        dst_b.copy_from_slice(&packet[ip_off + 24..ip_off + 40]);
        let src_str = Ipv6Addr::from(src_b).to_string();
        let dst_str = Ipv6Addr::from(dst_b).to_string();
        let new_src = convert(rm, &src_str, reverse);
        let new_dst = convert(rm, &dst_str, reverse);
        if new_src != src_str
            && let Ok(a) = new_src.parse::<Ipv6Addr>()
        {
            packet[ip_off + 8..ip_off + 24].copy_from_slice(&a.octets());
            changed += 1;
        }
        if new_dst != dst_str
            && let Ok(a) = new_dst.parse::<Ipv6Addr>()
        {
            packet[ip_off + 24..ip_off + 40].copy_from_slice(&a.octets());
            changed += 1;
        }
    } else {
        let src_b: [u8; 4] = packet[ip_off + 12..ip_off + 16].try_into().unwrap();
        let dst_b: [u8; 4] = packet[ip_off + 16..ip_off + 20].try_into().unwrap();
        let src_str = Ipv4Addr::from(src_b).to_string();
        let dst_str = Ipv4Addr::from(dst_b).to_string();
        let new_src = convert(rm, &src_str, reverse);
        let new_dst = convert(rm, &dst_str, reverse);
        if new_src != src_str
            && let Ok(a) = new_src.parse::<Ipv4Addr>()
        {
            packet[ip_off + 12..ip_off + 16].copy_from_slice(&a.octets());
            changed += 1;
        }
        if new_dst != dst_str
            && let Ok(a) = new_dst.parse::<Ipv4Addr>()
        {
            packet[ip_off + 16..ip_off + 20].copy_from_slice(&a.octets());
            changed += 1;
        }
    }

    if changed > 0 {
        refresh_checksums(packet, ip_off, is_v6);
    }

    changed
}

/// Build the packed v4/v6 lookup tables for the sweep fallback.
fn packed_lookup_for(rm: &RedactionMap, reverse: bool) -> (V4Lookup, V6Lookup) {
    let table = if reverse { &rm.reverse } else { &rm.forward };
    let mut v4: V4Lookup = HashMap::new();
    let mut v6: V6Lookup = HashMap::new();
    for (src, dst) in table {
        if let (Ok(a), Ok(b)) = (src.parse::<Ipv4Addr>(), dst.parse::<Ipv4Addr>()) {
            v4.insert(a.octets(), b.octets());
        } else if let (Ok(a), Ok(b)) = (src.parse::<Ipv6Addr>(), dst.parse::<Ipv6Addr>()) {
            v6.insert(a.octets(), b.octets());
        }
    }
    (v4, v6)
}

/// Replace exact-match IP byte sequences in `packet[start..end]`.
fn byte_replace_known_ips_in_range(
    packet: &mut [u8],
    rm: &RedactionMap,
    reverse: bool,
    start: usize,
    end: usize,
) -> usize {
    let table = if reverse { &rm.reverse } else { &rm.forward };
    if table.is_empty() {
        return 0;
    }
    let (v4_table, v6_table) = packed_lookup_for(rm, reverse);
    let mut changed = 0usize;

    // width-4 (v4) then width-16 (v6).
    for &(width, is_v4) in &[(4usize, true), (16usize, false)] {
        if (is_v4 && v4_table.is_empty()) || (!is_v4 && v6_table.is_empty()) {
            continue;
        }
        let mut i = start;
        let last = end.saturating_sub(width);
        while i <= last {
            let mut replaced = false;
            if is_v4 {
                let chunk: [u8; 4] = packet[i..i + 4].try_into().unwrap();
                if let Some(rep) = v4_table.get(&chunk) {
                    packet[i..i + 4].copy_from_slice(rep);
                    replaced = true;
                }
            } else {
                let chunk: [u8; 16] = packet[i..i + 16].try_into().unwrap();
                if let Some(rep) = v6_table.get(&chunk) {
                    packet[i..i + 16].copy_from_slice(rep);
                    replaced = true;
                }
            }
            if replaced {
                changed += 1;
                i += width;
            } else {
                i += 1;
            }
        }
    }
    changed
}

/// Rewrite a single IP field at `abs_off`; return 1 if changed else 0.
fn rewrite_trailer_field(
    packet: &mut [u8],
    abs_off: usize,
    kind: IpKind,
    rm: &mut RedactionMap,
    reverse: bool,
) -> usize {
    match kind {
        IpKind::V4 => {
            if abs_off + 4 > packet.len() {
                return 0;
            }
            let b: [u8; 4] = packet[abs_off..abs_off + 4].try_into().unwrap();
            let addr_str = Ipv4Addr::from(b).to_string();
            let new = convert(rm, &addr_str, reverse);
            if new != addr_str
                && let Ok(a) = new.parse::<Ipv4Addr>()
            {
                packet[abs_off..abs_off + 4].copy_from_slice(&a.octets());
                return 1;
            }
            0
        }
        IpKind::V6 => {
            if abs_off + 16 > packet.len() {
                return 0;
            }
            let b: [u8; 16] = packet[abs_off..abs_off + 16].try_into().unwrap();
            let addr_str = Ipv6Addr::from(b).to_string();
            let new = convert(rm, &addr_str, reverse);
            if new != addr_str
                && let Ok(a) = new.parse::<Ipv6Addr>()
            {
                packet[abs_off..abs_off + 16].copy_from_slice(&a.octets());
                return 1;
            }
            0
        }
        IpKind::V6OrV4Mapped => {
            if abs_off + 16 > packet.len() {
                return 0;
            }
            let sixteen: [u8; 16] = packet[abs_off..abs_off + 16].try_into().unwrap();
            let (actual_kind, v4_off) = classify_v6_or_v4mapped(&sixteen);
            if actual_kind == IpKind::V4 {
                rewrite_trailer_field(packet, abs_off + v4_off, IpKind::V4, rm, reverse)
            } else {
                rewrite_trailer_field(packet, abs_off, IpKind::V6, rm, reverse)
            }
        }
    }
}

fn tlv_header_len(fmt: TrailerFmt) -> usize {
    match fmt {
        TrailerFmt::Dpt => DPT_TLV_HDR_LEN,
        TrailerFmt::Legacy => 3,
    }
}

/// Parse and rewrite the F5 trailer in `packet[trailer_off..]`. Returns
/// `(addresses_changed, tlvs_total, tlvs_rewritten, tlvs_unknown)`.
fn rewrite_trailer(
    packet: &mut [u8],
    trailer_off: usize,
    rm: &mut RedactionMap,
    reverse: bool,
    unknown_policy: UnknownPolicy,
    overlay: &SchemaOverlay,
) -> Result<(usize, usize, usize, usize), PcapError> {
    if trailer_off >= packet.len() {
        return Ok((0, 0, 0, 0));
    }
    let trailer_bytes = packet[trailer_off..].to_vec();
    let parse = parse_trailer_with(&trailer_bytes, overlay);
    let Some(fmt) = parse.fmt else {
        return Ok((0, 0, 0, 0));
    };

    let mut addrs_changed = 0usize;
    let mut tlvs_rewritten = 0usize;
    let mut unknown = 0usize;
    let tlvs_total = parse.tlvs.len();

    for tlv in &parse.tlvs {
        if !tlv.schema_known {
            unknown += 1;
            match unknown_policy {
                UnknownPolicy::Error => {
                    return Err(PcapError::UnknownTrailer {
                        fmt: match fmt {
                            TrailerFmt::Legacy => "legacy".to_owned(),
                            TrailerFmt::Dpt => "dpt".to_owned(),
                        },
                        type_: tlv.type_,
                        version: tlv.version,
                        length: tlv.length,
                    });
                }
                UnknownPolicy::Sweep => {
                    let start = trailer_off + tlv.offset + tlv_header_len(fmt);
                    let end = trailer_off + tlv.offset + tlv.length;
                    let tlv_changes =
                        byte_replace_known_ips_in_range(packet, rm, reverse, start, end);
                    if tlv_changes > 0 {
                        addrs_changed += tlv_changes;
                        tlvs_rewritten += 1;
                    }
                }
                UnknownPolicy::Preserve => {}
            }
            continue;
        }

        let mut tlv_changes = 0usize;
        for ip_field in &tlv.ip_fields {
            tlv_changes += rewrite_trailer_field(
                packet,
                trailer_off + ip_field.offset,
                ip_field.kind,
                rm,
                reverse,
            );
        }
        if tlv_changes > 0 {
            addrs_changed += tlv_changes;
            tlvs_rewritten += 1;
        }
    }

    Ok((addrs_changed, tlvs_total, tlvs_rewritten, unknown))
}

// F5 FILEINFO pseudo-packet magic.
fn fileinfo_magic() -> Vec<u8> {
    let mut v = vec![0u8; 12];
    v.extend_from_slice(&[0x05, 0xff]);
    v.extend_from_slice(b"F5-Pseudo-pkt\x00");
    v
}

fn rewrite_fileinfo_packet(packet: &mut [u8], rm: &mut RedactionMap, reverse: bool) -> usize {
    let magic = fileinfo_magic();
    if !packet.starts_with(&magic) {
        return 0;
    }
    let body_off = magic.len();
    let body_text = String::from_utf8_lossy(&packet[body_off..]).into_owned();
    let original_len = body_text.len();
    let (rewritten, count) = apply_map(rm, &body_text, reverse);
    if count == 0 {
        return 0;
    }
    let rewritten_bytes = rewritten.into_bytes();
    if rewritten_bytes.len() != original_len {
        return 0;
    }
    packet[body_off..body_off + rewritten_bytes.len()].copy_from_slice(&rewritten_bytes);
    count
}

#[derive(Default)]
struct PerPacketCounts {
    addresses_rewritten: usize,
    rewrote_anything: bool,
    tlvs_total: usize,
    tlvs_rewritten: usize,
    tlvs_unknown: usize,
}

/// Rewrite one packet in place; return counts. Shared by libpcap + pcapng.
fn rewrite_one_packet(
    packet: &mut [u8],
    linktype: u16,
    rm: &mut RedactionMap,
    reverse: bool,
    unknown_policy: UnknownPolicy,
    overlay: &SchemaOverlay,
) -> Result<PerPacketCounts, PcapError> {
    let mut counts = PerPacketCounts::default();

    if packet.starts_with(&fileinfo_magic()) {
        let n = rewrite_fileinfo_packet(packet, rm, reverse);
        counts.addresses_rewritten = n;
        counts.rewrote_anything = n != 0;
        return Ok(counts);
    }

    let Some((ip_off, is_v6)) = find_ip_offset(packet, linktype) else {
        return Ok(counts);
    };

    let ip_changed = rewrite_ip_layer(packet, ip_off, is_v6, rm, reverse);

    // The trailer starts after the IP length. The length field is read at its
    // fixed offset, so that a trailer behind a malformed header is redacted too.
    let trailer_off = if is_v6 {
        let payload_len = u16_at(packet, ip_off + 4) as usize;
        ip_off + 40 + payload_len
    } else {
        let total_len = u16_at(packet, ip_off + 2) as usize;
        ip_off + total_len
    };

    let mut trailer_changed = 0usize;
    if trailer_off > 0 && trailer_off < packet.len() {
        let (tc, total, rew, unk) =
            rewrite_trailer(packet, trailer_off, rm, reverse, unknown_policy, overlay)?;
        trailer_changed = tc;
        counts.tlvs_total = total;
        counts.tlvs_rewritten = rew;
        counts.tlvs_unknown = unk;
    }

    counts.addresses_rewritten = ip_changed + trailer_changed;
    counts.rewrote_anything = ip_changed > 0 || trailer_changed > 0;
    Ok(counts)
}

// top-level entry

/// Stream-rewrite a libpcap *or* PCAPNG buffer. Returns the output bytes and
/// the summary counts.
///
/// # Errors
/// Returns [`PcapError::UnknownTrailer`] under [`UnknownPolicy::Error`], or
/// [`PcapError::Value`] for malformed input.
pub fn remap_pcap(
    input: &[u8],
    rm: &mut RedactionMap,
    reverse: bool,
    unknown_policy: UnknownPolicy,
) -> Result<(Vec<u8>, PcapRemapResult), PcapError> {
    remap_pcap_with(
        input,
        rm,
        reverse,
        unknown_policy,
        &SchemaOverlay::default(),
    )
}

/// Like [`remap_pcap`] but consulting *overlay* trailer schemas (from a
/// `--schema` TOML) before the built-ins. [`remap_pcap`] is the
/// `overlay = default` case.
///
/// # Errors
/// Same as [`remap_pcap`].
pub fn remap_pcap_with(
    input: &[u8],
    rm: &mut RedactionMap,
    reverse: bool,
    unknown_policy: UnknownPolicy,
    overlay: &SchemaOverlay,
) -> Result<(Vec<u8>, PcapRemapResult), PcapError> {
    if input.len() < 4 {
        return Err(PcapError::Value("pcap: file too short".to_owned()));
    }
    if pcapng::is_pcapng_magic(&input[..4]) {
        return remap_pcapng(input, rm, reverse, unknown_policy, overlay);
    }
    remap_libpcap(input, rm, reverse, unknown_policy, overlay)
}

fn remap_libpcap(
    input: &[u8],
    rm: &mut RedactionMap,
    reverse: bool,
    unknown_policy: UnknownPolicy,
    overlay: &SchemaOverlay,
) -> Result<(Vec<u8>, PcapRemapResult), PcapError> {
    if input.len() < 24 {
        return Err(PcapError::Value(
            "pcap: file too short to contain a global header".to_owned(),
        ));
    }
    let unrecognised = || {
        let magic = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
        PcapError::Value(format!("pcap: unrecognised magic 0x{magic:08x}"))
    };
    let (mut rest, header) = parse_pcap_header(input).map_err(|_| unrecognised())?;
    // The modified (Kuznetzov) format has a longer record header: not supported.
    if header.is_modified_format() {
        return Err(unrecognised());
    }
    let parse_frame = if header.is_bigendian() {
        parse_pcap_frame_be
    } else {
        parse_pcap_frame
    };
    // The upper 16 bits of the link-type field carry FCS flags.
    let linktype = u16::try_from(header.network.0 & 0xFFFF).unwrap_or(0);

    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    out.extend_from_slice(&input[..24]);

    let mut result = PcapRemapResult::default();
    while !rest.is_empty() {
        let (tail, record) = parse_frame(rest).map_err(|e| match e {
            _ if rest.len() < PCAP_RECORD_HEADER_LEN => {
                PcapError::Value("pcap: truncated record header".to_owned())
            }
            NomErr::Incomplete(needed) => {
                let have = rest.len() - PCAP_RECORD_HEADER_LEN;
                let missing = match needed {
                    pcap_parser::nom::Needed::Size(n) => n.get(),
                    pcap_parser::nom::Needed::Unknown => 0,
                };
                PcapError::Value(format!(
                    "pcap: truncated packet body ({have}/{})",
                    have + missing
                ))
            }
            _ => PcapError::Value("pcap: malformed record".to_owned()),
        })?;
        result.packets_total += 1;
        let mut packet = record.data.to_vec();
        let counts =
            rewrite_one_packet(&mut packet, linktype, rm, reverse, unknown_policy, overlay)?;
        if counts.rewrote_anything {
            result.packets_rewritten += 1;
        }
        result.addresses_rewritten += counts.addresses_rewritten;
        result.trailer_tlvs_total += counts.tlvs_total;
        result.trailer_tlvs_rewritten += counts.tlvs_rewritten;
        result.trailer_tlvs_unknown += counts.tlvs_unknown;

        out.extend_from_slice(&rest[..PCAP_RECORD_HEADER_LEN]);
        out.extend_from_slice(&packet);
        rest = tail;
    }

    Ok((out, result))
}

fn remap_pcapng(
    input: &[u8],
    rm: &mut RedactionMap,
    reverse: bool,
    unknown_policy: UnknownPolicy,
    overlay: &SchemaOverlay,
) -> Result<(Vec<u8>, PcapRemapResult), PcapError> {
    let mut blocks = pcapng::read_blocks(input).map_err(|e| PcapError::Value(e.to_string()))?;
    let mut result = PcapRemapResult::default();
    let mut interface_linktypes: Vec<u16> = Vec::new();
    let mut out: Vec<u8> = Vec::with_capacity(input.len());

    for block in &mut blocks {
        if block.block_type == pcapng::BLOCK_TYPE_SHB {
            interface_linktypes = Vec::new();
        } else if block.block_type == pcapng::BLOCK_TYPE_IDB {
            interface_linktypes.push(block.linktype.unwrap_or(0));
        } else if block.block_type == pcapng::BLOCK_TYPE_EPB && block.packet_data.is_some() {
            result.packets_total += 1;
            let iface_idx = block.interface_id.unwrap_or(0) as usize;
            if iface_idx >= interface_linktypes.len() {
                pcapng::write_block(&mut out, block)
                    .map_err(|e| PcapError::Value(e.to_string()))?;
                continue;
            }
            let linktype = interface_linktypes[iface_idx];
            let mut packet = block.packet_data.take().unwrap();
            let counts =
                rewrite_one_packet(&mut packet, linktype, rm, reverse, unknown_policy, overlay)?;
            if counts.rewrote_anything {
                result.packets_rewritten += 1;
            }
            result.addresses_rewritten += counts.addresses_rewritten;
            result.trailer_tlvs_total += counts.tlvs_total;
            result.trailer_tlvs_rewritten += counts.tlvs_rewritten;
            result.trailer_tlvs_unknown += counts.tlvs_unknown;
            block.packet_data = Some(packet);
        }

        pcapng::write_block(&mut out, block).map_err(|e| PcapError::Value(e.to_string()))?;
    }

    Ok((out, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_with(pairs: &[(&str, &str)]) -> RedactionMap {
        let mut rm = RedactionMap::default();
        for (a, b) in pairs {
            rm.forward.insert((*a).to_owned(), (*b).to_owned());
            rm.reverse.insert((*b).to_owned(), (*a).to_owned());
        }
        rm
    }

    /// RFC 1071 checksum sanity: 16-bit words `0x0001 0xf203 0xf4f5 0xf6f7`
    /// have the well-known one's-complement sum `0x220d`.
    #[test]
    fn ones_complement_known_vector() {
        let data = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(ones_complement_sum(&data), 0x220d);
    }

    /// An odd-length buffer pads with a trailing zero byte (high byte of the
    /// final word).
    #[test]
    fn ones_complement_odd_length() {
        let even = [0x12u8, 0x34, 0x56, 0x00];
        let odd = [0x12u8, 0x34, 0x56];
        assert_eq!(ones_complement_sum(&odd), ones_complement_sum(&even));
    }

    /// Build a minimal Ethernet/IPv4/TCP libpcap with a recomputable checksum,
    /// remap it, and confirm the resulting IPv4 + TCP checksums are valid
    /// (a correct Internet checksum over the whole header verifies to zero).
    #[test]
    fn ipv4_tcp_checksums_valid_after_remap() {
        // src 93.184.216.34 -> 10.0.0.34 ; dst 8.8.8.8 -> 10.0.1.8
        let mut rm = map_with(&[("93.184.216.34", "10.0.0.34"), ("8.8.8.8", "10.0.1.8")]);

        // Hand-build the packet: Eth(14) + IPv4(20) + TCP(20) + payload.
        let mut tcp = vec![
            0x30, 0x39, 0x00, 0x50, // sport 12345 dport 80
            0, 0, 0, 1, 0, 0, 0, 2, // seq / ack
            0x50, 0x18, 0x72, 0x10, // offset+flags, window
            0, 0, 0, 0, // cksum placeholder, urgent
        ];
        tcp.extend_from_slice(b"hi");
        let src = [93u8, 184, 216, 34];
        let dst = [8u8, 8, 8, 8];
        // TCP checksum.
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        let mut s = pseudo.clone();
        s.extend_from_slice(&tcp);
        let ck = ones_complement_sum(&s);
        tcp[16] = (ck >> 8) as u8;
        tcp[17] = (ck & 0xFF) as u8;

        let total_len = (20 + tcp.len()) as u16;
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&total_len.to_be_bytes());
        ip.extend_from_slice(&[0x12, 0x34, 0x40, 0x00, 64, 6, 0, 0]);
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        let ick = ones_complement_sum(&ip);
        ip[10] = (ick >> 8) as u8;
        ip[11] = (ick & 0xFF) as u8;

        let mut eth = vec![2u8, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        eth.extend_from_slice(&ip);
        eth.extend_from_slice(&tcp);

        // libpcap global header (LE, microsecond) + one record.
        let mut input = Vec::new();
        input.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        input.extend_from_slice(&2u16.to_le_bytes());
        input.extend_from_slice(&4u16.to_le_bytes());
        input.extend_from_slice(&0i32.to_le_bytes());
        input.extend_from_slice(&0u32.to_le_bytes());
        input.extend_from_slice(&0x40000u32.to_le_bytes());
        input.extend_from_slice(&1u32.to_le_bytes()); // linktype Ethernet
        input.extend_from_slice(&1u32.to_le_bytes());
        input.extend_from_slice(&2u32.to_le_bytes());
        input.extend_from_slice(&(eth.len() as u32).to_le_bytes());
        input.extend_from_slice(&(eth.len() as u32).to_le_bytes());
        input.extend_from_slice(&eth);

        let (out, result) = remap_pcap(&input, &mut rm, false, UnknownPolicy::Error).unwrap();
        assert_eq!(result.packets_total, 1);
        assert_eq!(result.packets_rewritten, 1);
        assert_eq!(result.addresses_rewritten, 2);

        // Locate the IP header in the output record (24 global + 16 record).
        let ip_off = 24 + 16 + 14;
        let new_ip = &out[ip_off..ip_off + 20];
        assert_eq!(&new_ip[12..16], &[10, 0, 0, 34]); // src remapped
        assert_eq!(&new_ip[16..20], &[10, 0, 1, 8]); // dst remapped
        // IPv4 header checksum verifies to zero.
        assert_eq!(ones_complement_sum(new_ip), 0);

        // TCP checksum verifies to zero over pseudo + segment.
        let l4_off = ip_off + 20;
        let new_tcp = &out[l4_off..l4_off + tcp.len()];
        let mut v = Vec::new();
        v.extend_from_slice(&new_ip[12..16]);
        v.extend_from_slice(&new_ip[16..20]);
        v.extend_from_slice(&[0, 6]);
        v.extend_from_slice(&(new_tcp.len() as u16).to_be_bytes());
        v.extend_from_slice(new_tcp);
        assert_eq!(ones_complement_sum(&v), 0);
    }

    /// A forward remap followed by a reverse remap restores the original
    /// bytes exactly (round-trip identity).
    #[test]
    fn forward_reverse_round_trip() {
        let mut rm = map_with(&[("93.184.216.34", "10.0.0.34"), ("8.8.8.8", "10.0.1.8")]);
        // Reuse the builder above by recomputing a minimal capture inline.
        let mut tcp = vec![
            0x30, 0x39, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x18, 0x72, 0x10, 0, 0, 0, 0,
        ];
        tcp.extend_from_slice(b"hi");
        let src = [93u8, 184, 216, 34];
        let dst = [8u8, 8, 8, 8];
        let mut s = Vec::new();
        s.extend_from_slice(&src);
        s.extend_from_slice(&dst);
        s.extend_from_slice(&[0, 6]);
        s.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        s.extend_from_slice(&tcp);
        let ck = ones_complement_sum(&s);
        tcp[16] = (ck >> 8) as u8;
        tcp[17] = (ck & 0xFF) as u8;
        let total_len = (20 + tcp.len()) as u16;
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&total_len.to_be_bytes());
        ip.extend_from_slice(&[0x12, 0x34, 0x40, 0x00, 64, 6, 0, 0]);
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        let ick = ones_complement_sum(&ip);
        ip[10] = (ick >> 8) as u8;
        ip[11] = (ick & 0xFF) as u8;
        let mut eth = vec![2u8, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        eth.extend_from_slice(&ip);
        eth.extend_from_slice(&tcp);
        let mut input = Vec::new();
        input.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        input.extend_from_slice(&2u16.to_le_bytes());
        input.extend_from_slice(&4u16.to_le_bytes());
        input.extend_from_slice(&0i32.to_le_bytes());
        input.extend_from_slice(&0u32.to_le_bytes());
        input.extend_from_slice(&0x40000u32.to_le_bytes());
        input.extend_from_slice(&1u32.to_le_bytes());
        input.extend_from_slice(&1u32.to_le_bytes());
        input.extend_from_slice(&2u32.to_le_bytes());
        input.extend_from_slice(&(eth.len() as u32).to_le_bytes());
        input.extend_from_slice(&(eth.len() as u32).to_le_bytes());
        input.extend_from_slice(&eth);

        let (fwd, _) = remap_pcap(&input, &mut rm, false, UnknownPolicy::Error).unwrap();
        let (back, _) = remap_pcap(&fwd, &mut rm, true, UnknownPolicy::Error).unwrap();
        assert_eq!(back, input, "round-trip must restore the original");
    }

    #[test]
    fn unrecognised_magic_errors() {
        let input = [0u8; 24];
        let mut rm = RedactionMap::default();
        let err = remap_pcap(&input, &mut rm, false, UnknownPolicy::Error).unwrap_err();
        assert!(matches!(err, PcapError::Value(_)));
    }

    /// A truncated Ethernet/IPv4 record (IPv4 ethertype but fewer than 20
    /// trailing bytes) has no room for a full IP header, so `find_ip_offset`
    /// reports "no IP layer" instead of returning an offset the rewriter would
    /// index out of bounds. A full header at the same offset is accepted.
    #[test]
    fn find_ip_offset_rejects_truncated_header() {
        // Ethernet(14) + ethertype 0x0800 + only 4 IP bytes = 18 total.
        let mut trunc = vec![0u8; 12];
        trunc.extend_from_slice(&[0x08, 0x00]); // ethertype IPv4
        trunc.extend_from_slice(&[0x45, 0x00, 0x00, 0x14]); // partial IP header
        assert_eq!(find_ip_offset(&trunc, LINKTYPE_ETHERNET), None);

        // The same frame with a full 20-byte IPv4 header is accepted.
        let mut full = trunc.clone();
        full.extend_from_slice(&[0u8; 16]);
        assert_eq!(find_ip_offset(&full, LINKTYPE_ETHERNET), Some((14, false)));
    }

    /// A truncated IPv4 packet must not panic the whole-file rewriter: the
    /// malformed record is skipped (passed through unmodified) and the run
    /// completes cleanly.
    #[test]
    fn remap_pcap_skips_truncated_packet() {
        let mut rm = map_with(&[("93.184.216.34", "10.0.0.34")]);
        // Ethernet(14) + ethertype 0x0800 + 4 IP bytes — no full IP header.
        let mut eth = vec![0u8; 12];
        eth.extend_from_slice(&[0x08, 0x00]);
        eth.extend_from_slice(&[0x45, 0x00, 0x00, 0x14]);
        let mut input = Vec::new();
        input.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        input.extend_from_slice(&2u16.to_le_bytes());
        input.extend_from_slice(&4u16.to_le_bytes());
        input.extend_from_slice(&0i32.to_le_bytes());
        input.extend_from_slice(&0u32.to_le_bytes());
        input.extend_from_slice(&0x40000u32.to_le_bytes());
        input.extend_from_slice(&1u32.to_le_bytes()); // linktype = Ethernet
        input.extend_from_slice(&0u32.to_le_bytes());
        input.extend_from_slice(&0u32.to_le_bytes());
        input.extend_from_slice(&(eth.len() as u32).to_le_bytes());
        input.extend_from_slice(&(eth.len() as u32).to_le_bytes());
        input.extend_from_slice(&eth);

        let (out, result) = remap_pcap(&input, &mut rm, false, UnknownPolicy::Error)
            .expect("truncated packet must not panic or error");
        assert_eq!(out, input, "the malformed record passes through unmodified");
        assert_eq!(result.packets_total, 1);
        assert_eq!(result.packets_rewritten, 0);
    }

    /// IPv6 header with `next` and a payload of `payload` bytes.
    fn ipv6_header(next: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        p.extend_from_slice(&[next, 64]);
        p.extend_from_slice(&[0u8; 32]);
        p.extend_from_slice(payload);
        p
    }

    /// An 8-byte generic extension header that points at `next`.
    fn ext_header(next: u8) -> [u8; 8] {
        [next, 0, 0, 0, 0, 0, 0, 0]
    }

    #[test]
    fn ipv6_locator_walks_extension_headers() {
        // Hop-by-hop -> destination options -> mobility -> TCP.
        let mut chain = Vec::new();
        chain.extend_from_slice(&ext_header(60));
        chain.extend_from_slice(&ext_header(135));
        chain.extend_from_slice(&ext_header(6));
        chain.extend_from_slice(&[0u8; 20]);
        let packet = ipv6_header(0, &chain);
        assert_eq!(ipv6_l4_locator(&packet, 0), Some((6, 64, 20)));

        // A fragment, AH or ESP header stops the walk.
        for stop in [44u8, 51, 50] {
            let mut chain = ext_header(stop).to_vec();
            chain.extend_from_slice(&[0u8; 16]);
            assert_eq!(ipv6_l4_locator(&ipv6_header(60, &chain), 0), None);
        }
        // A payload length past the capture gives no L4.
        let mut cut = packet.clone();
        cut.truncate(cut.len() - 1);
        assert_eq!(ipv6_l4_locator(&cut, 0), None);
    }

    #[test]
    fn ipv6_locator_stops_after_sixteen_extension_headers() {
        let chain_of = |n: usize| {
            let mut chain = Vec::new();
            for i in 0..n {
                chain.extend_from_slice(&ext_header(if i + 1 == n { 17 } else { 60 }));
            }
            chain.extend_from_slice(&[0u8; 8]);
            ipv6_header(60, &chain)
        };
        assert_eq!(ipv6_l4_locator(&chain_of(15), 0), Some((17, 160, 8)));
        assert_eq!(ipv6_l4_locator(&chain_of(16), 0), None);
    }

    /// Ethernet / IPv4 / UDP frame from 93.184.216.34 to 8.8.8.8.
    fn ipv4_udp_frame() -> Vec<u8> {
        let mut frame = vec![2u8, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        frame.extend_from_slice(&[0x45, 0, 0, 30, 0, 0, 0x40, 0, 64, 17, 0, 0]);
        frame.extend_from_slice(&[93, 184, 216, 34, 8, 8, 8, 8]);
        frame.extend_from_slice(&[0, 53, 0, 53, 0, 10, 0xab, 0xcd, 1, 2]);
        frame
    }

    /// A little-endian libpcap file with one Ethernet record.
    fn one_record_pcap(frame: &[u8]) -> Vec<u8> {
        let mut input = Vec::new();
        for v in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 0x40000, 1] {
            input.extend_from_slice(&v.to_le_bytes());
        }
        for v in [0u32, 0, frame.len() as u32, frame.len() as u32] {
            input.extend_from_slice(&v.to_le_bytes());
        }
        input.extend_from_slice(frame);
        input
    }

    /// A header whose IHL points past the capture still gets its addresses
    /// remapped; the checksums are left as they are (the hand code panicked
    /// here).
    #[test]
    fn ipv4_header_past_capture_is_remapped() {
        let mut frame = ipv4_udp_frame();
        frame[14] = 0x4f; // IHL 15: 60 bytes, but only 30 are in the capture
        let input = one_record_pcap(&frame);
        let mut rm = map_with(&[("93.184.216.34", "10.0.0.34")]);
        let (out, result) = remap_pcap(&input, &mut rm, false, UnknownPolicy::Error).unwrap();
        assert_eq!(result.addresses_rewritten, 1);
        let ip = 24 + 16 + 14;
        assert_eq!(&out[ip + 12..ip + 16], &[10, 0, 0, 34]);
        assert_eq!(&out[ip + 10..ip + 12], &[0, 0], "header checksum unchanged");
    }

    /// An IPv4 ethertype over a header whose version is not 4: the
    /// addresses are remapped, the checksums are left as they are (the hand
    /// code recomputed them).
    #[test]
    fn ipv4_bad_version_keeps_checksums() {
        let mut frame = ipv4_udp_frame();
        frame[14] = 0x55;
        let input = one_record_pcap(&frame);
        let mut rm = map_with(&[("8.8.8.8", "10.0.1.8")]);
        let (out, result) = remap_pcap(&input, &mut rm, false, UnknownPolicy::Error).unwrap();
        assert_eq!(result.addresses_rewritten, 1);
        let ip = 24 + 16 + 14;
        assert_eq!(&out[ip + 16..ip + 20], &[10, 0, 1, 8]);
        assert_eq!(&out[ip + 10..ip + 12], &[0, 0]);
        assert_eq!(
            &out[ip + 26..ip + 28],
            &[0xab, 0xcd],
            "UDP checksum unchanged"
        );

        // A good header gets both checksums.
        let input = one_record_pcap(&ipv4_udp_frame());
        let (out, _) = remap_pcap(&input, &mut rm, false, UnknownPolicy::Error).unwrap();
        assert_eq!(ones_complement_sum(&out[ip..ip + 20]), 0);
        assert_ne!(&out[ip + 26..ip + 28], &[0xab, 0xcd]);
    }

    #[test]
    fn libpcap_framing_errors() {
        let input = one_record_pcap(&ipv4_udp_frame());
        let mut rm = RedactionMap::default();
        let text = |data: &[u8], rm: &mut RedactionMap| {
            remap_pcap(data, rm, false, UnknownPolicy::Error)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(text(&input[..30], &mut rm), "pcap: truncated record header");
        assert_eq!(
            text(&input[..24 + 16 + 10], &mut rm),
            "pcap: truncated packet body (10/44)"
        );
        // The modified (Kuznetzov) format is not supported.
        let mut modified = input.clone();
        modified[..4].copy_from_slice(&0xa1b2_cd34u32.to_le_bytes());
        assert_eq!(
            text(&modified, &mut rm),
            "pcap: unrecognised magic 0xa1b2cd34"
        );
    }
}

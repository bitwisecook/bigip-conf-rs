// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! Packet/byte decoding: pcap iteration, L3/L4 parsing, HTTP/TLS peek, F5
//! trailer.
//!
//! Libraries decode the standard formats: `pcap-parser` the capture files,
//! `etherparse` the IP / TCP / UDP headers, `httparse` the HTTP heads and
//! `tls-parser` the TLS `ClientHello`. The F5 trailer has no library and is
//! decoded here.

use std::net::{Ipv4Addr, Ipv6Addr};

use etherparse::{IpNumber, Ipv4HeaderSlice, Ipv6HeaderSlice, TcpHeaderSlice, UdpHeaderSlice};
use indexmap::IndexMap;
use pcap_parser::{parse_pcap_frame, parse_pcap_frame_be, parse_pcap_header};
use tls_parser::{
    SNIType, TlsExtension, TlsHandshakeType, TlsRecordType, TlsVersion,
    parse_tls_extension_sni_content, parse_tls_extension_unknown, parse_tls_handshake_client_hello,
    parse_tls_record_header,
};

use super::model::{Flow, FlowKey};
use crate::error::BigipError;
use crate::f5_trailer::{
    DPT_HDR_LEN, DPT_HDR_MAGIC, DPT_PROVIDER_NOISE, DPT_TLV_HDR_LEN, TrailerFmt, parse_trailer,
};
use crate::pcap_remap::{find_ip_offset, ipv6_l4_locator};
use crate::pcapng::{self, BLOCK_TYPE_EPB, BLOCK_TYPE_IDB, BLOCK_TYPE_SHB};

/// Yield `(linktype, packet_bytes)` for every packet in *data*.
fn iter_pcap_packets(data: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, BigipError> {
    if data.len() < 4 {
        return Ok(Vec::new());
    }
    if pcapng::is_pcapng_magic(&data[..4]) {
        iter_pcapng(data)
    } else {
        Ok(iter_libpcap(data))
    }
}

fn iter_libpcap(data: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out: Vec<(u16, Vec<u8>)> = Vec::new();
    // The CLI surfaces an unrecognised magic at the call site as
    // `error: pcap: unrecognised magic ...`; here a bad magic simply
    // yields no packets.
    let Ok((mut rest, header)) = parse_pcap_header(data) else {
        return out;
    };
    // The modified (Kuznetzov) format has a longer record header: not supported.
    if header.is_modified_format() {
        return out;
    }
    let parse_frame = if header.is_bigendian() {
        parse_pcap_frame_be
    } else {
        parse_pcap_frame
    };
    // The upper 16 bits of the link-type field carry FCS flags.
    let linktype = u16::try_from(header.network.0 & 0xFFFF).unwrap_or(0);
    // A truncated last record ends the walk.
    while let Ok((tail, record)) = parse_frame(rest) {
        out.push((linktype, record.data.to_vec()));
        rest = tail;
    }
    out
}

fn iter_pcapng(data: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, BigipError> {
    let blocks = pcapng::read_blocks(data)?;
    let mut out: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut interface_linktypes: Vec<u16> = Vec::new();
    for block in &blocks {
        if block.block_type == BLOCK_TYPE_SHB {
            interface_linktypes = Vec::new();
        } else if block.block_type == BLOCK_TYPE_IDB {
            interface_linktypes.push(block.linktype.unwrap_or(0));
        } else if block.block_type == BLOCK_TYPE_EPB
            && let Some(packet_data) = &block.packet_data
        {
            let iface_idx = block.interface_id.unwrap_or(0) as usize;
            if iface_idx < interface_linktypes.len() {
                out.push((interface_linktypes[iface_idx], packet_data.clone()));
            }
        }
    }
    Ok(out)
}

/// The IP and L4 facts of one packet that the flow table uses.
struct IpFacts {
    /// Source address text.
    src_ip: String,
    /// Destination address text.
    dst_ip: String,
    /// Offset of the first byte after the IP length (the F5 trailer).
    ip_end: usize,
    /// Upper-layer protocol number and the L4 position, when found.
    l4: Option<(u8, usize, usize)>,
}

/// Decode the IP header at `ip_off`, or `None` when `etherparse` rejects it.
fn ip_facts(packet: &[u8], ip_off: usize, is_v6: bool) -> Option<IpFacts> {
    let bytes = packet.get(ip_off..)?;
    if is_v6 {
        let header = Ipv6HeaderSlice::from_slice(bytes).ok()?;
        return Some(IpFacts {
            src_ip: header.source_addr().to_string(),
            dst_ip: header.destination_addr().to_string(),
            ip_end: ip_off + header.slice().len() + usize::from(header.payload_length()),
            l4: ipv6_l4_locator(packet, ip_off),
        });
    }
    let header = Ipv4HeaderSlice::from_slice(bytes).ok()?;
    // A total length shorter than the header gives an empty L4 payload.
    let l4_len = header.payload_len().map_or(0, usize::from);
    Some(IpFacts {
        src_ip: header.source_addr().to_string(),
        dst_ip: header.destination_addr().to_string(),
        ip_end: ip_off + usize::from(header.total_len()),
        l4: Some((header.protocol().0, ip_off + header.slice().len(), l4_len)),
    })
}

/// TCP / UDP facts of one packet: ports, TCP flags and the payload.
#[derive(Default)]
#[expect(clippy::struct_excessive_bools, reason = "one field per TCP flag")]
struct L4Facts {
    /// Source port (0 when not decoded).
    src_port: u16,
    /// Destination port (0 when not decoded).
    dst_port: u16,
    /// TCP SYN flag.
    syn: bool,
    /// TCP ACK flag.
    ack: bool,
    /// TCP FIN flag.
    fin: bool,
    /// TCP RST flag.
    rst: bool,
    /// L4 payload bytes (after the TCP/UDP header).
    payload: Vec<u8>,
}

/// Ports from the first four bytes of a TCP / UDP header that `etherparse`
/// cannot slice (for example, cut short by a small snaplen), so that the
/// packet stays in its flow. Flags stay zero and the payload stays empty.
fn cut_header_ports(bytes: &[u8]) -> L4Facts {
    match bytes {
        [s0, s1, d0, d1, ..] => L4Facts {
            src_port: u16::from_be_bytes([*s0, *s1]),
            dst_port: u16::from_be_bytes([*d0, *d1]),
            ..L4Facts::default()
        },
        _ => L4Facts::default(),
    }
}

/// Decode the TCP / UDP header at `l4_off`. A header that `etherparse`
/// rejects gives the ports of [`cut_header_ports`], or zeros.
fn l4_facts(packet: &[u8], proto: u8, l4_off: usize, l4_len: usize) -> L4Facts {
    let Some(bytes) = packet.get(l4_off..) else {
        return L4Facts::default();
    };
    // The payload ends at the IP length, or at the end of the capture.
    let end = l4_off.saturating_add(l4_len).min(packet.len());
    let payload = |header_len: usize| {
        packet
            .get(l4_off + header_len..end)
            .map_or_default(<[u8]>::to_vec)
    };
    match IpNumber(proto) {
        IpNumber::TCP => TcpHeaderSlice::from_slice(bytes).map_or_else(
            |_| cut_header_ports(bytes),
            |tcp| L4Facts {
                src_port: tcp.source_port(),
                dst_port: tcp.destination_port(),
                syn: tcp.syn(),
                ack: tcp.ack(),
                fin: tcp.fin(),
                rst: tcp.rst(),
                payload: payload(tcp.slice().len()),
            },
        ),
        IpNumber::UDP => UdpHeaderSlice::from_slice(bytes).map_or_else(
            |_| cut_header_ports(bytes),
            |udp| L4Facts {
                src_port: udp.source_port(),
                dst_port: udp.destination_port(),
                payload: payload(udp.slice().len()),
                ..L4Facts::default()
            },
        ),
        _ => L4Facts::default(),
    }
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
];
const HTTP_RESPONSE_PREFIX: &[u8] = b"HTTP/";
/// Most header lines decoded from one payload.
const HTTP_MAX_HEADERS: usize = 128;

/// Decoded HTTP request/response fields from a payload prefix.
#[derive(Default)]
pub struct HttpPeek {
    /// `true` for a status line, `false` for a request line.
    pub is_response: bool,
    /// Request method.
    pub method: String,
    /// Full request URI.
    pub uri: String,
    /// URI minus the query string.
    pub path: String,
    /// Query-string portion of the URI.
    pub query: String,
    /// `Host` header value.
    pub host: String,
    /// HTTP version token.
    pub version: String,
    /// Response status code.
    pub status: String,
    /// Response reason phrase.
    pub phrase: String,
    /// Lowercase-keyed headers in first-seen order.
    pub headers: IndexMap<String, String>,
}

/// The lenient `httparse` settings for captured traffic.
fn http_config() -> httparse::ParserConfig {
    let mut config = httparse::ParserConfig::default();
    config
        .allow_multiple_spaces_in_request_line_delimiters(true)
        .allow_multiple_spaces_in_response_status_delimiters(true)
        .allow_spaces_after_header_name_in_responses(true)
        .ignore_invalid_headers_in_requests(true)
        .ignore_invalid_headers_in_responses(true);
    config
}

/// Put `httparse` headers into a lowercase-keyed map, first-seen position
/// preserved, last value winning on a duplicate name.
fn header_map(headers: &[httparse::Header<'_>]) -> IndexMap<String, String> {
    let mut out: IndexMap<String, String> = IndexMap::new();
    for header in headers {
        let key = header.name.to_ascii_lowercase();
        let val = decode_utf8_replace(header.value).trim().to_owned();
        if let Some(slot) = out.get_mut(&key) {
            *slot = val;
        } else {
            out.insert(key, val);
        }
    }
    out
}

/// Version text for an `httparse` minor version.
fn http_version(minor: Option<u8>) -> String {
    minor.map_or_else(String::new, |v| format!("HTTP/1.{v}"))
}

/// Decode an HTTP head with `httparse`. Return the fields that it decoded,
/// and the `httparse` status. The headers are kept only when the head is
/// complete.
fn decode_http_head(buf: &[u8], is_response: bool) -> (HttpPeek, httparse::Result<usize>) {
    let mut headers = [httparse::EMPTY_HEADER; HTTP_MAX_HEADERS];
    let config = http_config();
    if is_response {
        let mut response = httparse::Response::new(&mut headers);
        let status = config.parse_response(&mut response, buf);
        let peek = HttpPeek {
            is_response: true,
            version: http_version(response.version),
            status: response
                .code
                .map_or_else(String::new, |c| format!("{c:03}")),
            phrase: response
                .reason
                .map_or_else(String::new, |r| decode_ascii_replace(r.as_bytes())),
            headers: if matches!(status, Ok(httparse::Status::Complete(_))) {
                header_map(response.headers)
            } else {
                IndexMap::new()
            },
            ..Default::default()
        };
        return (peek, status);
    }
    let mut request = httparse::Request::new(&mut headers);
    let status = config.parse_request(&mut request, buf);
    let uri = request
        .path
        .map_or_else(String::new, |p| decode_ascii_replace(p.as_bytes()));
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (uri.clone(), String::new()),
    };
    let headers = if matches!(status, Ok(httparse::Status::Complete(_))) {
        header_map(request.headers)
    } else {
        IndexMap::new()
    };
    let peek = HttpPeek {
        is_response: false,
        method: request
            .method
            .map_or_else(String::new, |m| decode_ascii_replace(m.as_bytes())),
        uri,
        path,
        query,
        version: http_version(request.version),
        host: headers.get("host").cloned().unwrap_or_default(),
        headers,
        ..Default::default()
    };
    (peek, status)
}

/// Return decoded HTTP fields, or `None` if the payload isn't an HTTP request
/// line / status line.
///
/// `httparse` decodes the head. When the segment ends inside the head, the
/// complete lines are decoded again as a closed head, so that the headers in
/// the segment are kept.
fn peek_http(payload: &[u8]) -> Option<HttpPeek> {
    let is_response = payload.starts_with(HTTP_RESPONSE_PREFIX);
    if !is_response && !HTTP_METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }
    let (peek, status) = decode_http_head(payload, is_response);
    if matches!(status, Ok(httparse::Status::Partial))
        && let Some(last_newline) = payload.iter().rposition(|&b| b == b'\n')
    {
        let mut closed = payload[..=last_newline].to_vec();
        closed.extend_from_slice(b"\r\n");
        let (again, status) = decode_http_head(&closed, is_response);
        if matches!(status, Ok(httparse::Status::Complete(_))) {
            return Some(again);
        }
    }
    Some(peek)
}

/// Text for a `ClientHello` version.
fn tls_version_text(version: TlsVersion) -> String {
    match version {
        TlsVersion::Tls10 => "TLS1.0".to_owned(),
        TlsVersion::Tls11 => "TLS1.1".to_owned(),
        TlsVersion::Tls12 => "TLS1.2".to_owned(),
        TlsVersion::Tls13 => "TLS1.3".to_owned(),
        other => format!("0x{:04x}", other.0),
    }
}

/// The extension bytes of a `ClientHello` body, complete or cut short.
fn hello_extensions(hello: &[u8]) -> Option<&[u8]> {
    let (rest, contents) = parse_tls_handshake_client_hello(hello).ok()?;
    // When the extension block is cut short, use the bytes after its length.
    contents.ext.or_else(|| rest.get(2..))
}

/// The first host name in the first usable `server_name` extension.
fn first_sni(mut extensions: &[u8]) -> Option<String> {
    // A cut-short extension ends the walk.
    while let Ok((rest, extension)) = parse_tls_extension_unknown(extensions) {
        if let TlsExtension::Unknown(kind, data) = extension
            && kind.0 == 0
            && let Ok((_, TlsExtension::SNI(names))) = parse_tls_extension_sni_content(data)
            && let Some((name_type, name)) = names.first()
            && *name_type == SNIType::HostName
        {
            return Some(decode_ascii_replace(name));
        }
        extensions = rest;
    }
    None
}

/// Return `(is_clienthello, version_text, sni)` from a TLS `ClientHello`.
///
/// `tls-parser` decodes the record header, the `ClientHello` body and its
/// extensions. A `ClientHello` cut short by the segment still counts: its
/// version comes from the fixed handshake prefix, and its SNI from the
/// complete extensions in the segment.
fn peek_tls_clienthello(payload: &[u8]) -> (bool, String, String) {
    let not_hello = || (false, String::new(), String::new());
    let Ok((record, header)) = parse_tls_record_header(payload) else {
        return not_hello();
    };
    // Handshake prefix: type (1), length (3), then the ClientHello version (2).
    if header.record_type != TlsRecordType::Handshake
        || record.len() < 6
        || record[0] != TlsHandshakeType::ClientHello.0
    {
        return not_hello();
    }
    let hello = &record[4..];
    let version = TlsVersion(u16::from_be_bytes([hello[0], hello[1]]));
    let sni = hello_extensions(hello)
        .and_then(first_sni)
        .unwrap_or_default();
    (true, tls_version_text(version), sni)
}

/// `looks_ipv4_mapped`: a 16-byte address with the `::ffff:` prefix.
fn looks_ipv4_mapped(sixteen: &[u8]) -> bool {
    sixteen.len() == 16 && sixteen[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
}

fn ip_of(sixteen: &[u8]) -> String {
    if sixteen.len() != 16 {
        return String::new();
    }
    if looks_ipv4_mapped(sixteen) {
        Ipv4Addr::new(sixteen[12], sixteen[13], sixteen[14], sixteen[15]).to_string()
    } else {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(sixteen);
        Ipv6Addr::from(arr).to_string()
    }
}

const LEGACY_TYPE_HIGH: u8 = 3;
const LEGACY_TYPE_LOW: u16 = 1;
const LEGACY_TYPE_MED: u16 = 2;
/// Minimum DPT NOISE/HIGH/v1 TLV length carrying a full peer 5-tuple.
const NOISE_HIGH_V1_MIN_LEN: usize = 47;

/// Return the peer-side `(remote_ip, remote_port, local_ip, local_port)` from a
/// HIGH TLV in the F5 ethernet trailer, or `None`.
fn extract_peer_tuple_from_trailer(t: &[u8]) -> Option<(String, u16, String, u16)> {
    let n = t.len();
    if n < 3 {
        return None;
    }

    // DPT format: 4-byte magic, 4-byte envelope, then DPT TLVs.
    if n >= DPT_HDR_LEN && u32::from_be_bytes([t[0], t[1], t[2], t[3]]) == DPT_HDR_MAGIC {
        let total_len = ((u16::from(t[4]) << 8) | u16::from(t[5])) as usize;
        let end = n.min(total_len);
        let mut pos = DPT_HDR_LEN;
        while pos + DPT_TLV_HDR_LEN <= end {
            let provider = (u16::from(t[pos]) << 8) | u16::from(t[pos + 1]);
            let type_ = (u16::from(t[pos + 2]) << 8) | u16::from(t[pos + 3]);
            let length = ((u16::from(t[pos + 4]) << 8) | u16::from(t[pos + 5])) as usize;
            let version = (u16::from(t[pos + 6]) << 8) | u16::from(t[pos + 7]);
            if length < DPT_TLV_HDR_LEN || pos + length > end {
                break;
            }
            if provider == DPT_PROVIDER_NOISE
                && type_ == u16::from(LEGACY_TYPE_HIGH)
                && version == 1
                && length >= NOISE_HIGH_V1_MIN_LEN
            {
                let remote_addr = &t[pos + 11..pos + 27];
                let local_addr = &t[pos + 27..pos + 43];
                let remote_port = (u16::from(t[pos + 43]) << 8) | u16::from(t[pos + 44]);
                let local_port = (u16::from(t[pos + 45]) << 8) | u16::from(t[pos + 46]);
                let remote_ip = ip_of(remote_addr);
                let local_ip = ip_of(local_addr);
                if !remote_ip.is_empty() && !local_ip.is_empty() {
                    return Some((remote_ip, remote_port, local_ip, local_port));
                }
            }
            pos += length;
        }
        return None;
    }

    // Legacy format: walk the chain looking for a HIGH v0 entry (length 42).
    let mut pos = 0usize;
    while pos + 3 <= n {
        let type_ = t[pos];
        let wire_length = t[pos + 1] as usize;
        let total_length = wire_length + 2;
        if total_length < 5 || pos + total_length > n {
            break;
        }
        if type_ == LEGACY_TYPE_HIGH && total_length == 42 {
            let remote_addr = &t[pos + 6..pos + 22];
            let local_addr = &t[pos + 22..pos + 38];
            let remote_port = (u16::from(t[pos + 38]) << 8) | u16::from(t[pos + 39]);
            let local_port = (u16::from(t[pos + 40]) << 8) | u16::from(t[pos + 41]);
            let remote_ip = ip_of(remote_addr);
            let local_ip = ip_of(local_addr);
            if !remote_ip.is_empty() && !local_ip.is_empty() {
                return Some((remote_ip, remote_port, local_ip, local_port));
            }
        }
        pos += total_length;
    }
    None
}

/// Pull printable ASCII RST-cause strings out of LOW/MED trailer TLVs.
fn extract_rst_cause_from_trailer(trailer: &[u8]) -> Vec<String> {
    let parsed = parse_trailer(trailer);
    let Some(fmt) = parsed.fmt else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for tlv in &parsed.tlvs {
        if fmt == TrailerFmt::Legacy && tlv.type_ != LEGACY_TYPE_LOW && tlv.type_ != LEGACY_TYPE_MED
        {
            continue;
        }
        let data = &trailer[tlv.offset..(tlv.offset + tlv.length).min(trailer.len())];
        for run in ascii_runs(data, 7) {
            let text = decode_ascii_replace(run);
            let text = text.trim();
            let up = text.to_uppercase();
            if (up.contains("RST") || up.contains("RESET") || up.contains("CAUSE"))
                && !out.iter().any(|e| e == text)
            {
                out.push(text.to_owned());
            }
        }
    }
    out
}

/// Walk *pcap* bytes and accumulate one [`Flow`] per unique 5-tuple.
///
/// Returns an `IndexMap` keyed as `(src_ip, src_port, dst_ip, dst_port,
/// proto)`, preserving first-seen insertion order.
pub fn extract_flows(data: &[u8]) -> Result<IndexMap<FlowKey, Flow>, BigipError> {
    let mut flows: IndexMap<FlowKey, Flow> = IndexMap::new();
    for (linktype, packet) in iter_pcap_packets(data)? {
        let Some((ip_off, is_v6)) = find_ip_offset(&packet, linktype) else {
            continue;
        };
        let Some(ip) = ip_facts(&packet, ip_off, is_v6) else {
            continue;
        };
        let Some((proto, l4_off, l4_len)) = ip.l4.filter(|l4| l4.0 != 0) else {
            continue;
        };
        let l4 = l4_facts(&packet, proto, l4_off, l4_len);
        let (sp, dp) = (l4.src_port, l4.dst_port);
        let key: FlowKey = (ip.src_ip.clone(), sp, ip.dst_ip.clone(), dp, proto);
        let flow = flows
            .entry(key)
            .or_insert_with(|| Flow::new(ip.src_ip, sp, ip.dst_ip, dp, proto));
        flow.packets += 1;
        flow.bytes_total += packet.len() as u64;

        // Compute trailer offset once; reused for peer-tuple and reset-cause.
        let trailer: &[u8] = if ip.ip_end > 0 && ip.ip_end < packet.len() {
            &packet[ip.ip_end..]
        } else {
            &[]
        };
        absorb_peer_tuple(flow, trailer);

        if proto == 6 {
            absorb_tcp_flags(flow, &l4, trailer);
        }

        if !l4.payload.is_empty() {
            absorb_payload(flow, &l4.payload);
        }
    }
    Ok(flows)
}

/// Record the F5 peer-tuple from the packet trailer on first observation.
fn absorb_peer_tuple(flow: &mut Flow, trailer: &[u8]) {
    if !trailer.is_empty()
        && flow.peer_remote_ip.is_empty()
        && let Some((rr, rp, lr, lp)) = extract_peer_tuple_from_trailer(trailer)
    {
        flow.peer_remote_ip = rr;
        flow.peer_remote_port = rp;
        flow.peer_local_ip = lr;
        flow.peer_local_port = lp;
    }
}

/// Fold a TCP segment's flags (and any reset cause in the trailer) into `flow`.
fn absorb_tcp_flags(flow: &mut Flow, tcp: &L4Facts, trailer: &[u8]) {
    if tcp.syn {
        if tcp.ack {
            flow.tcp_synack = true;
        } else {
            flow.tcp_syn = true;
        }
    }
    if tcp.fin {
        flow.tcp_fin = true;
    }
    if tcp.rst {
        if !flow.tcp_rst {
            flow.tcp_rst_after_bytes = flow.bytes_total;
        }
        flow.tcp_rst = true;
        flow.tcp_rst_count += 1;
        if !trailer.is_empty() {
            for c in extract_rst_cause_from_trailer(trailer) {
                if !flow.f5_reset_causes.contains(&c) {
                    flow.f5_reset_causes.push(c);
                }
            }
        }
    }
}

/// Peek TLS `ClientHello` + HTTP request/response details out of L4 payload
/// bytes.
fn absorb_payload(flow: &mut Flow, payload: &[u8]) {
    let (is_ch, ver, sni) = peek_tls_clienthello(payload);
    if is_ch {
        flow.tls_clienthello = true;
        if !ver.is_empty() && flow.tls_version.is_empty() {
            flow.tls_version = ver;
        }
        if !sni.is_empty() && flow.tls_sni.is_empty() {
            flow.tls_sni = sni;
        }
    }
    if let Some(http) = peek_http(payload) {
        if http.is_response {
            absorb_http_response(flow, http);
        } else if !http.method.is_empty() {
            absorb_http_request(flow, http);
        }
    }
}

/// Fold an HTTP response into `flow` (first-seen wins per field).
fn absorb_http_response(flow: &mut Flow, http: HttpPeek) {
    flow.http_response_seen = true;
    set_if_empty(&mut flow.http_response_code, http.status);
    set_if_empty(&mut flow.http_response_phrase, http.phrase);
    if flow.http_response_headers.is_empty() {
        flow.http_response_headers = imap_to_vec(&http.headers);
    }
    set_if_empty(
        &mut flow.http_response_content_type,
        http.headers
            .get("content-type")
            .cloned()
            .unwrap_or_default(),
    );
    set_if_empty(
        &mut flow.http_response_content_length,
        http.headers
            .get("content-length")
            .cloned()
            .unwrap_or_default(),
    );
}

/// Fold an HTTP request into `flow` (first-seen wins per field).
fn absorb_http_request(flow: &mut Flow, http: HttpPeek) {
    flow.http_request_seen = true;
    set_if_empty(&mut flow.http_method, http.method);
    set_if_empty(&mut flow.http_uri, http.uri);
    set_if_empty(&mut flow.http_path, http.path);
    set_if_empty(&mut flow.http_query, http.query);
    set_if_empty(&mut flow.http_host, http.host);
    set_if_empty(&mut flow.http_request_version, http.version);
    if flow.http_request_headers.is_empty() {
        flow.http_request_headers = imap_to_vec(&http.headers);
    }
    set_if_empty(
        &mut flow.http_user_agent,
        http.headers.get("user-agent").cloned().unwrap_or_default(),
    );
    set_if_empty(
        &mut flow.http_cookie,
        http.headers.get("cookie").cloned().unwrap_or_default(),
    );
    set_if_empty(
        &mut flow.http_referer,
        http.headers.get("referer").cloned().unwrap_or_default(),
    );
    set_if_empty(
        &mut flow.http_request_content_type,
        http.headers
            .get("content-type")
            .cloned()
            .unwrap_or_default(),
    );
    set_if_empty(
        &mut flow.http_request_content_length,
        http.headers
            .get("content-length")
            .cloned()
            .unwrap_or_default(),
    );
}

fn set_if_empty(slot: &mut String, value: String) {
    if slot.is_empty() {
        *slot = value;
    }
}

fn imap_to_vec(m: &IndexMap<String, String>) -> Vec<(String, String)> {
    m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

// Byte-string helpers.

/// Decode as ASCII, non-ASCII bytes become U+FFFD.
fn decode_ascii_replace(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if b < 0x80 { b as char } else { '\u{FFFD}' })
        .collect()
}

/// Decode as UTF-8 with lossy replacement.
fn decode_utf8_replace(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Find ASCII runs (`[\x20-\x7e]`) of at least `min_len` bytes.
fn ascii_runs(data: &[u8], min_len: usize) -> Vec<&[u8]> {
    let mut runs: Vec<&[u8]> = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            start.get_or_insert(i);
        } else if let Some(s) = start.take()
            && i - s >= min_len
        {
            runs.push(&data[s..i]);
        }
    }
    if let Some(s) = start
        && data.len() - s >= min_len
    {
        runs.push(&data[s..]);
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TLS record that carries a `ClientHello` with `extensions`.
    fn client_hello(extensions: &[u8]) -> Vec<u8> {
        let mut hello = vec![3u8, 3];
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(0); // session id
        hello.extend_from_slice(&[0, 2, 0x13, 0x01]); // one cipher suite
        hello.extend_from_slice(&[1, 0]); // null compression
        hello.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        hello.extend_from_slice(extensions);
        let mut handshake = vec![1u8];
        handshake.extend_from_slice(&u32::try_from(hello.len()).unwrap().to_be_bytes()[1..]);
        handshake.extend_from_slice(&hello);
        let mut record = vec![22u8, 3, 1];
        record.extend_from_slice(&u16::try_from(handshake.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    /// One `server_name` extension with a host name.
    fn sni_extension(name: &[u8]) -> Vec<u8> {
        let n = u16::try_from(name.len()).unwrap();
        let mut ext = vec![0u8, 0];
        ext.extend_from_slice(&(n + 5).to_be_bytes());
        ext.extend_from_slice(&(n + 3).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&n.to_be_bytes());
        ext.extend_from_slice(name);
        ext
    }

    /// Ethernet / IPv4 / TCP frame with `payload`.
    fn ipv4_tcp(payload: &[u8]) -> Vec<u8> {
        let mut tcp = vec![
            0x30, 0x39, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0x72, 0x10,
        ];
        tcp.extend_from_slice(&[0, 0, 0, 0]);
        tcp.extend_from_slice(payload);
        let total = u16::try_from(20 + tcp.len()).unwrap();
        let mut frame = vec![2u8, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        frame.extend_from_slice(&[0x45, 0]);
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        frame.extend_from_slice(&tcp);
        frame
    }

    /// A little-endian libpcap file with Ethernet `records`.
    fn libpcap(records: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for v in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for r in records {
            let len = u32::try_from(r.len()).unwrap();
            for v in [0u32, 0, len, len] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(r);
        }
        out
    }

    #[test]
    fn tls_clienthello_gives_version_and_sni() {
        let mut exts = vec![0u8, 0x0a, 0, 4, 0, 2, 0, 0x17];
        exts.extend_from_slice(&sni_extension(b"www.example.com"));
        let got = peek_tls_clienthello(&client_hello(&exts));
        assert_eq!(
            got,
            (true, "TLS1.2".to_owned(), "www.example.com".to_owned())
        );
    }

    /// A `ClientHello` cut short by the segment keeps the SNI of the
    /// complete extensions before the cut.
    #[test]
    fn tls_clienthello_cut_after_sni_keeps_sni() {
        let mut exts = sni_extension(b"a.test");
        exts.extend_from_slice(&[0, 21, 0, 100]);
        exts.extend_from_slice(&[0u8; 100]);
        let record = client_hello(&exts);
        let got = peek_tls_clienthello(&record[..record.len() - 50]);
        assert_eq!(got, (true, "TLS1.2".to_owned(), "a.test".to_owned()));
    }

    #[test]
    fn tls_clienthello_cut_before_extensions_has_no_sni() {
        let record = client_hello(&sni_extension(b"a.test"));
        let got = peek_tls_clienthello(&record[..45]);
        assert_eq!(got, (true, "TLS1.2".to_owned(), String::new()));
        let mut data = record.clone();
        data[0] = 23; // application data
        assert!(!peek_tls_clienthello(&data).0);
    }

    #[test]
    fn http_request_fields() {
        let payload = b"GET /a/b?x=1 HTTP/1.1\r\nHost: h.example\r\nX-Dup: one\r\n\
                        User-Agent: t\r\nx-dup: two\r\n\r\nbody: no";
        let got = peek_http(payload).unwrap();
        assert!(!got.is_response);
        assert_eq!(got.method, "GET");
        assert_eq!(got.uri, "/a/b?x=1");
        assert_eq!((got.path.as_str(), got.query.as_str()), ("/a/b", "x=1"));
        assert_eq!(got.version, "HTTP/1.1");
        assert_eq!(got.host, "h.example");
        let headers: Vec<(&str, &str)> = got
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            headers,
            [("host", "h.example"), ("x-dup", "two"), ("user-agent", "t")]
        );
    }

    /// A head cut short by the segment keeps its complete lines. The cut
    /// line is dropped (the hand decoder kept a cut line with a colon).
    #[test]
    fn http_head_cut_short_keeps_complete_lines() {
        let got = peek_http(b"GET / HTTP/1.1\r\nHost: h\r\nCookie: ab").unwrap();
        assert_eq!(got.host, "h");
        assert_eq!(got.headers.len(), 1);
    }

    #[test]
    fn http_response_fields() {
        let got = peek_http(b"HTTP/1.0 404 Not Found\r\nContent-Type: text/plain\r\n\r\n").unwrap();
        assert!(got.is_response);
        assert_eq!(got.version, "HTTP/1.0");
        assert_eq!(
            (got.status.as_str(), got.phrase.as_str()),
            ("404", "Not Found")
        );
        assert_eq!(got.headers["content-type"], "text/plain");
        assert!(peek_http(b"TRACE / HTTP/1.1\r\n\r\n").is_none());
    }

    /// A TCP / UDP header cut short by the capture keeps its ports when four
    /// bytes are present; the flags stay zero. Fewer bytes give zeros.
    #[test]
    fn l4_header_cut_short_keeps_ports() {
        let frame = ipv4_tcp(b"");
        let got = l4_facts(&frame[..14 + 20 + 10], 6, 34, 20);
        assert_eq!((got.src_port, got.dst_port, got.syn), (12345, 80, false));
        assert_eq!(got.payload, Vec::<u8>::new());
        let got = l4_facts(&frame[..14 + 20 + 6], 17, 34, 8);
        assert_eq!((got.src_port, got.dst_port), (12345, 80));
        let got = l4_facts(&frame[..14 + 20 + 3], 6, 34, 20);
        assert_eq!((got.src_port, got.dst_port), (0, 0));
        let got = l4_facts(&frame, 6, 34, 20);
        assert_eq!((got.src_port, got.dst_port, got.ack), (12345, 80, true));
    }

    /// An IPv4 ethertype over a header whose version is not 4 is skipped
    /// (the hand decoder took it as IPv4).
    #[test]
    fn ipv4_bad_version_is_skipped() {
        let mut frame = ipv4_tcp(b"");
        assert!(ip_facts(&frame, 14, false).is_some());
        frame[14] = 0x55;
        assert!(ip_facts(&frame, 14, false).is_none());
    }

    #[test]
    fn extract_flows_reads_libpcap() {
        let first = ipv4_tcp(b"GET / HTTP/1.1\r\nHost: h.example\r\n\r\n");
        let mut data = libpcap(&[&first, &first]);
        data.truncate(data.len() - 5); // the last record is cut short
        let flows = extract_flows(&data).unwrap();
        assert_eq!(flows.len(), 1);
        let flow = &flows[0];
        assert_eq!((flow.src_port, flow.dst_port, flow.packets), (12345, 80, 1));
        assert_eq!(flow.http_host, "h.example");

        data[0] = 0; // bad magic: no packets
        assert!(extract_flows(&data).unwrap().is_empty());
    }
}

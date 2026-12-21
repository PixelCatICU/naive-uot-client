//! Zero-dependency RFC 1035 DNS wire parser & response builder.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// Parse the DNS header and first question from a raw UDP DNS query payload.
pub fn parse_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // QR bit (0x8000) must be 0 for a query
    if (flags & 0x8000) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let (name, pos) = read_name(pkt, 12, 0)?;
    if pos.checked_add(4)? > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    Some(DnsQuestion {
        id,
        flags,
        name: name.to_ascii_lowercase(),
        qtype,
        qclass,
        question_end: pos + 4,
    })
}

/// Extract all A and AAAA answer IPs from a raw DNS response payload.
pub fn extract_answer_ips(pkt: &[u8]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if pkt.len() < 12 {
        return ips;
    }
    // Must be a NOERROR response (QR=1, RCODE=0)
    if (pkt[2] & 0x80) == 0 || (pkt[3] & 0x0f) != 0 {
        return ips;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some((_, next)) = read_name(pkt, pos, 0) else {
            return ips;
        };
        let Some(after_q) = next.checked_add(4) else {
            return ips;
        };
        pos = after_q;
        if pos > pkt.len() {
            return ips;
        }
    }
    for _ in 0..ancount {
        let Some((_, next)) = read_name(pkt, pos, 0) else {
            break;
        };
        pos = next;
        let Some(rr_hdr_end) = pos.checked_add(10) else {
            break;
        };
        if rr_hdr_end > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos = rr_hdr_end;
        let Some(rdata_end) = pos.checked_add(rdlen) else {
            break;
        };
        if rdata_end > pkt.len() {
            break;
        }
        if rclass == QCLASS_IN {
            if rtype == QTYPE_A && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                )));
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&pkt[pos..pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(b)));
            }
        }
        pos = rdata_end;
    }
    ips
}

/// Build an NXDOMAIN response for a parsed DNS query.
pub fn build_nxdomain(req: &[u8], q: &DnsQuestion) -> Vec<u8> {
    build_empty_response(req, q, 3) // RCODE = 3 (NXDOMAIN)
}

/// Build an empty NOERROR response (used for AAAA filtering).
pub fn build_empty_noerror(req: &[u8], q: &DnsQuestion) -> Vec<u8> {
    build_empty_response(req, q, 0) // RCODE = 0 (NOERROR)
}

fn build_empty_response(req: &[u8], q: &DnsQuestion, rcode: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.question_end);
    let rd = q.flags & 0x0100;
    let resp_flags: u16 = 0x8000 | rd | 0x0080 | (rcode & 0x000f); // QR=1, RA=1
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    out.extend_from_slice(&req[12..q.question_end]);
    out
}

/// Build a synthetic A or AAAA response (used for FakeIP replies).
pub fn build_ip_response(req: &[u8], q: &DnsQuestion, ip: IpAddr, ttl: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.question_end + 32);
    let rd = q.flags & 0x0100;
    let resp_flags: u16 = 0x8000 | rd | 0x0080; // QR=1, RA=1, NOERROR
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    out.extend_from_slice(&req[12..q.question_end]);

    // Answer RR pointing to QNAME at offset 12 (0xC00C)
    out.extend_from_slice(&[0xc0, 0x0c]);
    match ip {
        IpAddr::V4(v4) => {
            out.extend_from_slice(&QTYPE_A.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&v6.octets());
        }
    }
    out
}

/// Build a simple standard recursive A or AAAA query packet for internal remote resolution.
pub fn build_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.trim_end_matches('.').split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            continue;
        }
        out.push(lb.len() as u8);
        out.extend_from_slice(lb);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out
}

fn read_name(pkt: &[u8], start: usize, depth: u8) -> Option<(String, usize)> {
    const MAX_JUMPS: u8 = 16;
    const MAX_NAME_LEN: usize = 255;

    if depth > MAX_JUMPS || start >= pkt.len() {
        return None;
    }
    let mut labels = Vec::new();
    let mut total_len = 0usize;
    let mut pos = start;
    let mut end_pos = None;

    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        let tag = len & 0xc0;
        if tag == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (pkt[pos + 1] as usize);
            // RFC 1035 §4.1.4: compression pointer must not target header, self, or out-of-bounds
            if ptr < 12 || ptr >= pkt.len() || ptr == pos {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let (suffix, _) = read_name(pkt, ptr, depth + 1)?;
            if !suffix.is_empty() {
                total_len = total_len.checked_add(suffix.len() + 1)?;
                if total_len > MAX_NAME_LEN {
                    return None;
                }
                labels.push(suffix);
            }
            break;
        }
        // Reserved RFC 1035 label type bits (0x40 / 0x80) are invalid in standard names
        if tag != 0 {
            return None;
        }
        pos += 1;
        let l = len as usize;
        let label_end = pos.checked_add(l)?;
        if label_end > pkt.len() {
            return None;
        }
        total_len = total_len.checked_add(l + 1)?;
        if total_len > MAX_NAME_LEN {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos..label_end]).into_owned());
        pos = label_end;
    }

    // Must terminate via 0x00 root label or valid compression pointer
    let end = end_pos?;
    Some((labels.join("."), end))
}

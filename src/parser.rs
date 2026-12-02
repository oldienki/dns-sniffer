use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime};

use crate::error::ParseError;
use crate::{Direction, DnsResponse, ResolvedRecord};

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88a8;
const IP_PROTOCOL_UDP: u8 = 17;
const DNS_PORT: u16 = 53;
const RECORD_TYPE_A: u16 = 1;
const RECORD_TYPE_AAAA: u16 = 28;
const MAX_COMPRESSION_JUMPS: usize = 16;
const MAX_DNS_NAME_WIRE_BYTES: usize = 255;

pub fn parse_frame(frame: &[u8], direction: Direction) -> Result<Option<DnsResponse>, ParseError> {
    if frame.len() < 14 {
        return Err(truncated("Ethernet header", 14, frame.len()));
    }

    let destination_mac: [u8; 6] = frame[0..6].try_into().expect("slice length checked");
    let source_mac: [u8; 6] = frame[6..12].try_into().expect("slice length checked");
    let mut ethertype_offset = 12usize;
    let mut vlan_tags = 0usize;
    let ethertype = loop {
        let ethertype_end = ethertype_offset + 2;
        if frame.len() < ethertype_end {
            return Err(truncated("EtherType", ethertype_end, frame.len()));
        }
        let ethertype = u16::from_be_bytes([frame[ethertype_offset], frame[ethertype_offset + 1]]);
        if ethertype != ETHERTYPE_VLAN && ethertype != ETHERTYPE_QINQ {
            break ethertype;
        }
        vlan_tags += 1;
        if vlan_tags > 2 {
            return Err(ParseError::InvalidVlanDepth);
        }
        ethertype_offset += 4;
    };
    let network_offset = ethertype_offset + 2;

    match ethertype {
        ETHERTYPE_IPV4 => parse_ipv4(
            frame,
            network_offset,
            direction,
            source_mac,
            destination_mac,
        ),
        ETHERTYPE_IPV6 => parse_ipv6(
            frame,
            network_offset,
            direction,
            source_mac,
            destination_mac,
        ),
        _ => Ok(None),
    }
}

fn parse_ipv4(
    frame: &[u8],
    offset: usize,
    direction: Direction,
    source_mac: [u8; 6],
    destination_mac: [u8; 6],
) -> Result<Option<DnsResponse>, ParseError> {
    require(frame, offset, 20, "IPv4 header")?;
    let first = frame[offset];
    let version = first >> 4;
    let header_length = usize::from(first & 0x0f) * 4;
    if version != 4 || header_length < 20 {
        return Err(ParseError::InvalidIpv4Header);
    }
    require(frame, offset, header_length, "IPv4 options")?;

    let total_length = usize::from(read_u16(frame, offset + 2, "IPv4 total length")?);
    if total_length < header_length {
        return Err(ParseError::InvalidIpv4Length {
            total_length,
            header_length,
        });
    }
    require(frame, offset, total_length, "IPv4 packet")?;

    if frame[offset + 9] != IP_PROTOCOL_UDP {
        return Ok(None);
    }
    let fragment_field = read_u16(frame, offset + 6, "IPv4 fragment field")?;
    if fragment_field & 0x1fff != 0 {
        return Ok(None);
    }

    let source = Ipv4Addr::new(
        frame[offset + 12],
        frame[offset + 13],
        frame[offset + 14],
        frame[offset + 15],
    );
    let destination = Ipv4Addr::new(
        frame[offset + 16],
        frame[offset + 17],
        frame[offset + 18],
        frame[offset + 19],
    );
    let udp_offset = offset + header_length;
    let ip_payload_length = total_length - header_length;
    let Some((dns, client_ip)) = parse_udp(
        frame,
        udp_offset,
        ip_payload_length,
        direction,
        IpAddr::V4(source),
        IpAddr::V4(destination),
    )?
    else {
        return Ok(None);
    };

    parse_dns(
        dns,
        client_ip,
        identity_mac(direction, source_mac, destination_mac),
    )
}

fn parse_ipv6(
    frame: &[u8],
    offset: usize,
    direction: Direction,
    source_mac: [u8; 6],
    destination_mac: [u8; 6],
) -> Result<Option<DnsResponse>, ParseError> {
    require(frame, offset, 40, "IPv6 header")?;
    if frame[offset] >> 4 != 6 {
        return Ok(None);
    }
    let payload_length = usize::from(read_u16(frame, offset + 4, "IPv6 payload length")?);
    require(frame, offset + 40, payload_length, "IPv6 payload")?;
    if frame[offset + 6] != IP_PROTOCOL_UDP {
        return Ok(None);
    }

    let source = Ipv6Addr::from(
        <[u8; 16]>::try_from(&frame[offset + 8..offset + 24]).expect("slice length checked"),
    );
    let destination = Ipv6Addr::from(
        <[u8; 16]>::try_from(&frame[offset + 24..offset + 40]).expect("slice length checked"),
    );
    let Some((dns, client_ip)) = parse_udp(
        frame,
        offset + 40,
        payload_length,
        direction,
        IpAddr::V6(source),
        IpAddr::V6(destination),
    )?
    else {
        return Ok(None);
    };

    parse_dns(
        dns,
        client_ip,
        identity_mac(direction, source_mac, destination_mac),
    )
}

fn parse_udp(
    frame: &[u8],
    offset: usize,
    available: usize,
    direction: Direction,
    source_ip: IpAddr,
    destination_ip: IpAddr,
) -> Result<Option<(&[u8], IpAddr)>, ParseError> {
    if available < 8 {
        return Err(ParseError::InvalidUdpLength {
            udp_length: available,
            available,
        });
    }
    require(frame, offset, 8, "UDP header")?;
    let source_port = read_u16(frame, offset, "UDP source port")?;
    if source_port != DNS_PORT {
        return Ok(None);
    }
    let udp_length = usize::from(read_u16(frame, offset + 4, "UDP length")?);
    if udp_length < 8 || udp_length > available {
        return Err(ParseError::InvalidUdpLength {
            udp_length,
            available,
        });
    }
    require(frame, offset, udp_length, "UDP datagram")?;

    let client_ip = match direction {
        Direction::Ingress => source_ip,
        Direction::Egress | Direction::Both => destination_ip,
    };
    Ok(Some((&frame[offset + 8..offset + udp_length], client_ip)))
}

fn parse_dns(
    dns: &[u8],
    client_ip: IpAddr,
    client_mac: [u8; 6],
) -> Result<Option<DnsResponse>, ParseError> {
    require(dns, 0, 12, "DNS header")?;
    let flags = read_u16(dns, 2, "DNS flags")?;
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return Ok(None);
    }
    let question_count = usize::from(read_u16(dns, 4, "DNS question count")?);
    let answer_count = usize::from(read_u16(dns, 6, "DNS answer count")?);
    if question_count == 0 || answer_count == 0 {
        return Ok(None);
    }

    let mut offset = 12usize;
    let mut question_name = None;
    for question_index in 0..question_count {
        let (name, next) = read_dns_name(dns, offset)?;
        if question_index == 0 {
            question_name = Some(name);
        }
        offset = next;
        require(dns, offset, 4, "DNS question fixed fields")?;
        offset += 4;
    }
    let Some(domain) = question_name else {
        return Ok(None);
    };

    let mut records = Vec::new();
    for _ in 0..answer_count {
        let (_, next) = read_dns_name(dns, offset)?;
        offset = next;
        require(dns, offset, 10, "DNS resource record fixed fields")?;
        let record_type = read_u16(dns, offset, "DNS record type")?;
        let ttl = u32::from_be_bytes([
            dns[offset + 4],
            dns[offset + 5],
            dns[offset + 6],
            dns[offset + 7],
        ]);
        let data_length = usize::from(read_u16(dns, offset + 8, "DNS record data length")?);
        offset += 10;
        require(dns, offset, data_length, "DNS record data")?;

        match record_type {
            RECORD_TYPE_A => {
                if data_length != 4 {
                    return Err(ParseError::InvalidRecordLength {
                        record_type,
                        actual: data_length,
                    });
                }
                records.push(ResolvedRecord {
                    ip: IpAddr::V4(Ipv4Addr::new(
                        dns[offset],
                        dns[offset + 1],
                        dns[offset + 2],
                        dns[offset + 3],
                    )),
                    ttl: Duration::from_secs(u64::from(ttl)),
                });
            }
            RECORD_TYPE_AAAA => {
                if data_length != 16 {
                    return Err(ParseError::InvalidRecordLength {
                        record_type,
                        actual: data_length,
                    });
                }
                let bytes: [u8; 16] = dns[offset..offset + 16]
                    .try_into()
                    .expect("slice length checked");
                records.push(ResolvedRecord {
                    ip: IpAddr::V6(Ipv6Addr::from(bytes)),
                    ttl: Duration::from_secs(u64::from(ttl)),
                });
            }
            _ => {}
        }
        offset += data_length;
    }

    if records.is_empty() {
        return Ok(None);
    }
    Ok(Some(DnsResponse {
        domain,
        records,
        client_ip,
        client_mac,
        timestamp: SystemTime::now(),
    }))
}

fn read_dns_name(dns: &[u8], start: usize) -> Result<(String, usize), ParseError> {
    let mut position = start;
    let mut next_position = None;
    let mut jumps = 0usize;
    let mut labels = Vec::new();
    let mut wire_length = 1usize;

    loop {
        if position >= dns.len() {
            return Err(truncated("DNS name", position + 1, dns.len()));
        }
        let length = dns[position];
        if length & 0xc0 == 0xc0 {
            if position + 1 >= dns.len() {
                return Err(truncated(
                    "DNS compression pointer",
                    position + 2,
                    dns.len(),
                ));
            }
            let pointer = (usize::from(length & 0x3f) << 8) | usize::from(dns[position + 1]);
            if pointer >= dns.len() {
                return Err(ParseError::DnsCompressionPointerOutOfBounds);
            }
            if next_position.is_none() {
                next_position = Some(position + 2);
            }
            jumps += 1;
            if jumps > MAX_COMPRESSION_JUMPS {
                return Err(ParseError::DnsCompressionLoop);
            }
            position = pointer;
            continue;
        }
        if length & 0xc0 != 0 {
            return Err(ParseError::InvalidDnsLabel);
        }
        if length == 0 {
            return Ok((labels.join("."), next_position.unwrap_or(position + 1)));
        }

        let label_length = usize::from(length);
        wire_length += label_length + 1;
        if wire_length > MAX_DNS_NAME_WIRE_BYTES {
            return Err(ParseError::DnsNameTooLong);
        }
        let label_start = position + 1;
        let label_end = label_start + label_length;
        if label_end > dns.len() {
            return Err(truncated("DNS label", label_end, dns.len()));
        }
        labels.push(String::from_utf8_lossy(&dns[label_start..label_end]).into_owned());
        position = label_end;
    }
}

fn identity_mac(direction: Direction, source: [u8; 6], destination: [u8; 6]) -> [u8; 6] {
    match direction {
        Direction::Ingress => source,
        Direction::Egress | Direction::Both => destination,
    }
}

fn read_u16(bytes: &[u8], offset: usize, context: &'static str) -> Result<u16, ParseError> {
    require(bytes, offset, 2, context)?;
    Ok(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]))
}

fn require(
    bytes: &[u8],
    offset: usize,
    length: usize,
    context: &'static str,
) -> Result<(), ParseError> {
    if offset > bytes.len() || bytes.len() - offset < length {
        return Err(truncated(context, offset + length, bytes.len()));
    }
    Ok(())
}

fn truncated(context: &'static str, needed: usize, remaining: usize) -> ParseError {
    ParseError::Truncated {
        context,
        needed,
        remaining,
    }
}

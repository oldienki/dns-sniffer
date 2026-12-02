use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use dns_sniffer::parser::parse_frame;
use dns_sniffer::{Direction, ParseError};

const CLIENT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 2];
const SERVER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];

fn labels(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn dns_response(answers: &[u8], answer_count: u16) -> Vec<u8> {
    let mut dns = Vec::new();
    dns.extend_from_slice(&0x1234u16.to_be_bytes());
    dns.extend_from_slice(&0x8180u16.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&answer_count.to_be_bytes());
    dns.extend_from_slice(&[0, 0, 0, 0]);
    dns.extend_from_slice(&labels("app.example.test"));
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(answers);
    dns
}

fn answer(record_type: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc0, 0x0c];
    out.extend_from_slice(&record_type.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn ethernet(payload: Vec<u8>, ethertype: u16) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&CLIENT_MAC);
    frame.extend_from_slice(&SERVER_MAC);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn ipv4_frame(dns: Vec<u8>, protocol: u8, source_port: u16) -> Vec<u8> {
    let udp_len = 8 + dns.len() as u16;
    let total_len = 20 + udp_len;
    let mut ip = vec![0x45, 0, 0, 0];
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0, 0, 64, protocol, 0, 0]);
    ip.extend_from_slice(&[203, 0, 113, 1]);
    ip.extend_from_slice(&[192, 0, 2, 10]);
    ip.extend_from_slice(&source_port.to_be_bytes());
    ip.extend_from_slice(&12345u16.to_be_bytes());
    ip.extend_from_slice(&udp_len.to_be_bytes());
    ip.extend_from_slice(&[0, 0]);
    ip.extend_from_slice(&dns);
    ethernet(ip, 0x0800)
}

fn ipv6_frame(dns: Vec<u8>, next_header: u8, source_port: u16) -> Vec<u8> {
    let udp_len = 8 + dns.len() as u16;
    let mut ip = vec![0x60, 0, 0, 0];
    ip.extend_from_slice(&udp_len.to_be_bytes());
    ip.push(next_header);
    ip.push(64);
    ip.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
    ip.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    ip.extend_from_slice(&source_port.to_be_bytes());
    ip.extend_from_slice(&12345u16.to_be_bytes());
    ip.extend_from_slice(&udp_len.to_be_bytes());
    ip.extend_from_slice(&[0, 0]);
    ip.extend_from_slice(&dns);
    ethernet(ip, 0x86dd)
}

fn valid_dns() -> Vec<u8> {
    dns_response(&answer(1, 60, &[192, 0, 2, 20]), 1)
}

#[test]
fn parses_ipv4_response_with_multiple_address_records() {
    let mut answers = answer(1, 60, &[192, 0, 2, 20]);
    answers.extend_from_slice(&answer(
        28,
        120,
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20],
    ));
    let response = parse_frame(
        ipv4_frame(dns_response(&answers, 2), 17, 53).as_slice(),
        Direction::Egress,
    )
    .unwrap()
    .unwrap();

    assert_eq!(response.domain, "app.example.test");
    assert_eq!(response.records.len(), 2);
    assert_eq!(
        response.records[0].ip,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))
    );
    assert_eq!(response.records[0].ttl, Duration::from_secs(60));
    assert_eq!(response.client_ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    assert_eq!(response.client_mac, CLIENT_MAC);
}

#[test]
fn parses_ipv6_response() {
    let response = parse_frame(
        ipv6_frame(valid_dns(), 17, 53).as_slice(),
        Direction::Egress,
    )
    .unwrap()
    .unwrap();

    assert_eq!(response.domain, "app.example.test");
    assert_eq!(response.records.len(), 1);
}

#[test]
fn parses_one_and_two_vlan_tags() {
    for tags in [1, 2] {
        let mut plain = ipv4_frame(valid_dns(), 17, 53);
        let payload = plain.split_off(14);
        let mut tagged = Vec::new();
        tagged.extend_from_slice(&CLIENT_MAC);
        tagged.extend_from_slice(&SERVER_MAC);
        tagged.extend_from_slice(&0x8100u16.to_be_bytes());
        tagged.extend_from_slice(&100u16.to_be_bytes());
        if tags == 2 {
            tagged.extend_from_slice(&0x8100u16.to_be_bytes());
            tagged.extend_from_slice(&200u16.to_be_bytes());
        }
        tagged.extend_from_slice(&0x0800u16.to_be_bytes());
        tagged.extend_from_slice(&payload);
        assert!(parse_frame(&tagged, Direction::Egress).unwrap().is_some());
    }
}

#[test]
fn maps_cname_terminal_answer_to_original_question() {
    let mut answers = vec![0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 30, 0, 18];
    answers.extend_from_slice(&labels("edge.cdn.example"));
    answers.extend_from_slice(&answer(1, 300, &[203, 0, 113, 55]));
    let response = parse_frame(
        ipv4_frame(dns_response(&answers, 2), 17, 53).as_slice(),
        Direction::Egress,
    )
    .unwrap()
    .unwrap();

    assert_eq!(response.domain, "app.example.test");
    assert_eq!(
        response.records[0].ip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))
    );
    assert_eq!(response.records[0].ttl, Duration::from_secs(300));
}

#[test]
fn valid_non_response_error_status_zero_answer_and_wrong_protocols_return_none() {
    let zero_answers = ipv4_frame(dns_response(&[], 0), 17, 53);
    assert!(matches!(
        parse_frame(&zero_answers, Direction::Egress),
        Ok(None)
    ));

    let mut nxdomain = valid_dns();
    nxdomain[3] = 0x83;
    assert!(matches!(
        parse_frame(&ipv4_frame(nxdomain, 17, 53), Direction::Egress),
        Ok(None)
    ));

    let mut query = valid_dns();
    query[2] = 0x01;
    assert!(matches!(
        parse_frame(&ipv4_frame(query, 17, 53), Direction::Egress),
        Ok(None)
    ));
    assert!(matches!(
        parse_frame(&ipv4_frame(valid_dns(), 6, 53), Direction::Egress),
        Ok(None)
    ));
    assert!(matches!(
        parse_frame(&ipv4_frame(valid_dns(), 17, 5353), Direction::Egress),
        Ok(None)
    ));
}

#[test]
fn ingress_uses_source_identity_and_both_uses_destination_identity() {
    let frame = ipv4_frame(valid_dns(), 17, 53);
    let ingress = parse_frame(&frame, Direction::Ingress).unwrap().unwrap();
    let both = parse_frame(&frame, Direction::Both).unwrap().unwrap();

    assert_eq!(ingress.client_mac, SERVER_MAC);
    assert_eq!(ingress.client_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
    assert_eq!(both.client_mac, CLIENT_MAC);
}

#[test]
fn rejects_truncated_invalid_and_adversarial_frames() {
    assert!(matches!(
        parse_frame(&[0; 5], Direction::Egress),
        Err(ParseError::Truncated { .. })
    ));

    let mut bad_ihl = ipv4_frame(valid_dns(), 17, 53);
    bad_ihl[14] = 0x44;
    assert!(matches!(
        parse_frame(&bad_ihl, Direction::Egress),
        Err(ParseError::InvalidIpv4Header)
    ));

    let mut bad_udp = ipv4_frame(valid_dns(), 17, 53);
    bad_udp[38..40].copy_from_slice(&4u16.to_be_bytes());
    assert!(matches!(
        parse_frame(&bad_udp, Direction::Egress),
        Err(ParseError::InvalidUdpLength { .. })
    ));

    let mut looped = valid_dns();
    looped[12] = 0xc0;
    looped[13] = 0x0c;
    assert!(matches!(
        parse_frame(&ipv4_frame(looped, 17, 53), Direction::Egress),
        Err(ParseError::DnsCompressionLoop)
    ));

    let mut bad_answer = valid_dns();
    let rdlen = bad_answer.len() - 6;
    bad_answer[rdlen..rdlen + 2].copy_from_slice(&100u16.to_be_bytes());
    assert!(matches!(
        parse_frame(&ipv4_frame(bad_answer, 17, 53), Direction::Egress),
        Err(ParseError::Truncated { .. })
    ));
}

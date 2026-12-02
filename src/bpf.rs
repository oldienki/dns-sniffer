use cbpf_assembly::{Ancillary, Assembler, Cond, Instruction, Program, Size, Src, Target};

use crate::{Direction, SnifferError};

const PACKET_OUTGOING: u32 = 4;
const ETHERTYPE_IPV4: u32 = 0x0800;
const ETHERTYPE_IPV6: u32 = 0x86dd;
const ETHERTYPE_VLAN: u32 = 0x8100;
const ETHERTYPE_QINQ: u32 = 0x88a8;
const IPPROTO_UDP: u32 = 17;
const DNS_PORT: u32 = 53;

pub fn build_dns_filter(direction: Direction, snaplen: u32) -> Result<Program, SnifferError> {
    let mut instructions = Vec::new();

    match direction {
        Direction::Egress => {
            instructions.push(Instruction::LdAncillary(Ancillary::PktType));
            instructions.push(jump_eq(
                PACKET_OUTGOING,
                Target::Label("direction_ok"),
                Target::Label("drop"),
            ));
            instructions.push(Instruction::Label("direction_ok"));
        }
        Direction::Ingress => {
            instructions.push(Instruction::LdAncillary(Ancillary::PktType));
            instructions.push(jump_eq(
                PACKET_OUTGOING,
                Target::Label("drop"),
                Target::Label("direction_ok"),
            ));
            instructions.push(Instruction::Label("direction_ok"));
        }
        Direction::Both => {}
    }

    instructions.extend(ethertype_dispatch(
        12,
        "ipv4_plain",
        "ipv6_plain",
        Some("vlan_one"),
    ));
    instructions.push(Instruction::Label("vlan_one"));
    instructions.extend(ethertype_dispatch(
        16,
        "ipv4_vlan_one",
        "ipv6_vlan_one",
        Some("vlan_two"),
    ));
    instructions.push(Instruction::Label("vlan_two"));
    instructions.extend(ethertype_dispatch(
        20,
        "ipv4_vlan_two",
        "ipv6_vlan_two",
        None,
    ));

    append_ipv4_check(&mut instructions, "ipv4_plain", 14);
    append_ipv6_check(&mut instructions, "ipv6_plain", 14);
    append_ipv4_check(&mut instructions, "ipv4_vlan_one", 18);
    append_ipv6_check(&mut instructions, "ipv6_vlan_one", 18);
    append_ipv4_check(&mut instructions, "ipv4_vlan_two", 22);
    append_ipv6_check(&mut instructions, "ipv6_vlan_two", 22);

    instructions.push(Instruction::Label("accept"));
    instructions.push(Instruction::RetK(snaplen));
    instructions.push(Instruction::Label("drop"));
    instructions.push(Instruction::RetK(0));

    Assembler::compile(&instructions)
        .map_err(|error| SnifferError::FilterAssembly(error.to_string()))
}

fn ethertype_dispatch(
    offset: u32,
    ipv4_label: &'static str,
    ipv6_label: &'static str,
    vlan_label: Option<&'static str>,
) -> Vec<Instruction<'static>> {
    let mut instructions = vec![
        Instruction::LdAbs {
            size: Size::Half,
            offset,
        },
        jump_eq(ETHERTYPE_IPV4, Target::Label(ipv4_label), Target::Next),
        jump_eq(ETHERTYPE_IPV6, Target::Label(ipv6_label), Target::Next),
    ];

    if let Some(vlan_label) = vlan_label {
        instructions.push(jump_eq(
            ETHERTYPE_VLAN,
            Target::Label(vlan_label),
            Target::Next,
        ));
        instructions.push(jump_eq(
            ETHERTYPE_QINQ,
            Target::Label(vlan_label),
            Target::Label("drop"),
        ));
    } else {
        instructions.push(Instruction::Ja("drop"));
    }

    instructions
}

fn append_ipv4_check(
    instructions: &mut Vec<Instruction<'static>>,
    label: &'static str,
    network_offset: u32,
) {
    instructions.extend([
        Instruction::Label(label),
        Instruction::LdAbs {
            size: Size::Byte,
            offset: network_offset + 9,
        },
        jump_eq(IPPROTO_UDP, Target::Next, Target::Label("drop")),
        Instruction::LdxMsh {
            offset: network_offset,
        },
        Instruction::LdInd {
            size: Size::Half,
            offset: network_offset,
        },
        jump_eq(DNS_PORT, Target::Label("accept"), Target::Label("drop")),
    ]);
}

fn append_ipv6_check(
    instructions: &mut Vec<Instruction<'static>>,
    label: &'static str,
    network_offset: u32,
) {
    instructions.extend([
        Instruction::Label(label),
        Instruction::LdAbs {
            size: Size::Byte,
            offset: network_offset + 6,
        },
        jump_eq(IPPROTO_UDP, Target::Next, Target::Label("drop")),
        Instruction::LdAbs {
            size: Size::Half,
            offset: network_offset + 40,
        },
        jump_eq(DNS_PORT, Target::Label("accept"), Target::Label("drop")),
    ]);
}

fn jump_eq(value: u32, jt: Target<'static>, jf: Target<'static>) -> Instruction<'static> {
    Instruction::Jmp {
        cond: Cond::Eq,
        src: Src::K(value),
        jt,
        jf,
    }
}

#[cfg(test)]
mod tests {
    use cbpf_assembly::{Assembler, Instruction, PacketMeta};

    use super::build_dns_filter;
    use crate::Direction;

    const PACKET_HOST: u32 = 0;
    const PACKET_OUTGOING: u32 = 4;
    const SNAPLEN: u32 = 1500;

    fn meta(pkt_type: u32) -> PacketMeta {
        PacketMeta {
            pkt_type,
            ..PacketMeta::default()
        }
    }

    fn ipv4_frame(vlans: usize, ihl_bytes: usize, protocol: u8, source_port: u16) -> Vec<u8> {
        let base = 14 + vlans * 4;
        let mut frame = vec![0; base + ihl_bytes + 8];
        write_ethertype(&mut frame, vlans, 0x0800);
        frame[base] = 0x40 | ((ihl_bytes / 4) as u8);
        frame[base + 9] = protocol;
        frame[base + ihl_bytes..base + ihl_bytes + 2].copy_from_slice(&source_port.to_be_bytes());
        frame
    }

    fn ipv6_frame(vlans: usize, next_header: u8, source_port: u16) -> Vec<u8> {
        let base = 14 + vlans * 4;
        let mut frame = vec![0; base + 48];
        write_ethertype(&mut frame, vlans, 0x86dd);
        frame[base] = 0x60;
        frame[base + 6] = next_header;
        frame[base + 40..base + 42].copy_from_slice(&source_port.to_be_bytes());
        frame
    }

    fn write_ethertype(frame: &mut [u8], vlans: usize, inner: u16) {
        if vlans == 0 {
            frame[12..14].copy_from_slice(&inner.to_be_bytes());
            return;
        }
        frame[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        if vlans == 2 {
            frame[16..18].copy_from_slice(&0x88a8u16.to_be_bytes());
        }
        let final_offset = 12 + vlans * 4;
        frame[final_offset..final_offset + 2].copy_from_slice(&inner.to_be_bytes());
    }

    #[test]
    fn every_direction_accepts_matching_ipv4_and_ipv6_responses() {
        for direction in [Direction::Egress, Direction::Ingress, Direction::Both] {
            let filter = build_dns_filter(direction, SNAPLEN).unwrap();
            let pkt_type = if direction == Direction::Egress {
                PACKET_OUTGOING
            } else {
                PACKET_HOST
            };

            for frame in [
                ipv4_frame(0, 20, 17, 53),
                ipv4_frame(1, 24, 17, 53),
                ipv4_frame(2, 60, 17, 53),
                ipv6_frame(0, 17, 53),
                ipv6_frame(1, 17, 53),
                ipv6_frame(2, 17, 53),
            ] {
                assert_eq!(
                    filter.execute(&frame, &meta(pkt_type)),
                    Ok(SNAPLEN),
                    "{direction:?} vlan/ip fixture"
                );
            }
        }
    }

    #[test]
    fn direction_rules_accept_and_reject_packet_types() {
        let frame = ipv4_frame(0, 20, 17, 53);
        let egress = build_dns_filter(Direction::Egress, SNAPLEN).unwrap();
        let ingress = build_dns_filter(Direction::Ingress, SNAPLEN).unwrap();
        let both = build_dns_filter(Direction::Both, SNAPLEN).unwrap();

        assert_eq!(egress.execute(&frame, &meta(PACKET_OUTGOING)), Ok(SNAPLEN));
        assert_eq!(egress.execute(&frame, &meta(PACKET_HOST)), Ok(0));
        assert_eq!(ingress.execute(&frame, &meta(PACKET_OUTGOING)), Ok(0));
        assert_eq!(ingress.execute(&frame, &meta(PACKET_HOST)), Ok(SNAPLEN));
        assert_eq!(both.execute(&frame, &meta(PACKET_OUTGOING)), Ok(SNAPLEN));
        assert_eq!(both.execute(&frame, &meta(PACKET_HOST)), Ok(SNAPLEN));
    }

    #[test]
    fn wrong_ethertype_protocol_port_and_truncation_drop() {
        let filter = build_dns_filter(Direction::Both, SNAPLEN).unwrap();
        let egress = meta(PACKET_OUTGOING);

        for mut frame in [
            ipv4_frame(0, 20, 6, 53),
            ipv4_frame(0, 20, 17, 5353),
            ipv6_frame(0, 6, 53),
            ipv6_frame(0, 17, 5353),
        ] {
            assert_eq!(filter.execute(&frame, &egress), Ok(0));
            frame.truncate(20);
            assert_eq!(filter.execute(&frame, &egress), Ok(0));
        }

        let mut arp = ipv4_frame(0, 20, 17, 53);
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert_eq!(filter.execute(&arp, &egress), Ok(0));
    }

    #[test]
    fn assembler_rejects_malformed_oversize_and_backward_jump_programs() {
        assert!(Assembler::compile(&[]).is_err());
        assert!(
            Assembler::compile(&[
                Instruction::Label("back"),
                Instruction::Ja("back"),
                Instruction::RetK(0),
            ])
            .is_err()
        );
        assert!(Assembler::compile(&[Instruction::St(16), Instruction::RetK(0)]).is_err());

        let mut oversized = vec![Instruction::LdImm(0); 4097];
        oversized.push(Instruction::RetK(0));
        assert!(Assembler::compile(&oversized).is_err());
    }
}

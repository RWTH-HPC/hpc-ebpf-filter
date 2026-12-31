use crate::bindings::PolicyRule;
use clap::ValueEnum;

/// Rules are enabled by default. Each CLI value disables one complete rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Rule {
    #[value(name = "iptables")]
    Iptables,
    #[value(name = "ipv6-addrform")]
    Ipv6Addrform,
    #[value(name = "tcp-ulp")]
    TcpUlp,
    #[value(name = "reuseport-bpf")]
    ReuseportBpf,
    #[value(name = "netlink-route")]
    NetlinkRoute,
    #[value(name = "netlink-filter-families")]
    NetlinkFilterFamilies,
    #[value(name = "packet-sockets")]
    PacketSockets,
    #[value(name = "socket-family-allowlist")]
    SocketFamilyAllowlist,
    #[value(name = "af-alg-authencesn")]
    AfAlgAuthencesn,
    #[value(name = "ptrace-dumpable")]
    PtraceDumpable,
    #[value(name = "drm-gem-change-handle")]
    DrmGemChangeHandle,
}

impl Rule {
    const fn bpf_rule(self) -> PolicyRule {
        match self {
            Self::Iptables => PolicyRule::RULE_IPTABLES,
            Self::Ipv6Addrform => PolicyRule::RULE_IPV6_ADDRFORM,
            Self::TcpUlp => PolicyRule::RULE_TCP_ULP,
            Self::ReuseportBpf => PolicyRule::RULE_REUSEPORT_BPF,
            Self::NetlinkRoute => PolicyRule::RULE_NETLINK_ROUTE,
            Self::NetlinkFilterFamilies => PolicyRule::RULE_NETLINK_FILTER_FAMILIES,
            Self::PacketSockets => PolicyRule::RULE_PACKET_SOCKETS,
            Self::SocketFamilyAllowlist => PolicyRule::RULE_SOCKET_FAMILY_ALLOWLIST,
            Self::AfAlgAuthencesn => PolicyRule::RULE_AF_ALG_AUTHENCESN,
            Self::PtraceDumpable => PolicyRule::RULE_PTRACE_DUMPABLE,
            Self::DrmGemChangeHandle => PolicyRule::RULE_DRM_GEM_CHANGE_HANDLE,
        }
    }

    pub const fn mask(self) -> u64 {
        1u64 << (self.bpf_rule() as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_bits_are_distinct() {
        let all_rules = [
            Rule::Iptables,
            Rule::Ipv6Addrform,
            Rule::TcpUlp,
            Rule::ReuseportBpf,
            Rule::NetlinkRoute,
            Rule::NetlinkFilterFamilies,
            Rule::PacketSockets,
            Rule::SocketFamilyAllowlist,
            Rule::AfAlgAuthencesn,
            Rule::PtraceDumpable,
            Rule::DrmGemChangeHandle,
        ];
        let mut mask = 0;
        for rule in all_rules {
            assert_eq!(mask & rule.mask(), 0);
            mask |= rule.mask();
        }
        assert_eq!(mask, (1u64 << (PolicyRule::RULE_COUNT as u8)) - 1);
    }
}

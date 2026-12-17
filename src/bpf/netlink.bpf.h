#pragma once

#include "external/kernel/netlink_defines.h"
#include "external/kernel/rtnetlink_defines.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <vmlinux.h>

static __always_inline bool is_readonly_rtnl_type(u16 message_type) {
    switch (message_type) {
    case RTM_GETLINK:
    case RTM_GETADDR:
    case RTM_GETROUTE:
    case RTM_GETNEIGH:
    case RTM_GETRULE:
    case RTM_GETQDISC:
    case RTM_GETTCLASS:
    case RTM_GETTFILTER:
    case RTM_GETACTION:
    case RTM_GETMULTICAST:
    case RTM_GETANYCAST:
    case RTM_GETNEIGHTBL:
    case RTM_GETADDRLABEL:
    case RTM_GETDCB:
    case RTM_GETNETCONF:
    case RTM_GETMDB:
    case RTM_GETNSID:
    case RTM_GETSTATS:
    case RTM_GETCHAIN:
    case RTM_GETNEXTHOP:
    case RTM_GETLINKPROP:
    case RTM_GETVLAN:
    case RTM_GETNEXTHOPBUCKET:
    case RTM_GETTUNNEL:
    case RTM_NEWPREFIX:
    case RTM_NEWNDUSEROPT:
    case RTM_NEWSTATS:
    case RTM_NEWCACHEREPORT:
        return true;
    default:
        return false;
    }
}

// basic operations for links & routes in network namespaces
static __always_inline bool is_allowed_modifying_rtnl_type(u16 message_type) {
    switch (message_type) {
    case RTM_NEWLINK:
    case RTM_DELLINK:
    case RTM_SETLINK:
    case RTM_NEWADDR:
    case RTM_DELADDR:
    case RTM_NEWROUTE:
    case RTM_DELROUTE:
        return true;
    default:
        return false;
    }
}

// clang-format off
/*
// drawn by Gemini 3.1 Pro, because I can't be assed to reverse engineer the netlink code myself
+----------------------------------------------------------------+
| struct nlmsghdr (Netlink Header)                               |
|   nlmsg_len = Total length of everything below inclusive       |
|   nlmsg_type = RTM_NEWLINK                                     |
+----------------------------------------------------------------+
| struct ifinfomsg (Interface Info Header)                       | <--- ifi_ptr points here
|   ifi_family, ifi_type, ifi_index, ifi_flags, etc.             |
+----------------------------------------------------------------+
| Padding (to 4-byte boundary)                                   |
+----------------------------------------------------------------+
| struct rtattr (Routing Attribute 1)                            | <--- rta pointer starts here
|   rta_len = Length of this header + attribute payload          |
|   rta_type = e.g., IFLA_MTU (4)                                |
+----------------------------------------------------------------+
| Attribute Payload 1 (e.g., 4 bytes for MTU size)               |
+----------------------------------------------------------------+
| Padding (to 4-byte boundary)                                   |
+----------------------------------------------------------------+
| struct rtattr (Routing Attribute 2)                            |
|   rta_len                                                      |
|   rta_type = IFLA_LINKINFO (18)                                |
+----------------------------------------------------------------+
| Attribute Payload 2 (Nested rtattr objects)                    | <--- nested pointer starts here
|                                                                |
|   +--------------------------------------------------------+   |
|   | struct nested rtattr i                                 |   |
|   |   rta_len                                              |   |
|   |   rta_type = IFLA_INFO_KIND (1)                        |   |
|   +--------------------------------------------------------+   |
|   | Nested Payload 1 (e.g., "veth\0")                      |   |
|   +--------------------------------------------------------+   |
|                                                                |
|   +--------------------------------------------------------+   |
|   | struct nested rtattr j                                 |   |
|   |   rta_len                                              |   |
|   |   rta_type = IFLA_INFO_DATA (2)                        |   |
|   +--------------------------------------------------------+   |
|   | Nested Payload 2 (More properties for veth...)         |   |
|   +--------------------------------------------------------+   |
+----------------------------------------------------------------+
*/
// clang-format on

// Read fields from the copied header, but compute payload pointers from the
// original attribute in the skb. The copy contains only the rtattr header.
// Keep attribute walks bounded for the BPF verifier. Excess attributes
// are rejected because a complete rtattr will remain unconsumed.
#define MAX_LINK_ATTRS 32
#define MAX_LINKINFO_ATTRS 8

static __always_inline bool
rtattr_info_kind_is_lo_or_veth(const struct rtattr *rta,
                               const struct rtattr *attribute) {
    // The caller has already checked the type and RTA_OK() length.
    const u32 copy_len = rta->rta_len - RTA_LENGTH(0);
    if (copy_len < 2) {
        return false;
    }
    char kind[5] = {0};
    const void *payload = RTA_DATA(attribute);
    // IFLA_INFO_KIND is NLA_STRING: iproute2 sends "veth" without a NUL.
    // The zero-filled tail also accepts NUL-terminated "veth" and "lo".
    const u32 read_len = copy_len < sizeof(kind) ? copy_len : sizeof(kind);
    if (bpf_probe_read_kernel(kind, read_len, payload) != 0) {
        return false;
    }

    const u32 lo_diff = ((u8)kind[0] ^ 'l') | ((u8)kind[1] ^ 'o') | (u8)kind[2];
    const u32 veth_diff = ((u8)kind[0] ^ 'v') | ((u8)kind[1] ^ 'e') |
                          ((u8)kind[2] ^ 't') | ((u8)kind[3] ^ 'h') |
                          (u8)kind[4];
    return lo_diff == 0 || veth_diff == 0;
}

static __always_inline bool
rtattr_linkinfo_is_lo_or_veth(const struct rtattr *rta,
                              const struct rtattr *attribute) {

    if ((rta->rta_type & NLA_TYPE_MASK) != IFLA_LINKINFO ||
        rta->rta_len < RTA_LENGTH(0)) {
        return false;
    }

    u16 nested_len = rta->rta_len - (u8)RTA_ALIGN(sizeof(struct rtattr));
    if (nested_len > 8192) {
        return false;
    }
    const struct rtattr *nested = RTA_DATA(attribute);
    const struct rtattr *kind_attribute = NULL;
    struct rtattr kind_header = {};

#pragma clang loop unroll(disable)
    for (int i = 0; i < MAX_LINKINFO_ATTRS; i++) {
        if (nested_len < sizeof(struct rtattr)) {
            break;
        }
        struct rtattr current_nested;
        if (bpf_probe_read_kernel(&current_nested, sizeof(current_nested),
                                  nested) != 0) {
            return false;
        }

        if (!RTA_OK(&current_nested, nested_len)) {
            return false;
        }

        if ((current_nested.rta_type & NLA_TYPE_MASK) == IFLA_INFO_KIND) {
            // The kernel keeps the last duplicate. Deny duplicates so no
            // later kind can override the one checked by this filter.
            if (kind_attribute != NULL) {
                return false;
            }
            kind_attribute = nested;
            kind_header = current_nested;
        }

        const u32 aligned_len = RTA_ALIGN(current_nested.rta_len);
        if (aligned_len >= nested_len) {
            nested_len = 0;
            break;
        }
        nested_len -= aligned_len;
        nested = (const struct rtattr *)((const char *)nested + aligned_len);
    }

    // Reaching the cap with another complete attribute is ambiguous: deny it.
    if (nested_len >= sizeof(struct rtattr) || kind_attribute == NULL) {
        return false;
    }
    return rtattr_info_kind_is_lo_or_veth(&kind_header, kind_attribute);
}

static __always_inline bool modifies_veth_or_lo(const struct nlmsghdr *nlh,
                                                const struct nlmsghdr *header) {
    // ifinfomsg is only used for these messages, so reject all others
    switch (header->nlmsg_type) {
    case RTM_NEWLINK:
    case RTM_DELLINK:
    case RTM_GETLINK:
    case RTM_SETLINK:
        break;
    default:
        return false;
    }
    const u32 message_len = header->nlmsg_len;
    const u32 attr_offset = NLMSG_SPACE(sizeof(struct ifinfomsg));
    // The skb can contain multiple netlink messages; never parse attributes
    // from a following message as part of this RTM_NEWLINK.
    if (message_len < attr_offset || message_len > 8192) {
        return false;
    }

    struct ifinfomsg ifi;
    void *ifi_ptr = NLMSG_DATA(nlh);

    if (bpf_probe_read_kernel(&ifi, sizeof(ifi), ifi_ptr) != 0) {
        return false;
    }

    u32 attrlen = message_len - attr_offset;

    const struct rtattr *rta = ifi_ptr + NLMSG_ALIGN(sizeof(struct ifinfomsg));

    // The kernel keeps the last duplicate. Deny duplicates so no later
    // linkinfo can override the one checked by this filter.
    const struct rtattr *linkinfo_attribute = NULL;
    struct rtattr linkinfo_header = {};

#pragma clang loop unroll(disable)
    for (int i = 0; i < MAX_LINK_ATTRS; i++) {
        if (attrlen < sizeof(struct rtattr)) {
            break;
        }
        struct rtattr current_rta;
        if (bpf_probe_read_kernel(&current_rta, sizeof(current_rta), rta) !=
            0) {
            return false;
        }

        if (!RTA_OK(&current_rta, attrlen)) {
            return false;
        }

        if ((current_rta.rta_type & NLA_TYPE_MASK) == IFLA_LINKINFO) {
            if (linkinfo_attribute != NULL) {
                return false;
            }
            linkinfo_attribute = rta;
            linkinfo_header = current_rta;
        }

        const u32 aligned_len = RTA_ALIGN(current_rta.rta_len);
        if (aligned_len >= attrlen) {
            attrlen = 0;
            break;
        }
        attrlen -= aligned_len;
        rta = (const struct rtattr *)((const char *)rta + aligned_len);
    }

    // Reaching the cap with another complete attribute is ambiguous: deny it.
    if (attrlen >= sizeof(struct rtattr) || linkinfo_attribute == NULL) {
        return false;
    }
    return rtattr_linkinfo_is_lo_or_veth(&linkinfo_header, linkinfo_attribute);
}

static __always_inline bool skb_has_forbidden_rtnl_msg(struct sk_buff *skb,
                                                       u16 *message_type) {
    struct nlmsghdr *nlh = (void *)skb->data;
    s64 remaining = skb->len;

    // skb size is soft-capped to 8 KiB
    // in practice, this means 512 iterations at max,
    // but there's no written guarantee
    if (remaining > 8192) {
        return true;
    }
    const u32 num_iters = (remaining / sizeof(struct nlmsghdr)) + 1;

    if (!nlh || remaining == 0) {
        return false;
    }

    bool forbidden = false;
    struct bpf_iter_num iter;
    bpf_iter_num_new(&iter, 0, (int)num_iters);

    while (bpf_iter_num_next(&iter)) {
        if (remaining < (s64)sizeof(struct nlmsghdr)) {
            break;
        }
        struct nlmsghdr current_nlh;

        if (bpf_probe_read_kernel(&current_nlh, sizeof(struct nlmsghdr), nlh) !=
            0) {
            forbidden = true;
            break;
        }

        // many userspace clients send a buffer with one message
        // and trailing bytes.
        // As such, !NLMSG_OK() is not an indicator for "malformed message"
        // Other kernel facilities similarly do
        // while(NLMSG_OK()) { NLMSG_NEXT() }
        // and ignore NLM_F_MULTI
        // See also CVE-2020-10751 and
        // https://github.com/torvalds/linux/commit/fb73974172ffaaf57a7c42f35424d9aece1a5af6
        if (!NLMSG_OK(&current_nlh, remaining)) {
            break;
        }

        // control messages (NLMSG_DONE etc.) do NOT terminate processing:
        // netlink_rcv_skb() skips them and continues with the next message,
        // so they must not terminate the check here either
        if (current_nlh.nlmsg_type < NLMSG_MIN_TYPE) {
            goto next;
        }

        if (!is_readonly_rtnl_type(current_nlh.nlmsg_type) &&
            !is_allowed_modifying_rtnl_type(current_nlh.nlmsg_type)) {
            *message_type = current_nlh.nlmsg_type;
            forbidden = true;
            break;
        }

        if (current_nlh.nlmsg_type == RTM_NEWLINK) {
            // only filter creation
            // subsequent modifying events generally lack the link type,
            // and only use the link index
            if (current_nlh.nlmsg_flags & NLM_F_CREATE) {
                if (!modifies_veth_or_lo(nlh, &current_nlh)) {
                    *message_type = current_nlh.nlmsg_type;
                    forbidden = true;
                    break;
                }
            }
        }

    next:;
        const u32 aligned_len = NLMSG_ALIGN(current_nlh.nlmsg_len);
        remaining -= aligned_len;
        nlh = (struct nlmsghdr *)((char *)nlh + aligned_len);

        // technically == 0 suffices, but I don't trust netlink to not underflow
        // here...
        if (remaining <= 0) {
            break;
        }
    }

    bpf_iter_num_destroy(&iter);

    return forbidden;
}

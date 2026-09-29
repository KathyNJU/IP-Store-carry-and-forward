/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _NET_SEG6_XS_H
#define _NET_SEG6_XS_H

#include <linux/ipv6.h>
#include <linux/seg6_xs.h>
#include <linux/skbuff.h>
#include <linux/types.h>

int seg6_xs_init(void);
void seg6_xs_exit(void);

/* Transfer ownership of an End.XS packet to the userspace store */
int seg6_xs_handoff(struct sk_buff *skb, const struct in6_addr *nh6,
		    u32 upstream_id, const struct in6_addr *upstream_sid,
		    u32 flags);

/* Handle one validated ICMPv6 custody confirmation */
bool seg6_xs_icmp_rcv(struct sk_buff *skb);

#endif

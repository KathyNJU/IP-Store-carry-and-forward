// SPDX-License-Identifier: GPL-2.0-or-later
/* IPSNetDemo SRv6-assisted store-carry-and-forward interface.
 *
 * End.XS packets are transferred to contactManager through Generic Netlink,
 * persisted there, and returned to the kernel when the configured contact may
 * be used. Custody confirmations are ordinary IPv6 ICMPv6 packets and do not
 * enter the End.XS storage path.
 */

#include <linux/etherdevice.h>
#include <linux/icmpv6.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/seg6.h>
#include <linux/seg6_xs.h>
#include <linux/skbuff.h>

#include <net/addrconf.h>
#include <net/genetlink.h>
#include <net/ip6_checksum.h>
#include <net/ip6_route.h>
#include <net/ipv6.h>
#include <net/seg6.h>
#include <net/seg6_xs.h>
#include <net/sock.h>
#include <net/xfrm.h>

static struct genl_family seg6_xs_genl_family;

static const struct nla_policy seg6_xs_policy[SEG6_XS_ATTR_MAX + 1] = {
	[SEG6_XS_ATTR_PACKET] = {
		.type = NLA_BINARY,
		.len = SEG6_XS_PACKET_MAX,
	},
	[SEG6_XS_ATTR_UPSTREAM_ID] = { .type = NLA_U32 },
	[SEG6_XS_ATTR_CUSTODY_ID] = { .type = NLA_U32 },
	[SEG6_XS_ATTR_IIF] = { .type = NLA_U32 },
	[SEG6_XS_ATTR_NH6] = {
		.type = NLA_BINARY,
		.len = sizeof(struct in6_addr),
	},
	[SEG6_XS_ATTR_FLAGS] = { .type = NLA_U32 },
	[SEG6_XS_ATTR_UPSTREAM_SID] = {
		.type = NLA_BINARY,
		.len = sizeof(struct in6_addr),
	},
	[SEG6_XS_ATTR_CONFIRM_SRC] = {
		.type = NLA_BINARY,
		.len = sizeof(struct in6_addr),
	},
	[SEG6_XS_ATTR_CONFIRM_DST] = {
		.type = NLA_BINARY,
		.len = sizeof(struct in6_addr),
	},
};

static int seg6_xs_cmd_register(struct sk_buff *skb, struct genl_info *info)
{
	struct seg6_pernet_data *sdata = seg6_pernet(genl_info_net(info));

	/* One contactManager instance is used in each IPSNetDemo node. */
	WRITE_ONCE(sdata->xs_portid, info->snd_portid);

	return 0;
}

static int seg6_xs_set_custody_id(struct sk_buff *skb, u32 custody_id)
{
	struct ipv6_sr_hdr *srh;
	unsigned int srhoff = 0;
	int srhlen;

	if (!custody_id)
		return -EINVAL;

	if (ipv6_find_hdr(skb, &srhoff, IPPROTO_ROUTING, NULL, NULL) < 0)
		return -EINVAL;

	if (!pskb_may_pull(skb, srhoff + sizeof(*srh)))
		return -EINVAL;

	srh = (struct ipv6_sr_hdr *)(skb->data + srhoff);
	srhlen = (srh->hdrlen + 1) << 3;

	if (!pskb_may_pull(skb, srhoff + srhlen))
		return -EINVAL;

	srh = (struct ipv6_sr_hdr *)(skb->data + srhoff);
	if (!seg6_validate_srh(srh, srhlen) || !srh->segments_left)
		return -EINVAL;

	/* The low 32 bits of the active next End.XS SID identify the local
	 * persistent copy held by the current custodian.
	 */
	srh->segments[srh->segments_left].s6_addr32[3] = htonl(custody_id);
	ipv6_hdr(skb)->daddr = srh->segments[srh->segments_left];
	skb->ip_summed = CHECKSUM_NONE;

	return 0;
}

static int seg6_xs_cmd_forward(struct sk_buff *skb, struct genl_info *info)
{
	struct net *net = genl_info_net(info);
	struct net_device *dev;
	struct sk_buff *nskb;
	struct ipv6hdr *hdr;
	struct in6_addr nh6;
	const void *packet;
	u32 custody_id = 0;
	u32 flags;
	u32 iif;
	int len;
	int err;

	if (!info->attrs[SEG6_XS_ATTR_PACKET] ||
	    !info->attrs[SEG6_XS_ATTR_IIF] ||
	    !info->attrs[SEG6_XS_ATTR_NH6] ||
	    !info->attrs[SEG6_XS_ATTR_FLAGS])
		return -EINVAL;

	if (nla_len(info->attrs[SEG6_XS_ATTR_NH6]) != sizeof(nh6))
		return -EINVAL;

	packet = nla_data(info->attrs[SEG6_XS_ATTR_PACKET]);
	len = nla_len(info->attrs[SEG6_XS_ATTR_PACKET]);
	iif = nla_get_u32(info->attrs[SEG6_XS_ATTR_IIF]);
	flags = nla_get_u32(info->attrs[SEG6_XS_ATTR_FLAGS]);
	memcpy(&nh6, nla_data(info->attrs[SEG6_XS_ATTR_NH6]), sizeof(nh6));

	if (!iif || len < sizeof(struct ipv6hdr) ||
	    len > SEG6_XS_PACKET_MAX || flags & ~SEG6_XS_F_FINAL)
		return -EINVAL;

	if (info->attrs[SEG6_XS_ATTR_CUSTODY_ID])
		custody_id = nla_get_u32(info->attrs[SEG6_XS_ATTR_CUSTODY_ID]);

	/* Intermediate SCF hops must provide the ID placed in the next SID */
	if (!(flags & SEG6_XS_F_FINAL) && !custody_id)
		return -EINVAL;

	/* A final-hop packet has no downstream custody hop */
	if ((flags & SEG6_XS_F_FINAL) && custody_id)
		return -EINVAL;

	/* Rebuild skb */
	dev = dev_get_by_index(net, iif);
	if (!dev)
		return -ENODEV;

	nskb = alloc_skb(LL_MAX_HEADER + len, GFP_KERNEL);
	if (!nskb) {
		dev_put(dev);
		return -ENOMEM;
	}

	skb_reserve(nskb, LL_MAX_HEADER);
	memcpy(skb_put(nskb, len), packet, len);

	skb_reset_network_header(nskb);
	skb_set_transport_header(nskb, sizeof(struct ipv6hdr));
	nskb->protocol = htons(ETH_P_IPV6);
	nskb->pkt_type = PACKET_HOST;
	nskb->ip_summed = CHECKSUM_NONE;
	nskb->dev = dev;
	nskb->skb_iif = iif;
	memset(IP6CB(nskb), 0, sizeof(*IP6CB(nskb)));

	hdr = ipv6_hdr(nskb);
	if (hdr->version != 6 ||
	    ntohs(hdr->payload_len) != len - sizeof(*hdr)) {
		err = -EINVAL;
		goto drop;
	}

	if (!(flags & SEG6_XS_F_FINAL)) {
		err = seg6_xs_set_custody_id(nskb, custody_id);
		if (err)
			goto drop;
	}

	/* Intermediate packets use the configured End.XS next hop. At the
	 * last SCF node, the SRH has already been removed and ordinary IPv6
	 * routing uses the restored destination address.
	 */
	if (flags & SEG6_XS_F_FINAL)
		err = seg6_lookup_nexthop(nskb, NULL, 0);
	else
		err = seg6_lookup_nexthop(nskb, &nh6, 0);
	if (err)
		goto drop;

	err = dst_input(nskb);
	dev_put(dev);

	return err;

drop:
	kfree_skb(nskb);
	dev_put(dev);
	return err;
}

static int seg6_xs_send_confirmation(struct net *net,
				     const struct in6_addr *saddr,
				     const struct in6_addr *daddr,
				     u32 custody_id)
{
	struct dst_entry *dst;
	struct sk_buff *skb;
	struct ipv6hdr *ip6h;
	struct icmp6hdr *icmp6h;
	struct flowi6 fl6;
	unsigned int hh_len;
	int err;

	if (!custody_id ||
	    !(ipv6_addr_type(saddr) & IPV6_ADDR_UNICAST) ||
	    !(ipv6_addr_type(daddr) & IPV6_ADDR_UNICAST))
		return -EINVAL;

	if (!ipv6_chk_addr(net, saddr, NULL, 0))
		return -EADDRNOTAVAIL;

	memset(&fl6, 0, sizeof(fl6));
	fl6.flowi6_proto = IPPROTO_ICMPV6;
	fl6.saddr = *saddr;
	fl6.daddr = *daddr;
	fl6.fl6_icmp_type = SEG6_XS_ICMP_CONFIRMATION;
	fl6.fl6_icmp_code = SEG6_XS_ICMP_CONFIRMATION_CODE;
	fl6.flowi6_uid = sock_net_uid(net, NULL);

	dst = ip6_route_output(net, NULL, &fl6);
	if (dst->error) {
		err = dst->error;
		dst_release(dst);
		return err;
	}

	dst = xfrm_lookup(net, dst, flowi6_to_flowi(&fl6), NULL, 0);
	if (IS_ERR(dst))
		return PTR_ERR(dst);

	hh_len = LL_RESERVED_SPACE(dst->dev);
	skb = alloc_skb(hh_len + dst->header_len + sizeof(*ip6h) +
			 sizeof(*icmp6h) + dst->trailer_len, GFP_KERNEL);
	if (!skb) {
		dst_release(dst);
		return -ENOMEM;
	}

	skb_dst_set(skb, dst);
	skb_reserve(skb, hh_len + dst->header_len);
	skb_reset_network_header(skb);

	ip6h = skb_put(skb, sizeof(*ip6h));
	ip6_flow_hdr(ip6h, 0, 0);
	ip6h->payload_len = htons(sizeof(*icmp6h));
	ip6h->nexthdr = IPPROTO_ICMPV6;
	ip6h->hop_limit = ip6_dst_hoplimit(dst);
	ip6h->saddr = *saddr;
	ip6h->daddr = *daddr;

	skb_set_transport_header(skb, sizeof(*ip6h));
	icmp6h = skb_put(skb, sizeof(*icmp6h));
	memset(icmp6h, 0, sizeof(*icmp6h));
	icmp6h->icmp6_type = SEG6_XS_ICMP_CONFIRMATION;
	icmp6h->icmp6_code = SEG6_XS_ICMP_CONFIRMATION_CODE;
	icmp6h->icmp6_unused = htonl(custody_id);
	icmp6h->icmp6_cksum = csum_ipv6_magic(saddr, daddr,
					      sizeof(*icmp6h), IPPROTO_ICMPV6,
					      csum_partial(icmp6h,
							   sizeof(*icmp6h), 0));

	skb->protocol = htons(ETH_P_IPV6);
	skb->ip_summed = CHECKSUM_NONE;

	err = ip6_local_out(net, NULL, skb);
	if (err > 0)
		err = net_xmit_errno(err);

	return err;
}

static int seg6_xs_cmd_send_confirm(struct sk_buff *skb,
				    struct genl_info *info)
{
	struct in6_addr saddr;
	struct in6_addr daddr;
	u32 custody_id;

	if (!info->attrs[SEG6_XS_ATTR_CUSTODY_ID] ||
	    !info->attrs[SEG6_XS_ATTR_CONFIRM_SRC] ||
	    !info->attrs[SEG6_XS_ATTR_CONFIRM_DST])
		return -EINVAL;

	if (nla_len(info->attrs[SEG6_XS_ATTR_CONFIRM_SRC]) != sizeof(saddr) ||
	    nla_len(info->attrs[SEG6_XS_ATTR_CONFIRM_DST]) != sizeof(daddr))
		return -EINVAL;

	custody_id = nla_get_u32(info->attrs[SEG6_XS_ATTR_CUSTODY_ID]);
	memcpy(&saddr, nla_data(info->attrs[SEG6_XS_ATTR_CONFIRM_SRC]),
	       sizeof(saddr));
	memcpy(&daddr, nla_data(info->attrs[SEG6_XS_ATTR_CONFIRM_DST]),
	       sizeof(daddr));

	return seg6_xs_send_confirmation(genl_info_net(info), &saddr, &daddr,
					 custody_id);
}

static int seg6_xs_notify_confirmed(struct net *net,
				    const struct in6_addr *source,
				    u32 custody_id)
{
	struct seg6_pernet_data *sdata = seg6_pernet(net);
	struct sk_buff *msg;
	void *hdr;
	u32 portid;

	portid = READ_ONCE(sdata->xs_portid);
	if (!portid)
		return -ENOTCONN;

	msg = genlmsg_new(nla_total_size(sizeof(custody_id)) +
			  nla_total_size(sizeof(*source)), GFP_ATOMIC);
	if (!msg)
		return -ENOMEM;

	hdr = genlmsg_put(msg, 0, 0, &seg6_xs_genl_family, 0,
			  SEG6_XS_CMD_CONFIRMED);
	if (!hdr)
		goto nla_failure;

	if (nla_put_u32(msg, SEG6_XS_ATTR_CUSTODY_ID, custody_id) ||
	    nla_put(msg, SEG6_XS_ATTR_CONFIRM_SRC, sizeof(*source), source))
		goto nla_failure;

	genlmsg_end(msg, hdr);
	return genlmsg_unicast(net, msg, portid);

nla_failure:
	nlmsg_free(msg);
	return -EMSGSIZE;
}

bool seg6_xs_icmp_rcv(struct sk_buff *skb)
{
	const struct ipv6hdr *ip6h = ipv6_hdr(skb);
	const struct icmp6hdr *icmp6h = icmp6_hdr(skb);
	u32 custody_id;

	if (icmp6h->icmp6_type != SEG6_XS_ICMP_CONFIRMATION ||
	    icmp6h->icmp6_code != SEG6_XS_ICMP_CONFIRMATION_CODE)
		return false;

	custody_id = ntohl(icmp6h->icmp6_unused);
	if (!custody_id)
		return false;

	/* The event is best effort; a missing userspace receiver must not make
	 * the ICMPv6 packet visible as an unhandled protocol message.
	 */
	(void)seg6_xs_notify_confirmed(dev_net(skb->dev), &ip6h->saddr,
				       custody_id);
	return true;
}

static const struct genl_ops seg6_xs_genl_ops[] = {
	{
		.cmd = SEG6_XS_CMD_REGISTER,
		.validate = GENL_DONT_VALIDATE_STRICT |
			    GENL_DONT_VALIDATE_DUMP,
		.doit = seg6_xs_cmd_register,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = SEG6_XS_CMD_FORWARD,
		.validate = GENL_DONT_VALIDATE_STRICT |
			    GENL_DONT_VALIDATE_DUMP,
		.doit = seg6_xs_cmd_forward,
		.flags = GENL_ADMIN_PERM,
	},
	{
		.cmd = SEG6_XS_CMD_SEND_CONFIRM,
		.validate = GENL_DONT_VALIDATE_STRICT |
			    GENL_DONT_VALIDATE_DUMP,
		.doit = seg6_xs_cmd_send_confirm,
		.flags = GENL_ADMIN_PERM,
	},
};

static struct genl_family seg6_xs_genl_family __ro_after_init = {
	.hdrsize = 0,
	.name = SEG6_XS_GENL_NAME,
	.version = SEG6_XS_GENL_VERSION,
	.maxattr = SEG6_XS_ATTR_MAX,
	.policy = seg6_xs_policy,
	.netnsok = true,
	.parallel_ops = true,
	.ops = seg6_xs_genl_ops,
	.n_ops = ARRAY_SIZE(seg6_xs_genl_ops),
	.module = THIS_MODULE,
};

/* kernel -> contactManager */
int seg6_xs_handoff(struct sk_buff *skb, const struct in6_addr *nh6,
		    u32 upstream_id, const struct in6_addr *upstream_sid,
		    u32 flags)
{
	struct seg6_pernet_data *sdata;
	struct sk_buff *msg;
	struct net *net;
	void *hdr;
	u32 portid;
	u32 iif;
	int err;

	if (!skb || !skb->dev || !nh6 || !upstream_sid) {
		kfree_skb(skb);
		return -EINVAL;
	}

	if (skb->len < sizeof(struct ipv6hdr) ||
	    skb->len > SEG6_XS_PACKET_MAX ||
	    flags & ~SEG6_XS_F_FINAL ||
	    (upstream_id && ipv6_addr_any(upstream_sid))) {
		kfree_skb(skb);
		return -EINVAL;
	}

	if (skb_linearize(skb)) {
		kfree_skb(skb);
		return -ENOMEM;
	}

	net = dev_net(skb->dev);
	sdata = seg6_pernet(net);
	portid = READ_ONCE(sdata->xs_portid);
	if (!portid) {
		kfree_skb(skb);
		return -ENOTCONN;
	}

	iif = skb->skb_iif ? skb->skb_iif : skb->dev->ifindex;
	if (!iif) {
		kfree_skb(skb);
		return -EINVAL;
	}

	msg = genlmsg_new(nla_total_size(skb->len) +
			  nla_total_size(sizeof(u32)) * 3 +
			  nla_total_size(sizeof(struct in6_addr)) * 2,
			  GFP_ATOMIC);
	if (!msg) {
		kfree_skb(skb);
		return -ENOMEM;
	}

	hdr = genlmsg_put(msg, 0, 0, &seg6_xs_genl_family, 0,
			  SEG6_XS_CMD_PACKET);
	if (!hdr)
		goto nla_failure;

	if (nla_put(msg, SEG6_XS_ATTR_PACKET, skb->len, skb->data) ||
	    nla_put_u32(msg, SEG6_XS_ATTR_UPSTREAM_ID, upstream_id) ||
	    nla_put_u32(msg, SEG6_XS_ATTR_IIF, iif) ||
	    nla_put(msg, SEG6_XS_ATTR_NH6, sizeof(*nh6), nh6) ||
	    nla_put_u32(msg, SEG6_XS_ATTR_FLAGS, flags) ||
	    nla_put(msg, SEG6_XS_ATTR_UPSTREAM_SID, sizeof(*upstream_sid),
		    upstream_sid))
		goto nla_failure;

	genlmsg_end(msg, hdr);
	err = genlmsg_unicast(net, msg, portid);
	kfree_skb(skb);

	return err;

nla_failure:
	nlmsg_free(msg);
	kfree_skb(skb);
	return -EMSGSIZE;
}

int seg6_xs_init(void)
{
	return genl_register_family(&seg6_xs_genl_family);
}

void seg6_xs_exit(void)
{
	genl_unregister_family(&seg6_xs_genl_family);
}

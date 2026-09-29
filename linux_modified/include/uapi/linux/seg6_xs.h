/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_SEG6_XS_H
#define _UAPI_LINUX_SEG6_XS_H

/* Generic Netlink interface shared by the kernel and contactManager. */
#define SEG6_XS_GENL_NAME	"SEG6_XS"
#define SEG6_XS_GENL_VERSION	1

#define SEG6_XS_PACKET_MAX	1500

/* Prototype ICMPv6 custody confirmation */
#define SEG6_XS_ICMP_CONFIRMATION	200
#define SEG6_XS_ICMP_CONFIRMATION_CODE	0

/* Packet is the last SCF node. */
#define SEG6_XS_F_FINAL		(1U << 0)

enum seg6_xs_cmd {
	SEG6_XS_CMD_UNSPEC,
	/* Userspace registers the contactManager Netlink port. */
	SEG6_XS_CMD_REGISTER,
	/* Kernel -> userspace: persist an End.XS packet. */
	SEG6_XS_CMD_PACKET,
	/* Userspace -> kernel: forward a persisted packet. */
	SEG6_XS_CMD_FORWARD,
	/* Userspace -> kernel: send an ordinary IPv6 confirmation */
	SEG6_XS_CMD_SEND_CONFIRM,
	/* Kernel -> userspace: a downstream confirmation was received */
	SEG6_XS_CMD_CONFIRMED,
	__SEG6_XS_CMD_MAX,
};

#define SEG6_XS_CMD_MAX (__SEG6_XS_CMD_MAX - 1)

enum seg6_xs_attr {
	SEG6_XS_ATTR_UNSPEC,
	/* Complete IPv6 packet, with SRH removed at the last SCF node. */
	SEG6_XS_ATTR_PACKET,
	/* Custody ID carried by the current End.XS SID. */
	SEG6_XS_ATTR_UPSTREAM_ID,
	/* Local ID to write into the next End.XS SID. */
	SEG6_XS_ATTR_CUSTODY_ID,
	/* Incoming interface used when the packet re-enters IPv6 routing. */
	SEG6_XS_ATTR_IIF,
	/* End.XS next hop configured by the seg6local route. */
	SEG6_XS_ATTR_NH6,
	/* SEG6_XS_F_* flags. */
	SEG6_XS_ATTR_FLAGS,
	/* Previous processed End.XS SID; zero for the first custodian */
	SEG6_XS_ATTR_UPSTREAM_SID,
	/* Ordinary IPv6 source address of a confirmation */
	SEG6_XS_ATTR_CONFIRM_SRC,
	/* Ordinary IPv6 destination address of a confirmation */
	SEG6_XS_ATTR_CONFIRM_DST,
	__SEG6_XS_ATTR_MAX,
};

#define SEG6_XS_ATTR_MAX (__SEG6_XS_ATTR_MAX - 1)

#endif

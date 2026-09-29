/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XS_NETLINK_H
#define XS_NETLINK_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>

#include <linux/seg6_xs.h>

/* Generic Netlink context for communication with the kernel */
struct xs_netlink {
	int rx_fd;      /* rx_fd receives asynchronous End.XS packets */
	int tx_fd;      /* tx_fd sends forwarding requests and waits for kernel ACKs */
	uint16_t family_id;
	uint32_t rx_sequence;
	uint32_t tx_sequence;
};

/* One End.XS packet received from the kernel */
struct xs_rx_packet {
	uint32_t upstream_id;
	uint32_t iif;
	uint32_t flags;
	struct in6_addr nh6;
	struct in6_addr upstream_sid;
	size_t packet_len;
	unsigned char packet[SEG6_XS_PACKET_MAX];
};

/* One downstream custody confirmation received by the kernel */
struct xs_confirmed_event {
	uint32_t custody_id;
	struct in6_addr source;
};

enum xs_nl_event_type {
	XS_NL_EVENT_PACKET,
	XS_NL_EVENT_CONFIRMED,
};

struct xs_nl_event {
	enum xs_nl_event_type type;
	union {
		struct xs_rx_packet packet;
		struct xs_confirmed_event confirmed;
	} data;
};

/* Open the Generic Netlink sockets and resolve the SEG6_XS family ID */
int xs_nl_open(struct xs_netlink *nl);
/* Close all Generic Netlink sockets */
void xs_nl_close(struct xs_netlink *nl);
int xs_nl_register(struct xs_netlink *nl);

/* Receive one asynchronous PACKET or CONFIRMED event */
int xs_nl_receive_event(struct xs_netlink *nl, struct xs_nl_event *event);

/* Reinject one persisted DATA packet into the kernel */
int xs_nl_forward(struct xs_netlink *nl,
		  const unsigned char *packet,
		  size_t packet_len,
		  uint32_t iif,
		  uint32_t flags,
		  const struct in6_addr *nh6,
		  uint32_t custody_id);

/* Send an ordinary IPv6 ICMPv6 custody confirmation */
int xs_nl_send_confirmation(struct xs_netlink *nl,
			    const struct in6_addr *source,
			    const struct in6_addr *destination,
			    uint32_t custody_id);
#endif

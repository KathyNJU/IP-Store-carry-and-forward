/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Generic Netlink transport for IPSNet End.XS.
 *
 * This file only encodes and decodes messages between the kernel and
 * contactManager. Persistent storage, contact scheduling, and custody
 * timers are handled by other modules.
 */
#define _GNU_SOURCE

#include "xs_netlink.h"

#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define XS_NL_BUFFER_SIZE 4096U
#define XS_NL_RX_BUFFER   (4 * 1024 * 1024)

#ifndef NLA_DATA
#define NLA_DATA(attribute) ((void *)((char *)(attribute) + NLA_HDRLEN))
#endif

#ifndef NLA_NEXT
#define NLA_NEXT(attribute, remaining) \
	((remaining) -= NLA_ALIGN((attribute)->nla_len), \
	 (struct nlattr *)((char *)(attribute) + NLA_ALIGN((attribute)->nla_len)))
#endif

#ifndef NLA_OK
#define NLA_OK(attribute, remaining) \
	((remaining) >= (int)sizeof(struct nlattr) && \
	 (attribute)->nla_len >= sizeof(struct nlattr) && \
	 (attribute)->nla_len <= (remaining))
#endif

/* Open and bind one Generic Netlink socket */
static int xs_nl_socket_open(int receive_buffer)
{
	struct sockaddr_nl address;
	int fd;

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
	if (fd < 0)
		return -errno;

	if (receive_buffer > 0) {
		int actual = 0;
		socklen_t actual_len = sizeof(actual);
		const char *method = "SO_RCVBUFFORCE";
		uint64_t required = (uint64_t)receive_buffer * 2;

		/* Linux doubles the requested size for kernel accounting. */
		if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE,
			       &receive_buffer, sizeof(receive_buffer)) != 0) {
			method = "SO_RCVBUF";
			if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF,
				       &receive_buffer, sizeof(receive_buffer)) != 0) {
				int result = -errno;

				close(fd);
				return result;
			}
		}

		if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF,
			       &actual, &actual_len) != 0) {
			int result = -errno;

			close(fd);
			return result;
		}

		/* Reject a silently capped receive buffer. */
		if (actual_len != sizeof(actual) ||
		    actual <= 0 || (uint64_t)actual < required) {
			fprintf(stderr,
				"Netlink RX buffer insufficient: requested=%d "
				"actual=%d required=%llu method=%s; "
				"check CAP_NET_ADMIN or net.core.rmem_max\n",
				receive_buffer, actual,
				(unsigned long long)required, method);
			close(fd);
			return -ENOBUFS;
		}

		fprintf(stderr,
			"Netlink RX buffer: requested=%d actual=%d method=%s\n",
			receive_buffer, actual, method);
	}

	memset(&address, 0, sizeof(address));
	address.nl_family = AF_NETLINK;

	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
		int result = -errno;

		close(fd);
		return result;
	}

	return fd;
}

/* Send one complete message to the kernel */
static int xs_nl_send(int fd, const void *buffer, size_t length)
{
	struct sockaddr_nl kernel;
	ssize_t sent;

	memset(&kernel, 0, sizeof(kernel));
	kernel.nl_family = AF_NETLINK;

	do {
		sent = sendto(fd, buffer, length, 0,
			      (struct sockaddr *)&kernel, sizeof(kernel));
	} while (sent < 0 && errno == EINTR);

	if (sent < 0)
		return -errno;
	if ((size_t)sent != length)
		return -EIO;

	return 0;
}

/* Append one aligned attribute to a Netlink message */
static int xs_nla_put(struct nlmsghdr *message,
		      size_t capacity,
		      uint16_t type,
		      const void *data,
		      size_t length)
{
	size_t offset = NLMSG_ALIGN(message->nlmsg_len);
	size_t attribute_length = NLA_HDRLEN + length;
	size_t total_length = NLA_ALIGN(attribute_length);
	struct nlattr *attribute;

	if (offset + total_length > capacity)
		return -EMSGSIZE;

	attribute = (struct nlattr *)((char *)message + offset);
	attribute->nla_type = type;
	attribute->nla_len = (uint16_t)attribute_length;
	memcpy(NLA_DATA(attribute), data, length);

	if (total_length > attribute_length)
		memset((char *)attribute + attribute_length, 0,
		       total_length - attribute_length);

	message->nlmsg_len = (uint32_t)(offset + total_length);
	return 0;
}

/* Append a 32-bit Netlink attribute */
static int xs_nla_put_u32(struct nlmsghdr *message,
			  size_t capacity,
			  uint16_t type,
			  uint32_t value)
{
	return xs_nla_put(message, capacity, type, &value, sizeof(value));
}

/* Initialize the Netlink and Generic Netlink headers of one request */
static void xs_nl_init_message(void *buffer,
			       size_t capacity,
			       uint16_t type,
			       uint16_t flags,
			       uint32_t sequence,
			       uint8_t command,
			       uint8_t version)
{
	struct nlmsghdr *message = buffer;
	struct genlmsghdr *generic;

	memset(buffer, 0, capacity);
	message->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	message->nlmsg_type = type;
	message->nlmsg_flags = flags;
	message->nlmsg_seq = sequence;

	generic = NLMSG_DATA(message);
	generic->cmd = command;
	generic->version = version;
}

/* Parse a Netlink attribute list into a type-indexed table */
static int xs_nl_parse_attributes(struct nlattr **table,
				  size_t table_size,
				  void *data,
				  int length)
{
	struct nlattr *attribute = data;

	memset(table, 0, table_size * sizeof(*table));

	while (NLA_OK(attribute, length)) {
		uint16_t type = attribute->nla_type & NLA_TYPE_MASK;

		if (type < table_size)
			table[type] = attribute;

		attribute = NLA_NEXT(attribute, length);
	}

	return length == 0 ? 0 : -EINVAL;
}

/* Wait for the ACK or error associated with one request sequence */
static int xs_nl_wait_ack(int fd, uint32_t sequence)
{
	unsigned char buffer[XS_NL_BUFFER_SIZE];

	for (;;) {
		ssize_t length;
		struct nlmsghdr *message;
		unsigned int remaining;

		do {
			length = recv(fd, buffer, sizeof(buffer), 0);
		} while (length < 0 && errno == EINTR);

		if (length < 0)
			return -errno;
		if (length == 0)
			return -EIO;

		remaining = (unsigned int)length;
		for (message = (struct nlmsghdr *)buffer;
		     NLMSG_OK(message, remaining);
		     message = NLMSG_NEXT(message, remaining)) {
			struct nlmsgerr *error;

			if (message->nlmsg_seq != sequence)
				continue;
			if (message->nlmsg_type != NLMSG_ERROR)
				continue;
			if (message->nlmsg_len < NLMSG_LENGTH(sizeof(*error)))
				return -EBADMSG;

			error = NLMSG_DATA(message);
			return error->error;
		}
	}
}

/* Resolve the dynamic Generic Netlink family ID for "SEG6_XS" */
static int xs_nl_resolve_family(int fd, uint32_t *sequence, uint16_t *family_id)
{
	unsigned char request[XS_NL_BUFFER_SIZE];
	unsigned char response[XS_NL_BUFFER_SIZE];
	struct nlmsghdr *message = (struct nlmsghdr *)request;
	uint32_t current_sequence = ++(*sequence);
	int result;

	xs_nl_init_message(request, sizeof(request), GENL_ID_CTRL,
			   NLM_F_REQUEST, current_sequence,
			   CTRL_CMD_GETFAMILY, 1);

	result = xs_nla_put(message, sizeof(request), CTRL_ATTR_FAMILY_NAME,
			    SEG6_XS_GENL_NAME, strlen(SEG6_XS_GENL_NAME) + 1);
	if (result)
		return result;

	result = xs_nl_send(fd, request, message->nlmsg_len);
	if (result)
		return result;

	for (;;) {
		ssize_t length;
		unsigned int remaining;

		do {
			length = recv(fd, response, sizeof(response), 0);
		} while (length < 0 && errno == EINTR);

		if (length < 0)
			return -errno;
		if (length == 0)
			return -EIO;

		remaining = (unsigned int)length;
		for (message = (struct nlmsghdr *)response;
		     NLMSG_OK(message, remaining);
		     message = NLMSG_NEXT(message, remaining)) {
			struct genlmsghdr *generic;
			struct nlattr *attributes[CTRL_ATTR_MAX + 1];
			int attribute_length;

			if (message->nlmsg_seq != current_sequence)
				continue;

			if (message->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *error = NLMSG_DATA(message);

				if (message->nlmsg_len < NLMSG_LENGTH(sizeof(*error)))
					return -EBADMSG;
				return error->error ? error->error : -ENOENT;
			}

			if (message->nlmsg_type != GENL_ID_CTRL ||
			    message->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
				continue;

			generic = NLMSG_DATA(message);
			attribute_length = (int)message->nlmsg_len -
					   (int)NLMSG_LENGTH(GENL_HDRLEN);
			result = xs_nl_parse_attributes(attributes,
						CTRL_ATTR_MAX + 1,
						(char *)generic + GENL_HDRLEN,
						attribute_length);
			if (result)
				return result;

			if (!attributes[CTRL_ATTR_FAMILY_ID] ||
			    attributes[CTRL_ATTR_FAMILY_ID]->nla_len !=
				    NLA_HDRLEN + sizeof(uint16_t))
				return -EBADMSG;

			memcpy(family_id, NLA_DATA(attributes[CTRL_ATTR_FAMILY_ID]),
			       sizeof(*family_id));
			return 0;
		}
	}
}

/* Open the Generic Netlink sockets and resolve the SEG6_XS family ID */
int xs_nl_open(struct xs_netlink *nl)
{
	int result;

	if (!nl)
		return -EINVAL;

	memset(nl, 0, sizeof(*nl));
	nl->rx_fd = -1;
	nl->tx_fd = -1;

	nl->rx_fd = xs_nl_socket_open(XS_NL_RX_BUFFER);
	if (nl->rx_fd < 0)
		return nl->rx_fd;

	nl->tx_fd = xs_nl_socket_open(0);
	if (nl->tx_fd < 0) {
		result = nl->tx_fd;
		goto failure;
	}

	result = xs_nl_resolve_family(nl->rx_fd, &nl->rx_sequence,
				      &nl->family_id);
	if (result)
		goto failure;

	return 0;

failure:
	xs_nl_close(nl);
	return result;
}

/* Close both Generic Netlink sockets */
void xs_nl_close(struct xs_netlink *nl)
{
	if (!nl)
		return;

	if (nl->rx_fd >= 0)
		close(nl->rx_fd);
	if (nl->tx_fd >= 0)
		close(nl->tx_fd);

	nl->rx_fd = -1;
	nl->tx_fd = -1;
}

/* Register rx_fd as the local receiver of End.XS packet events */
int xs_nl_register(struct xs_netlink *nl)
{
	unsigned char buffer[XS_NL_BUFFER_SIZE];
	struct nlmsghdr *message = (struct nlmsghdr *)buffer;
	uint32_t sequence;
	int result;

	if (!nl || nl->rx_fd < 0 || !nl->family_id)
		return -EINVAL;

	sequence = ++nl->rx_sequence;
	xs_nl_init_message(buffer, sizeof(buffer), nl->family_id,
			   NLM_F_REQUEST | NLM_F_ACK, sequence,
			   SEG6_XS_CMD_REGISTER, SEG6_XS_GENL_VERSION);

	result = xs_nl_send(nl->rx_fd, buffer, message->nlmsg_len);
	if (result)
		return result;

	return xs_nl_wait_ack(nl->rx_fd, sequence);
}

static int xs_nl_parse_packet_event(struct nlattr **attributes,
                                    struct xs_nl_event *event)
{
	struct xs_rx_packet *packet = &event->data.packet;
	size_t packet_length;

	if (!attributes[SEG6_XS_ATTR_PACKET] ||
	    !attributes[SEG6_XS_ATTR_UPSTREAM_ID] ||
	    !attributes[SEG6_XS_ATTR_IIF] ||
	    !attributes[SEG6_XS_ATTR_NH6] ||
	    !attributes[SEG6_XS_ATTR_FLAGS] ||
	    !attributes[SEG6_XS_ATTR_UPSTREAM_SID])
		return -EBADMSG;

	packet_length = attributes[SEG6_XS_ATTR_PACKET]->nla_len - NLA_HDRLEN;
	if (packet_length < 40 || packet_length > SEG6_XS_PACKET_MAX ||
	    attributes[SEG6_XS_ATTR_UPSTREAM_ID]->nla_len !=
		    NLA_HDRLEN + sizeof(uint32_t) ||
	    attributes[SEG6_XS_ATTR_IIF]->nla_len !=
		    NLA_HDRLEN + sizeof(uint32_t) ||
	    attributes[SEG6_XS_ATTR_FLAGS]->nla_len !=
		    NLA_HDRLEN + sizeof(uint32_t) ||
	    attributes[SEG6_XS_ATTR_NH6]->nla_len !=
		    NLA_HDRLEN + sizeof(struct in6_addr) ||
	    attributes[SEG6_XS_ATTR_UPSTREAM_SID]->nla_len !=
		    NLA_HDRLEN + sizeof(struct in6_addr))
		return -EBADMSG;

	memcpy(&packet->upstream_id,
	       NLA_DATA(attributes[SEG6_XS_ATTR_UPSTREAM_ID]),
	       sizeof(packet->upstream_id));
	memcpy(&packet->iif, NLA_DATA(attributes[SEG6_XS_ATTR_IIF]),
	       sizeof(packet->iif));
	memcpy(&packet->flags, NLA_DATA(attributes[SEG6_XS_ATTR_FLAGS]),
	       sizeof(packet->flags));
	memcpy(&packet->nh6, NLA_DATA(attributes[SEG6_XS_ATTR_NH6]),
	       sizeof(packet->nh6));
	memcpy(&packet->upstream_sid,
	       NLA_DATA(attributes[SEG6_XS_ATTR_UPSTREAM_SID]),
	       sizeof(packet->upstream_sid));
	memcpy(packet->packet, NLA_DATA(attributes[SEG6_XS_ATTR_PACKET]),
	       packet_length);
	packet->packet_len = packet_length;

	if (!packet->iif || packet->flags & ~SEG6_XS_F_FINAL)
		return -EBADMSG;

	event->type = XS_NL_EVENT_PACKET;
	return 0;
}

static int xs_nl_parse_confirmed_event(struct nlattr **attributes,
                                       struct xs_nl_event *event)
{
	struct xs_confirmed_event *confirmed = &event->data.confirmed;

	if (!attributes[SEG6_XS_ATTR_CUSTODY_ID] ||
	    !attributes[SEG6_XS_ATTR_CONFIRM_SRC])
		return -EBADMSG;

	if (attributes[SEG6_XS_ATTR_CUSTODY_ID]->nla_len !=
		    NLA_HDRLEN + sizeof(uint32_t) ||
	    attributes[SEG6_XS_ATTR_CONFIRM_SRC]->nla_len !=
		    NLA_HDRLEN + sizeof(struct in6_addr))
		return -EBADMSG;

	memcpy(&confirmed->custody_id,
	       NLA_DATA(attributes[SEG6_XS_ATTR_CUSTODY_ID]),
	       sizeof(confirmed->custody_id));
	memcpy(&confirmed->source,
	       NLA_DATA(attributes[SEG6_XS_ATTR_CONFIRM_SRC]),
	       sizeof(confirmed->source));
	if (!confirmed->custody_id)
		return -EBADMSG;

	event->type = XS_NL_EVENT_CONFIRMED;
	return 0;
}

/* Receive one asynchronous PACKET or CONFIRMED event from the kernel */
int xs_nl_receive_event(struct xs_netlink *nl, struct xs_nl_event *event)
{
	unsigned char buffer[XS_NL_BUFFER_SIZE];

	if (!nl || nl->rx_fd < 0 || !event)
		return -EINVAL;

	for (;;) {
		ssize_t length;
		int remaining;
		struct nlmsghdr *message;

		do {
			length = recv(nl->rx_fd, buffer, sizeof(buffer), 0);
		} while (length < 0 && errno == EINTR);

		if (length < 0)
			return -errno;
		if (length == 0)
			return -EIO;

		remaining = (int)length;
		for (message = (struct nlmsghdr *)buffer;
		     NLMSG_OK(message, remaining);
		     message = NLMSG_NEXT(message, remaining)) {
			struct nlattr *attributes[SEG6_XS_ATTR_MAX + 1];
			struct genlmsghdr *generic;
			int attribute_length;
			int result;

			if (message->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *error = NLMSG_DATA(message);

				if (message->nlmsg_len < NLMSG_LENGTH(sizeof(*error)))
					return -EBADMSG;
				if (error->error)
					return error->error;
				continue;
			}

			if (message->nlmsg_type != nl->family_id ||
			    message->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
				continue;

			generic = NLMSG_DATA(message);
			if (generic->cmd != SEG6_XS_CMD_PACKET &&
			    generic->cmd != SEG6_XS_CMD_CONFIRMED)
				continue;

			attribute_length = (int)message->nlmsg_len -
					   (int)NLMSG_LENGTH(GENL_HDRLEN);
			result = xs_nl_parse_attributes(attributes,
						SEG6_XS_ATTR_MAX + 1,
						(char *)generic + GENL_HDRLEN,
						attribute_length);
			if (result)
				return result;

			if (generic->cmd == SEG6_XS_CMD_PACKET)
				return xs_nl_parse_packet_event(attributes, event);

			return xs_nl_parse_confirmed_event(attributes, event);
		}
	}
}

/* Reinject a persisted packet into the kernel for forwarding */
int xs_nl_forward(struct xs_netlink *nl,
		  const unsigned char *packet,
		  size_t packet_len,
		  uint32_t iif,
		  uint32_t flags,
		  const struct in6_addr *nh6,
		  uint32_t custody_id)
{
	unsigned char buffer[XS_NL_BUFFER_SIZE];
	struct nlmsghdr *message = (struct nlmsghdr *)buffer;
	uint32_t sequence;
	int result;

	if (!nl || nl->tx_fd < 0 || !packet || !nh6 || !iif ||
	    packet_len < 40 || packet_len > SEG6_XS_PACKET_MAX ||
	    flags & ~SEG6_XS_F_FINAL)
		return -EINVAL;

	if ((flags & SEG6_XS_F_FINAL) ? custody_id != 0 : custody_id == 0)
		return -EINVAL;

	sequence = ++nl->tx_sequence;
	xs_nl_init_message(buffer, sizeof(buffer), nl->family_id,
			   NLM_F_REQUEST | NLM_F_ACK, sequence,
			   SEG6_XS_CMD_FORWARD, SEG6_XS_GENL_VERSION);

	result = xs_nla_put(message, sizeof(buffer), SEG6_XS_ATTR_PACKET,
			    packet, packet_len);
	if (!result)
		result = xs_nla_put_u32(message, sizeof(buffer),
					SEG6_XS_ATTR_IIF, iif);
	if (!result)
		result = xs_nla_put(message, sizeof(buffer), SEG6_XS_ATTR_NH6,
				    nh6, sizeof(*nh6));
	if (!result)
		result = xs_nla_put_u32(message, sizeof(buffer),
					SEG6_XS_ATTR_FLAGS, flags);
	if (!result)
		result = xs_nla_put_u32(message, sizeof(buffer),
					SEG6_XS_ATTR_CUSTODY_ID,
					custody_id);
	if (result)
		return result;

	result = xs_nl_send(nl->tx_fd, buffer, message->nlmsg_len);
	if (result)
		return result;

	return xs_nl_wait_ack(nl->tx_fd, sequence);
}

/* Ask the kernel to send one ordinary IPv6 custody confirmation */
int xs_nl_send_confirmation(struct xs_netlink *nl,
                            const struct in6_addr *source,
                            const struct in6_addr *destination,
                            uint32_t custody_id)
{
	unsigned char buffer[XS_NL_BUFFER_SIZE];
	struct nlmsghdr *message = (struct nlmsghdr *)buffer;
	uint32_t sequence;
	int result;

	if (!nl || nl->tx_fd < 0 || !source || !destination || !custody_id)
		return -EINVAL;

	sequence = ++nl->tx_sequence;
	xs_nl_init_message(buffer, sizeof(buffer), nl->family_id,
			   NLM_F_REQUEST | NLM_F_ACK, sequence,
			   SEG6_XS_CMD_SEND_CONFIRM, SEG6_XS_GENL_VERSION);

	result = xs_nla_put_u32(message, sizeof(buffer),
				SEG6_XS_ATTR_CUSTODY_ID, custody_id);
	if (!result)
		result = xs_nla_put(message, sizeof(buffer),
				    SEG6_XS_ATTR_CONFIRM_SRC,
				    source, sizeof(*source));
	if (!result)
		result = xs_nla_put(message, sizeof(buffer),
				    SEG6_XS_ATTR_CONFIRM_DST,
				    destination, sizeof(*destination));
	if (result)
		return result;

	result = xs_nl_send(nl->tx_fd, buffer, message->nlmsg_len);
	if (result)
		return result;

	return xs_nl_wait_ack(nl->tx_fd, sequence);
}

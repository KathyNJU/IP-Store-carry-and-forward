/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE

#include "xs_netlink.h"
#include "xs_store.h"

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#define XS_NS_PER_MS  1000000ULL
#define XS_NS_PER_SEC 1000000000ULL
#define XS_FORWARD_RETRY_MS   10ULL
#define XS_FORWARD_RETRY_NS   (XS_FORWARD_RETRY_MS * XS_NS_PER_MS)

enum xs_packet_state {
	XS_PACKET_PENDING,
	XS_PACKET_WAIT_CONFIRM,
};

struct xs_packet_record {
	uint32_t local_id;
	uint32_t upstream_id;
	struct in6_addr upstream_addr;
	bool has_upstream;
	enum xs_packet_state state;
	uint64_t last_send_ns;
	uint64_t deadline_ns;
	uint32_t retransmission_count;
	struct xs_packet_record *next;
};

/* One directed outgoing contact from the local contact plan. */
struct xs_contact {
	uint32_t contact_id;
	struct in6_addr to;
	uint64_t start_ns;
	uint64_t end_ns;
	uint64_t rate_bps;
	uint64_t capacity_bytes;
	uint64_t scheduled_bytes;
	uint64_t first_tx_packets;
	uint64_t first_tx_bytes;
	uint64_t retransmit_packets;
	uint64_t retransmit_bytes;
	struct xs_contact *next;
};

struct xs_contact_bucket {
	struct in6_addr nh6;
	bool open;
	struct xs_contact *active_contact;
	int dir_fd;
	struct xs_packet_record *records;
	struct xs_packet_record *tail;
	size_t record_count;
	struct xs_contact_bucket *next;
};

/* Short-lived in-memory view of a newly persisted packet */
struct xs_hot_packet {
	struct xs_packet_record *record;
	const struct xs_record_header *header;
	const unsigned char *packet;
	size_t packet_len;
};

struct xs_manager_stats {
	uint64_t received_packets;
	uint64_t recovered_packets;
	uint64_t first_transmissions;
	uint64_t retransmissions;
	uint64_t forwarded_from_memory;
	uint64_t forwarded_from_disk;
	uint64_t forward_attempts;
	uint64_t forward_errors;
	uint64_t deferred_closed_contact;
	uint64_t deferred_contact_capacity;
	uint64_t duplicate_packets;
	uint64_t confirmation_attempts;
	uint64_t confirmations_sent;
	uint64_t confirmation_send_errors;
	uint64_t confirmations_received;
	uint64_t invalid_confirmations;
	uint64_t unknown_confirmations;
	uint64_t contact_open_events;
	uint64_t contact_close_events;
};

struct xs_manager {
	struct xs_store store;
	struct xs_netlink netlink;
	struct xs_contact_bucket *buckets;
	struct xs_contact *contacts;
	struct xs_manager_stats stats;
	struct in6_addr local_address;
	uint64_t epoch_ns;
	uint64_t confirmation_timeout_ns;
	uint64_t armed_timer_ns;
	int timer_fd;
	bool verbose;
};

static volatile sig_atomic_t xs_stop;

/* Return the current monotonic time in ns */
static uint64_t xs_now_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;

	return (uint64_t)ts.tv_sec * XS_NS_PER_SEC + (uint64_t)ts.tv_nsec;
}

static uint64_t xs_add_ns(uint64_t value, uint64_t delta)
{
	if (UINT64_MAX - value < delta)
		return UINT64_MAX;
	return value + delta;
}

static void xs_signal_handler(int signal_number)
{
	(void)signal_number;
	xs_stop = 1;
}

static const char *xs_address_text(const struct in6_addr *address,
				   char buffer[INET6_ADDRSTRLEN])
{
	if (!inet_ntop(AF_INET6, address, buffer, INET6_ADDRSTRLEN))
		(void)snprintf(buffer, INET6_ADDRSTRLEN, "<invalid>");
	return buffer;
}

static int xs_parse_u64(const char *text, uint64_t *value)
{
	char *end = NULL;
	unsigned long long parsed;

	if (!text || !*text || !value)
		return -EINVAL;

	errno = 0;
	parsed = strtoull(text, &end, 10);
	if (errno != 0 || !end || *end != '\0')
		return -EINVAL;

	*value = (uint64_t)parsed;
	return 0;
}

static int xs_seconds_to_ns(const char *text, uint64_t *value)
{
	uint64_t seconds;
	int result;

	result = xs_parse_u64(text, &seconds);
	if (result)
		return result;
	if (seconds > UINT64_MAX / XS_NS_PER_SEC)
		return -ERANGE;

	*value = seconds * XS_NS_PER_SEC;
	return 0;
}

static int xs_parse_contact_time(const char *text, uint64_t *value)
{
	if (!text || text[0] != '+' || text[1] == '\0')
		return -EINVAL;

	return xs_seconds_to_ns(text + 1, value);
}

/* Validate the ordinary node address fc00:<node_id>::1 */
static bool xs_node_address_valid(const struct in6_addr *address)
{
	unsigned int index;

	if (ntohs(address->s6_addr16[0]) != 0xfc00 ||
	    address->s6_addr16[1] == 0 ||
	    ntohs(address->s6_addr16[7]) != 1)
		return false;

	for (index = 2; index < 7; index++) {
		if (address->s6_addr16[index] != 0)
			return false;
	}

	return true;
}

/* End.XS SID: fc01:<node_id>:0:0:100:0:<32-bit custody argument> */
static bool xs_end_xs_sid_valid(const struct in6_addr *sid)
{
	return ntohs(sid->s6_addr16[0]) == 0xfc01 &&
	       sid->s6_addr16[1] != 0 &&
	       sid->s6_addr16[2] == 0 &&
	       sid->s6_addr16[3] == 0 &&
	       ntohs(sid->s6_addr16[4]) == 0x0100 &&
	       sid->s6_addr16[5] == 0;
}

static int xs_sid_to_node_address(const struct in6_addr *sid,
				  struct in6_addr *address)
{
	if (!sid || !address || !xs_end_xs_sid_valid(sid))
		return -EINVAL;

	memset(address, 0, sizeof(*address));
	address->s6_addr16[0] = htons(0xfc00);
	address->s6_addr16[1] = sid->s6_addr16[1];
	address->s6_addr16[7] = htons(1);
	return 0;
}

static bool xs_address_node_id(const struct in6_addr *address,
			       uint16_t *node_id)
{
	if (xs_node_address_valid(address) || xs_end_xs_sid_valid(address)) {
		*node_id = ntohs(address->s6_addr16[1]);
		return true;
	}

	return false;
}

static bool xs_same_node_identity(const struct in6_addr *left,
				  const struct in6_addr *right)
{
	uint16_t left_id;
	uint16_t right_id;

	return xs_address_node_id(left, &left_id) &&
	       xs_address_node_id(right, &right_id) &&
	       left_id == right_id;
}

static int xs_contact_capacity(uint64_t rate_bps,
			       uint64_t start_ns,
			       uint64_t end_ns,
			       uint64_t *capacity_bytes)
{
	__uint128_t bytes;

	if (!rate_bps || end_ns <= start_ns || !capacity_bytes)
		return -EINVAL;

	bytes = (__uint128_t)rate_bps * (end_ns - start_ns);
	bytes /= 8U * (__uint128_t)XS_NS_PER_SEC;
	if (bytes > UINT64_MAX)
		return -ERANGE;

	*capacity_bytes = (uint64_t)bytes;
	return 0;
}

static bool xs_contact_overlaps(const struct xs_manager *manager,
				const struct in6_addr *to,
				uint64_t start_ns,
				uint64_t end_ns)
{
	const struct xs_contact *contact;

	for (contact = manager->contacts; contact; contact = contact->next) {
		if (memcmp(&contact->to, to, sizeof(*to)) != 0)
			continue;
		if (start_ns < contact->end_ns && contact->start_ns < end_ns)
			return true;
	}

	return false;
}

static void xs_contact_insert_sorted(struct xs_manager *manager,
				     struct xs_contact *contact)
{
	struct xs_contact **cursor = &manager->contacts;

	while (*cursor) {
		int address_order;

		if ((*cursor)->start_ns > contact->start_ns)
			break;
		if ((*cursor)->start_ns < contact->start_ns) {
			cursor = &(*cursor)->next;
			continue;
		}

		address_order = memcmp(&(*cursor)->to, &contact->to,
				       sizeof(contact->to));
		if (address_order > 0)
			break;
		cursor = &(*cursor)->next;
	}

	contact->next = *cursor;
	*cursor = contact;
}

/*
 * Local directed contact plan:
 *     a contact +<start_s> +<end_s> <to_ipv6> <rate_bps>
 */
static int xs_contact_plan_load(struct xs_manager *manager, const char *path)
{
	FILE *stream;
	char *line = NULL;
	size_t capacity = 0;
	unsigned int line_number = 0;
	int result = 0;

	if (!path)
		return -EINVAL;

	stream = fopen(path, "r");
	if (!stream)
		return -errno;

	while (getline(&line, &capacity, stream) >= 0) {
		struct xs_contact *contact;
		char *comment;
		char *save = NULL;
		char *article;
		char *keyword;
		char *start_text;
		char *end_text;
		char *address_text;
		char *rate_text;
		char *extra;

		line_number++;
		comment = strchr(line, '#');
		if (comment)
			*comment = '\0';

		article = strtok_r(line, " \t\r\n", &save);
		if (!article)
			continue;
		keyword = strtok_r(NULL, " \t\r\n", &save);
		start_text = strtok_r(NULL, " \t\r\n", &save);
		end_text = strtok_r(NULL, " \t\r\n", &save);
		address_text = strtok_r(NULL, " \t\r\n", &save);
		rate_text = strtok_r(NULL, " \t\r\n", &save);
		extra = strtok_r(NULL, " \t\r\n", &save);

		if (!keyword || !start_text || !end_text || !address_text ||
		    !rate_text || extra || strcmp(article, "a") != 0 ||
		    strcmp(keyword, "contact") != 0) {
			fprintf(stderr, "invalid contact-plan line %u\n", line_number);
			result = -EINVAL;
			break;
		}

		contact = calloc(1, sizeof(*contact));
		if (!contact) {
			result = -ENOMEM;
			break;
		}

		if (inet_pton(AF_INET6, address_text, &contact->to) != 1 ||
		    !xs_node_address_valid(&contact->to)) {
			fprintf(stderr,
				"invalid destination IPv6 address on contact-plan line %u\n",
				line_number);
			free(contact);
			result = -EINVAL;
			break;
		}

		result = xs_parse_contact_time(start_text, &contact->start_ns);
		if (result) {
			fprintf(stderr, "invalid start time on contact-plan line %u\n",
				line_number);
			free(contact);
			break;
		}

		result = xs_parse_contact_time(end_text, &contact->end_ns);
		if (result || contact->end_ns <= contact->start_ns) {
			fprintf(stderr, "invalid end time on contact-plan line %u\n",
				line_number);
			free(contact);
			result = -EINVAL;
			break;
		}

		result = xs_parse_u64(rate_text, &contact->rate_bps);
		if (result || !contact->rate_bps) {
			fprintf(stderr, "invalid rate on contact-plan line %u\n",
				line_number);
			free(contact);
			result = -EINVAL;
			break;
		}

		if (xs_contact_overlaps(manager, &contact->to,
					contact->start_ns, contact->end_ns)) {
			fprintf(stderr,
				"overlapping contact for %s on contact-plan line %u\n",
				address_text, line_number);
			free(contact);
			result = -EINVAL;
			break;
		}

		result = xs_contact_capacity(contact->rate_bps,
					     contact->start_ns,
					     contact->end_ns,
					     &contact->capacity_bytes);
		if (result) {
			fprintf(stderr,
				"contact capacity overflow on contact-plan line %u\n",
				line_number);
			free(contact);
			break;
		}

		xs_contact_insert_sorted(manager, contact);
	}
	if (!result && ferror(stream))
		result = errno ? -errno : -EIO;
	if (!result && !manager->contacts) {
		fprintf(stderr, "contact plan contains no contacts\n");
		result = -EINVAL;
	}
	if (!result) {
		struct xs_contact *contact;
		uint32_t contact_id = 1;

		for (contact = manager->contacts; contact; contact = contact->next)
			contact->contact_id = contact_id++;
	}

	free(line);
	if (fclose(stream) != 0 && !result)
		result = -errno;
	return result;
}

static void xs_contact_plan_free(struct xs_manager *manager)
{
	struct xs_contact *contact = manager->contacts;

	while (contact) {
		struct xs_contact *next = contact->next;

		free(contact);
		contact = next;
	}
	manager->contacts = NULL;
}

static struct xs_contact * xs_contact_active_at(struct xs_manager *manager,
                                    const struct in6_addr *to,
		                            uint64_t now_ns)
{
	struct xs_contact *contact;
	uint64_t elapsed_ns;

	if (!manager->epoch_ns || now_ns < manager->epoch_ns)
		return NULL;

	elapsed_ns = now_ns - manager->epoch_ns;
	for (contact = manager->contacts; contact; contact = contact->next) {
		if (memcmp(&contact->to, to, sizeof(*to)) != 0)
			continue;
		if (elapsed_ns >= contact->start_ns && elapsed_ns < contact->end_ns)
			return contact;
	}

	return NULL;
}

/* Return the next absolute directed-contact boundary */
static uint64_t xs_next_contact_boundary(const struct xs_manager *manager,
					    uint64_t now_ns)
{
	const struct xs_contact *contact;
	uint64_t next_ns = 0;

	if (!manager->epoch_ns)
		return 0;

	for (contact = manager->contacts; contact; contact = contact->next) {
		uint64_t start_ns = xs_add_ns(manager->epoch_ns,
					      contact->start_ns);
		uint64_t end_ns = xs_add_ns(manager->epoch_ns,
					    contact->end_ns);

		if (start_ns > now_ns && (!next_ns || start_ns < next_ns))
			next_ns = start_ns;
		if (end_ns > now_ns && (!next_ns || end_ns < next_ns))
			next_ns = end_ns;
	}

	return next_ns;
}

static uint64_t xs_contact_remaining_bytes(const struct xs_contact *contact)
{
	if (contact->scheduled_bytes >= contact->capacity_bytes)
		return 0;
	return contact->capacity_bytes - contact->scheduled_bytes;
}

static void xs_contact_account(struct xs_contact *contact,
			        size_t packet_len,
			        bool retransmission)
{
	contact->scheduled_bytes += packet_len;
	if (retransmission) {
		contact->retransmit_packets++;
		contact->retransmit_bytes += packet_len;
	} else {
		contact->first_tx_packets++;
		contact->first_tx_bytes += packet_len;
	}
}

/* Insert one packet record in ascending local_id order */
static int xs_bucket_insert_record(struct xs_contact_bucket *bucket,
				   struct xs_packet_record *record)
{
	struct xs_packet_record **cursor;

	cursor = &bucket->records;
	while (*cursor && (*cursor)->local_id < record->local_id)
		cursor = &(*cursor)->next;

	if (*cursor && (*cursor)->local_id == record->local_id)
		return -EEXIST;

	record->next = *cursor;
	*cursor = record;
	if (!record->next)
		bucket->tail = record;
	if (!bucket->tail)
		bucket->tail = record;
	bucket->record_count++;
	return 0;
}

/* Remove and free one packet record from its bucket */
static void xs_bucket_remove_record(struct xs_contact_bucket *bucket,
				    struct xs_packet_record *record)
{
	struct xs_packet_record **cursor = &bucket->records;
	struct xs_packet_record *previous = NULL;

	while (*cursor && *cursor != record) {
		previous = *cursor;
		cursor = &(*cursor)->next;
	}

	if (!*cursor)
		return;

	*cursor = record->next;
	if (bucket->tail == record)
		bucket->tail = previous;
	bucket->record_count--;
	free(record);
}

static struct xs_packet_record * xs_find_active_duplicate(
						 struct xs_manager *manager,
                         const struct in6_addr *upstream_addr,
                         uint32_t upstream_id)
{
	struct xs_contact_bucket *bucket;

	if (!upstream_id)
		return NULL;

	for (bucket = manager->buckets; bucket; bucket = bucket->next) {
		struct xs_packet_record *record;

		for (record = bucket->records; record; record = record->next) {
			if (record->has_upstream &&
			    record->upstream_id == upstream_id &&
			    memcmp(&record->upstream_addr, upstream_addr,
				   sizeof(*upstream_addr)) == 0)
				return record;
		}
	}

	return NULL;
}

static int xs_find_record_by_local_id(struct xs_manager *manager,
                                      uint32_t local_id,
                                      struct xs_contact_bucket **bucket_out,
                                      struct xs_packet_record **record_out)
{
	struct xs_contact_bucket *bucket;

	for (bucket = manager->buckets; bucket; bucket = bucket->next) {
		struct xs_packet_record *record;

		for (record = bucket->records; record; record = record->next) {
			if (record->local_id == local_id) {
				*bucket_out = bucket;
				*record_out = record;
				return 0;
			}
		}
	}

	return -ENOENT;
}

static int xs_send_confirmation(struct xs_manager *manager,
                                const struct in6_addr *destination,
                                uint32_t custody_id)
{
	int result;

	manager->stats.confirmation_attempts++;
	result = xs_nl_send_confirmation(&manager->netlink,
					 &manager->local_address,
					 destination,
					 custody_id);
	if (result) {
		manager->stats.confirmation_send_errors++;
		if (manager->verbose) {
			char address[INET6_ADDRSTRLEN];

			fprintf(stderr,
				"CONFIRM_SEND_ERROR custody_id=%" PRIu32
				" destination=%s error=%s\n",
				custody_id,
				xs_address_text(destination, address),
				strerror(-result));
		}
		return result;
	}

	manager->stats.confirmations_sent++;
	if (manager->verbose) {
		char address[INET6_ADDRSTRLEN];

		fprintf(stdout,
			"CONFIRM_SENT custody_id=%" PRIu32 " destination=%s\n",
			custody_id, xs_address_text(destination, address));
	}
	return 0;
}

/* Find or create the contact bucket associated with one nexthop */
static int xs_manager_get_bucket(struct xs_manager *manager,
				 const struct in6_addr *nh6,
				 struct xs_contact_bucket **result)
{
	struct xs_contact_bucket *bucket;
	int error;

	for (bucket = manager->buckets; bucket; bucket = bucket->next) {
		if (memcmp(&bucket->nh6, nh6, sizeof(*nh6)) == 0) {
			*result = bucket;
			return 0;
		}
	}

	bucket = calloc(1, sizeof(*bucket));
	if (!bucket)
		return -ENOMEM;

	bucket->nh6 = *nh6;
	bucket->dir_fd = -1;
	bucket->active_contact = xs_contact_active_at(manager, nh6, xs_now_ns());
	bucket->open = bucket->active_contact != NULL;

	error = xs_store_open_bucket(&manager->store, nh6, &bucket->dir_fd);
	if (error) {
		free(bucket);
		return error;
	}

	bucket->next = manager->buckets;
	manager->buckets = bucket;
	*result = bucket;
	return 0;
}

static void xs_manager_destroy_buckets(struct xs_manager *manager)
{
	struct xs_contact_bucket *bucket = manager->buckets;

	while (bucket) {
		struct xs_contact_bucket *next = bucket->next;
		struct xs_packet_record *record = bucket->records;

		while (record) {
			struct xs_packet_record *record_next = record->next;

			free(record);
			record = record_next;
		}
		xs_store_close_bucket(bucket->dir_fd);
		free(bucket);
		bucket = next;
	}

	manager->buckets = NULL;
}

static int xs_recover_record(const struct in6_addr *nh6,
			     uint32_t local_id,
			     void *argument)
{
	struct xs_manager *manager = argument;
	struct xs_contact_bucket *bucket;
	struct xs_packet_record *record;
	int result;

	result = xs_manager_get_bucket(manager, nh6, &bucket);
	if (result)
		return result;

	record = calloc(1, sizeof(*record));
	if (!record)
		return -ENOMEM;

	record->local_id = local_id;
	record->state = XS_PACKET_PENDING;
	result = xs_bucket_insert_record(bucket, record);
	if (result) {
		free(record);
		return result;
	}

	manager->stats.recovered_packets++;
	return 0;
}

/* Refresh one bucket's contact state and report state transitions.
 * Return true only for a CLOSED-to-OPEN transition.
*/
static bool xs_bucket_refresh_contact(struct xs_manager *manager,
				      struct xs_contact_bucket *bucket,
				      uint64_t now_ns)
{
	struct xs_contact *old_contact = bucket->active_contact;
	struct xs_contact *new_contact;
	bool old_state = bucket->open;
	bool new_state;

	new_contact = xs_contact_active_at(manager, &bucket->nh6, now_ns);
	new_state = new_contact != NULL;
	bucket->active_contact = new_contact;
	bucket->open = new_state;

	if (old_state == new_state && old_contact == new_contact)
		return false;

	if (!old_state && new_state)
		manager->stats.contact_open_events++;
	else if (old_state && !new_state)
		manager->stats.contact_close_events++;

	if (manager->verbose) {
		char address[INET6_ADDRSTRLEN];
		double elapsed_s = manager->epoch_ns && now_ns >= manager->epoch_ns ?
			(double)(now_ns - manager->epoch_ns) / (double)XS_NS_PER_SEC : 0.0;

		if (!old_state && new_state) {
			fprintf(stdout,
				"CONTACT_OPEN id=%" PRIu32 " to=%s elapsed_s=%.6f\n",
				new_contact->contact_id,
				xs_address_text(&bucket->nh6, address), elapsed_s);
		} else if (old_state && !new_state) {
			fprintf(stdout, "CONTACT_CLOSE to=%s elapsed_s=%.6f\n",
				xs_address_text(&bucket->nh6, address), elapsed_s);
		} else if (old_state && new_state && old_contact && new_contact) {
			fprintf(stdout,
				"CONTACT_SWITCH old_id=%" PRIu32
				" new_id=%" PRIu32 " to=%s elapsed_s=%.6f\n",
				old_contact->contact_id, new_contact->contact_id,
				xs_address_text(&bucket->nh6, address), elapsed_s);
		}
	}

	return !old_state && new_state;
}

enum xs_forward_result {
	XS_FORWARD_KEEP = 0,
	XS_FORWARD_DELETE = 1,
	XS_FORWARD_DEFER = 2,
	XS_FORWARD_RETRY = 3,
	XS_FORWARD_NO_CAPACITY = 4,
};

/*
 * Submit one persistent packet to the kernel and update its state.
 *
 * deadline_ns has state-dependent meaning:
 *   PENDING: next local forwarding attempt;
 *   WAIT_CONFIRM: downstream confirmation deadline.
 */
static int xs_forward_record(struct xs_manager *manager,
			     struct xs_contact_bucket *bucket,
			     struct xs_packet_record *record,
			     const struct xs_record_header *header,
			     const unsigned char *packet,
			     size_t packet_len,
			     bool from_memory,
			     bool retransmission)
{
	struct xs_contact *contact;
	uint32_t custody_id;
	uint64_t now_ns;
	int result;

	now_ns = xs_now_ns();
	xs_bucket_refresh_contact(manager, bucket, now_ns);
	if (!bucket->open) {
		manager->stats.deferred_closed_contact++;
		return XS_FORWARD_DEFER;
	}
	contact = bucket->active_contact;
	if (packet_len > xs_contact_remaining_bytes(contact)) {
		record->deadline_ns = xs_add_ns(manager->epoch_ns,
						contact->end_ns);
		manager->stats.deferred_contact_capacity++;

		if (manager->verbose) {
			char address[INET6_ADDRSTRLEN];

			fprintf(stdout,
				"CONTACT_CAPACITY_DEFER local_id=%" PRIu32
				" contact_id=%" PRIu32 " to=%s packet_bytes=%zu"
				" remaining_bytes=%" PRIu64 "\n",
				record->local_id, contact->contact_id,
				xs_address_text(&bucket->nh6, address), packet_len,
				xs_contact_remaining_bytes(contact));
		}
		return XS_FORWARD_NO_CAPACITY;
	}

	custody_id = (header->flags & SEG6_XS_F_FINAL) ? 0 : record->local_id;
	manager->stats.forward_attempts++;

	result = xs_nl_forward(&manager->netlink,
			       packet,
			       packet_len,
			       header->iif,
			       header->flags,
			       &bucket->nh6,
			       custody_id);
	if (result) {
		manager->stats.forward_errors++;
		record->deadline_ns = xs_add_ns(xs_now_ns(), XS_FORWARD_RETRY_NS);

		if (manager->verbose) {
			char address[INET6_ADDRSTRLEN];

			fprintf(stderr,
				"FORWARD_RETRY local_id=%" PRIu32
				" nh6=%s retry_ms=%" PRIu64 " error=%s\n",
				record->local_id,
				xs_address_text(&bucket->nh6, address),
				(uint64_t)XS_FORWARD_RETRY_MS,
				strerror(-result));
		}

		return XS_FORWARD_RETRY;
	}

	if (from_memory)
		manager->stats.forwarded_from_memory++;
	else
		manager->stats.forwarded_from_disk++;

	xs_contact_account(contact, packet_len, retransmission);
	if (retransmission) {
		record->retransmission_count++;
		manager->stats.retransmissions++;
	} else {
		manager->stats.first_transmissions++;
	}

	if (header->flags & SEG6_XS_F_FINAL) {
		result = xs_store_delete(&manager->store, bucket->dir_fd, record->local_id);
		if (result)
			return result;

		if (manager->verbose) {
			char address[INET6_ADDRSTRLEN];

			fprintf(stdout,
				"FORWARD_FINAL local_id=%" PRIu32
				" contact_id=%" PRIu32 " nh6=%s source=%s\n",
				record->local_id,
				contact->contact_id,
				xs_address_text(&bucket->nh6, address),
				from_memory ? "memory" : "disk");
		}
		return XS_FORWARD_DELETE;
	}

	now_ns = xs_now_ns();
	record->state = XS_PACKET_WAIT_CONFIRM;
	record->last_send_ns = now_ns;
	record->deadline_ns = manager->confirmation_timeout_ns ?
		xs_add_ns(now_ns, manager->confirmation_timeout_ns) : 0;

	if (manager->verbose) {
		char address[INET6_ADDRSTRLEN];

		fprintf(stdout,
			"%s local_id=%" PRIu32
			" contact_id=%" PRIu32 " nh6=%s source=%s"
			" retransmissions=%" PRIu32 "\n",
			retransmission ? "RETRANSMIT" : "FORWARD",
			record->local_id,
			contact->contact_id,
			xs_address_text(&bucket->nh6, address),
			from_memory ? "memory" : "disk",
			record->retransmission_count);
	}

	return XS_FORWARD_KEEP;
}

/* Obtain packet bytes from the hot copy or persistent storage */
static int xs_record_data(struct xs_contact_bucket *bucket,
			  struct xs_packet_record *record,
			  const struct xs_hot_packet *hot,
			  struct xs_record_header *disk_header,
			  unsigned char disk_packet[SEG6_XS_PACKET_MAX],
			  const struct xs_record_header **header,
			  const unsigned char **packet,
			  size_t *packet_len,
			  bool *from_memory)
{
	int result;

	if (hot && hot->record == record) {
		*header = hot->header;
		*packet = hot->packet;
		*packet_len = hot->packet_len;
		*from_memory = true;
		return 0;
	}

	result = xs_store_load(bucket->dir_fd,
			       record->local_id,
			       disk_header,
			       disk_packet,
			       SEG6_XS_PACKET_MAX,
			       packet_len);
	if (result)
		return result;

	*header = disk_header;
	*packet = disk_packet;
	*from_memory = false;
	return 0;
}

/*
 * Schedule one nexthop bucket in two passes:
 *
 *   1. Retransmit expired WAIT_CONFIRM packets in local_id order.
 *   2. Send never-transmitted PENDING packets in local_id order.
 *
 * local_id is node-wide monotonic and therefore represents persistence order
 * in the current single-threaded implementation.
 */
static int xs_schedule_bucket(struct xs_manager *manager,
			      struct xs_contact_bucket *bucket,
			      const struct xs_hot_packet *hot)
{
	unsigned char disk_packet[SEG6_XS_PACKET_MAX];
	struct xs_packet_record *record;
	int result;

	xs_bucket_refresh_contact(manager, bucket, xs_now_ns());
	if (!bucket->open)
		return 0;

	for (record = bucket->records; record; record = record->next) {
		struct xs_record_header disk_header;
		const struct xs_record_header *header;
		const unsigned char *packet;
		size_t packet_len;
		bool from_memory;
		uint64_t now_ns = xs_now_ns();

		xs_bucket_refresh_contact(manager, bucket, now_ns);
		if (!bucket->open)
			return 0;

		if (record->state != XS_PACKET_WAIT_CONFIRM ||
		    !record->deadline_ns || now_ns < record->deadline_ns)
			continue;

		result = xs_record_data(bucket, record, hot, &disk_header,
					disk_packet, &header, &packet,
					&packet_len, &from_memory);
		if (result)
			return result;

		/* Disk I/O may cross a contact boundary; check again before send. */
		xs_bucket_refresh_contact(manager, bucket, xs_now_ns());
		if (!bucket->open)
			return 0;

		result = xs_forward_record(manager, bucket, record, header, packet,
					   packet_len, from_memory, true);
		if (result < 0)
			return result;
		if (result == XS_FORWARD_DEFER ||
		    result == XS_FORWARD_RETRY ||
		    result == XS_FORWARD_NO_CAPACITY)
			return 0;
	}

	record = bucket->records;
	while (record) {
		struct xs_packet_record *next = record->next;
		struct xs_record_header disk_header;
		const struct xs_record_header *header;
		const unsigned char *packet;
		size_t packet_len;
		bool from_memory;
		uint64_t now_ns = xs_now_ns();

		xs_bucket_refresh_contact(manager, bucket, xs_now_ns());
		if (!bucket->open)
			return 0;

		if (record->state != XS_PACKET_PENDING ||
		    (record->deadline_ns && now_ns < record->deadline_ns)) {
			record = next;
			continue;
		}

		result = xs_record_data(bucket, record, hot, &disk_header,
					disk_packet, &header, &packet,
					&packet_len, &from_memory);
		if (result)
			return result;

		/* Disk I/O may cross a contact boundary; check again before send. */
		xs_bucket_refresh_contact(manager, bucket, xs_now_ns());
		if (!bucket->open)
			return 0;

		result = xs_forward_record(manager, bucket, record, header, packet,
					   packet_len, from_memory, false);
		if (result < 0)
			return result;
		if (result == XS_FORWARD_DEFER ||
		    result == XS_FORWARD_RETRY ||
		    result == XS_FORWARD_NO_CAPACITY)
			return 0;
		if (result == XS_FORWARD_DELETE)
			xs_bucket_remove_record(bucket, record);

		record = next;
	}

	return 0;
}

/* Schedule all currently OPEN contact buckets */
static int xs_schedule_all_open_buckets(struct xs_manager *manager)
{
	struct xs_contact_bucket *bucket;
	int first_error = 0;

	for (bucket = manager->buckets; bucket; bucket = bucket->next) {
		int result;

		xs_bucket_refresh_contact(manager, bucket, xs_now_ns());
		if (!bucket->open)
			continue;

		result = xs_schedule_bucket(manager, bucket, NULL);
		if (result && !first_error)
			first_error = result;
	}

	return first_error;
}

/* Persist one newly received End.XS packet and schedule its bucket */
static int xs_handle_packet(struct xs_manager *manager,
			    const struct xs_rx_packet *received)
{
	struct in6_addr upstream_addr = IN6ADDR_ANY_INIT;
	struct xs_record_header header;
	struct xs_contact_bucket *bucket;
	struct xs_packet_record *record;
	struct xs_hot_packet hot;
	uint32_t local_id;
	int result;

	if (received->upstream_id) {
		result = xs_sid_to_node_address(&received->upstream_sid,
						&upstream_addr);
		if (result)
			return result;

		record = xs_find_active_duplicate(manager, &upstream_addr,
						  received->upstream_id);
		if (record) {
			manager->stats.duplicate_packets++;
			(void)xs_send_confirmation(manager, &upstream_addr,
						   received->upstream_id);

			if (manager->verbose) {
				char address[INET6_ADDRSTRLEN];

				fprintf(stdout,
					"DUPLICATE_DATA upstream=%s upstream_id=%" PRIu32
					" existing_local_id=%" PRIu32 "\n",
					xs_address_text(&upstream_addr, address),
					received->upstream_id, record->local_id);
			}
			return 0;
		}
	}

	result = xs_manager_get_bucket(manager, &received->nh6, &bucket);
	if (result)
		return result;

	result = xs_store_allocate_id(&manager->store, &local_id);
	if (result)
		return result;

	record = calloc(1, sizeof(*record));
	if (!record)
		return -ENOMEM;
	record->local_id = local_id;
	record->upstream_id = received->upstream_id;
	record->upstream_addr = upstream_addr;
	record->has_upstream = received->upstream_id != 0;
	record->state = XS_PACKET_PENDING;

	header.upstream_id = received->upstream_id;
	header.iif = received->iif;
	header.flags = received->flags;

	result = xs_store_save(&manager->store,
			       bucket->dir_fd,
			       local_id,
			       &header,
			       received->packet,
			       received->packet_len);
	if (result) {
		free(record);
		return result;
	}

    record->deadline_ns = xs_now_ns();
	result = xs_bucket_insert_record(bucket, record);
	if (result) {
		(void)xs_store_delete(&manager->store, bucket->dir_fd, local_id);
		free(record);
		return result;
	}

	manager->stats.received_packets++;

	/* The first custodian has upstream_id == 0 and does not confirm node1. */
	if (record->has_upstream)
		(void)xs_send_confirmation(manager, &record->upstream_addr,
					   record->upstream_id);

	hot.record = record;
	hot.header = &header;
	hot.packet = received->packet;
	hot.packet_len = received->packet_len;

	result = xs_schedule_bucket(manager, bucket, &hot);
	if (result && manager->verbose)
		fprintf(stderr, "bucket scheduling deferred: %s\n", strerror(-result));

	/* The packet is durable, so a transient forwarding error is not fatal */
	return 0;
}

static int xs_handle_confirmed(struct xs_manager *manager,
                               const struct xs_confirmed_event *confirmed)
{
	struct xs_contact_bucket *bucket = NULL;
	struct xs_packet_record *record = NULL;
	int result;

	result = xs_find_record_by_local_id(manager, confirmed->custody_id,
					    &bucket, &record);
	if (result) {
		manager->stats.unknown_confirmations++;
		if (manager->verbose) {
			char source[INET6_ADDRSTRLEN];

			fprintf(stderr,
				"CONFIRM_UNKNOWN custody_id=%" PRIu32 " source=%s\n",
				confirmed->custody_id,
				xs_address_text(&confirmed->source, source));
		}
		return 0;
	}

	if (record->state != XS_PACKET_WAIT_CONFIRM ||
	    !xs_same_node_identity(&confirmed->source, &bucket->nh6)) {
		manager->stats.invalid_confirmations++;
		if (manager->verbose) {
			char source[INET6_ADDRSTRLEN];
			char expected[INET6_ADDRSTRLEN];

			fprintf(stderr,
				"CONFIRM_INVALID custody_id=%" PRIu32
				" source=%s expected=%s state=%d\n",
				confirmed->custody_id,
				xs_address_text(&confirmed->source, source),
				xs_address_text(&bucket->nh6, expected),
				record->state);
		}
		return 0;
	}

	result = xs_store_delete(&manager->store, bucket->dir_fd,
				 record->local_id);
	if (result)
		return result;

	manager->stats.confirmations_received++;
	if (manager->verbose) {
		char source[INET6_ADDRSTRLEN];

		fprintf(stdout,
			"CONFIRMED local_id=%" PRIu32 " source=%s\n",
			record->local_id,
			xs_address_text(&confirmed->source, source));
	}

	xs_bucket_remove_record(bucket, record);
	return 0;
}

static uint64_t xs_next_packet_deadline(const struct xs_manager *manager,
					      uint64_t now_ns)
{
	const struct xs_contact_bucket *bucket;
	uint64_t next_ns = 0;

	for (bucket = manager->buckets; bucket; bucket = bucket->next) {
		const struct xs_packet_record *record;

		if (!bucket->open)
			continue;

		for (record = bucket->records; record; record = record->next) {
			uint64_t candidate;

			if (!record->deadline_ns)
				continue;

			candidate = record->deadline_ns <= now_ns ?
				xs_add_ns(now_ns, 1) : record->deadline_ns;
			if (!next_ns || candidate < next_ns)
				next_ns = candidate;
		}
	}

	return next_ns;
}

static uint64_t xs_next_timer_deadline(const struct xs_manager *manager,
				     uint64_t now_ns)
{
	uint64_t contact_ns = xs_next_contact_boundary(manager, now_ns);
	uint64_t packet_ns = xs_next_packet_deadline(manager, now_ns);

	if (!contact_ns)
		return packet_ns;
	if (!packet_ns)
		return contact_ns;
	return contact_ns < packet_ns ? contact_ns : packet_ns;
}

/* Global timer: the next contact boundary or packet deadline 
 *
 * When replace is false, an already armed earlier timer is preserved so
 * that an expired but unread timerfd event cannot be cleared accidentally.
 */
static int xs_arm_timer(struct xs_manager *manager, bool replace)
{
	struct itimerspec timer;
	uint64_t next_ns = xs_next_timer_deadline(manager, xs_now_ns());

	if (!replace && manager->armed_timer_ns &&
	    (!next_ns || manager->armed_timer_ns <= next_ns))
		return 0;

	memset(&timer, 0, sizeof(timer));
	if (next_ns) {
		timer.it_value.tv_sec = (time_t)(next_ns / XS_NS_PER_SEC);
		timer.it_value.tv_nsec = (long)(next_ns % XS_NS_PER_SEC);
	}

	if (timerfd_settime(manager->timer_fd, TFD_TIMER_ABSTIME,
			    &timer, NULL) != 0)
		return -errno;

	manager->armed_timer_ns = next_ns;
	return 0;
}

/* Handle one timer event */
static int xs_handle_timer(struct xs_manager *manager)
{
	uint64_t expirations;
	ssize_t length;
	int result;
	int timer_result;

	do {
		length = read(manager->timer_fd, &expirations, sizeof(expirations));
	} while (length < 0 && errno == EINTR);

	if (length < 0) {
		if (errno == EAGAIN)
			return 0;
		return -errno;
	}
	if (length != (ssize_t)sizeof(expirations))
		return -EIO;

	manager->armed_timer_ns = 0;
	result = xs_schedule_all_open_buckets(manager);
	if (result && manager->verbose)
		fprintf(stderr, "timer scheduling deferred: %s\n", strerror(-result));

	timer_result = xs_arm_timer(manager, true);
	if (timer_result)
		return timer_result;

	return 0;
}

static void xs_manager_print_stats(const struct xs_manager *manager)
{
	const struct xs_contact *contact;
	char local_address[INET6_ADDRSTRLEN];

	fprintf(stdout,
		"CONTACT_MANAGER_STATS local=%s received=%" PRIu64
		" recovered=%" PRIu64
		" first_transmissions=%" PRIu64
		" retransmissions=%" PRIu64
		" forwarded_from_memory=%" PRIu64
		" forwarded_from_disk=%" PRIu64
		" forward_attempts=%" PRIu64
		" forward_errors=%" PRIu64
		" deferred_closed_contact=%" PRIu64
		" deferred_contact_capacity=%" PRIu64
		" duplicate_packets=%" PRIu64
		" confirmation_attempts=%" PRIu64
		" confirmations_sent=%" PRIu64
		" confirmation_send_errors=%" PRIu64
		" confirmations_received=%" PRIu64
		" invalid_confirmations=%" PRIu64
		" unknown_confirmations=%" PRIu64
		" contact_open_events=%" PRIu64
		" contact_close_events=%" PRIu64 "\n",
		xs_address_text(&manager->local_address, local_address),
		manager->stats.received_packets,
		manager->stats.recovered_packets,
		manager->stats.first_transmissions,
		manager->stats.retransmissions,
		manager->stats.forwarded_from_memory,
		manager->stats.forwarded_from_disk,
		manager->stats.forward_attempts,
		manager->stats.forward_errors,
		manager->stats.deferred_closed_contact,
		manager->stats.deferred_contact_capacity,
		manager->stats.duplicate_packets,
		manager->stats.confirmation_attempts,
		manager->stats.confirmations_sent,
		manager->stats.confirmation_send_errors,
		manager->stats.confirmations_received,
		manager->stats.invalid_confirmations,
		manager->stats.unknown_confirmations,
		manager->stats.contact_open_events,
		manager->stats.contact_close_events);

	for (contact = manager->contacts; contact; contact = contact->next) {
		char destination[INET6_ADDRSTRLEN];
		uint64_t remaining = xs_contact_remaining_bytes(contact);

		fprintf(stdout,
			"CONTACT_STATS id=%" PRIu32 " to=%s"
			" start_s=%" PRIu64 " end_s=%" PRIu64
			" rate_bps=%" PRIu64
			" capacity_bytes=%" PRIu64
			" scheduled_bytes=%" PRIu64
			" remaining_bytes=%" PRIu64
			" first_tx_packets=%" PRIu64
			" first_tx_bytes=%" PRIu64
			" retransmit_packets=%" PRIu64
			" retransmit_bytes=%" PRIu64 "\n",
			contact->contact_id,
			xs_address_text(&contact->to, destination),
			(uint64_t)(contact->start_ns / XS_NS_PER_SEC),
			(uint64_t)(contact->end_ns / XS_NS_PER_SEC),
			contact->rate_bps,
			contact->capacity_bytes,
			contact->scheduled_bytes,
			remaining,
			contact->first_tx_packets,
			contact->first_tx_bytes,
			contact->retransmit_packets,
			contact->retransmit_bytes);
	}

	xs_store_print_stats(&manager->store, stdout);
}

static void xs_usage(const char *program)
{
	fprintf(stderr,
		"Usage: %s [OPTIONS]\n"
		"\n"
		"Options:\n"
		"  -s, --store-dir DIR                 Persistent store root\n"
		"  -p, --contact-plan FILE             Local directed contact plan\n"
		"  -l, --local-address ADDR             Local ordinary IPv6 address\n"
		"  -e, --epoch-monotonic-ns NS         Shared absolute CLOCK_MONOTONIC epoch\n"
		"  -t, --confirmation-timeout-ms MS    Confirmation timeout; 0 disables\n"
		"  -v, --verbose                       Print contact and packet events\n"
		"  -h, --help                          Show this help\n"
		"\n"
		"Contact-plan line format:\n"
		"  a contact +<start_s> +<end_s> <to_ipv6> <rate_bps>\n"
		"\n"
		"Each file contains only this node's outgoing contacts. Contact\n"
		"intervals are [start,end), rate is in bit/s, and an unlisted\n"
		"destination is CLOSED. Times are relative to the shared epoch.\n",
		program);
}

int main(int argc, char **argv)
{
	static const struct option options[] = {
		{ "store-dir", required_argument, NULL, 's' },
		{ "contact-plan", required_argument, NULL, 'p' },
		{ "local-address", required_argument, NULL, 'l' },
		{ "epoch-monotonic-ns", required_argument, NULL, 'e' },
		{ "confirmation-timeout-ms", required_argument, NULL, 't' },
		{ "verbose", no_argument, NULL, 'v' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	const char *store_dir = "/var/lib/ipsnet";
	const char *contact_plan = NULL;
	const char *local_address_text = NULL;
	struct xs_manager manager;
	struct sigaction action;
	uint64_t timeout_ms = 0;
	bool epoch_set = false;
	int option;
	int result = 0;

	memset(&manager, 0, sizeof(manager));
	manager.store.active_fd = -1;
	manager.netlink.rx_fd = -1;
	manager.netlink.tx_fd = -1;
	manager.timer_fd = -1;

	while ((option = getopt_long(argc, argv, "s:p:l:e:t:vh",
				  options, NULL)) != -1) {
		switch (option) {
		case 's':
			store_dir = optarg;
			break;
		case 'p':
			contact_plan = optarg;
			break;
		case 'l':
			local_address_text = optarg;
			break;
		case 'e':
			result = xs_parse_u64(optarg, &manager.epoch_ns);
			if (result || !manager.epoch_ns) {
				fprintf(stderr, "invalid monotonic epoch: %s\n", optarg);
				return EXIT_FAILURE;
			}
			epoch_set = true;
			break;
		case 't':
			result = xs_parse_u64(optarg, &timeout_ms);
			if (result || timeout_ms > UINT64_MAX / XS_NS_PER_MS) {
				fprintf(stderr, "invalid confirmation timeout: %s\n", optarg);
				return EXIT_FAILURE;
			}
			break;
		case 'v':
			manager.verbose = true;
			break;
		case 'h':
			xs_usage(argv[0]);
			return EXIT_SUCCESS;
		default:
			xs_usage(argv[0]);
			return EXIT_FAILURE;
		}
	}

	if (optind != argc) {
		xs_usage(argv[0]);
		return EXIT_FAILURE;
	}
	if (!contact_plan || !local_address_text || !epoch_set) {
		xs_usage(argv[0]);
		return EXIT_FAILURE;
	}
	if (inet_pton(AF_INET6, local_address_text,
		      &manager.local_address) != 1 ||
	    !xs_node_address_valid(&manager.local_address)) {
		fprintf(stderr, "invalid local ordinary IPv6 address: %s\n",
			local_address_text);
		return EXIT_FAILURE;
	}

	manager.confirmation_timeout_ns = timeout_ms * XS_NS_PER_MS;
	if (xs_now_ns() >= manager.epoch_ns) {
		fprintf(stderr,
			"shared monotonic epoch has already passed: %" PRIu64 "\n",
			manager.epoch_ns);
		return EXIT_FAILURE;
	}

	memset(&action, 0, sizeof(action));
	action.sa_handler = xs_signal_handler;
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGINT, &action, NULL) != 0 ||
	    sigaction(SIGTERM, &action, NULL) != 0) {
		fprintf(stderr, "sigaction: %s\n", strerror(errno));
		return EXIT_FAILURE;
	}

	result = xs_contact_plan_load(&manager, contact_plan);
	if (result) {
		fprintf(stderr, "contact-plan loading failed: %s\n", strerror(-result));
		goto out;
	}

	result = xs_store_init(&manager.store, store_dir);
	if (result) {
		fprintf(stderr, "store initialization failed: %s\n", strerror(-result));
		goto out;
	}

	result = xs_store_scan(&manager.store, xs_recover_record, &manager);
	if (result) {
		fprintf(stderr, "store recovery failed: %s\n", strerror(-result));
		goto out;
	}

	result = xs_nl_open(&manager.netlink);
	if (result) {
		fprintf(stderr, "Generic Netlink open failed: %s\n", strerror(-result));
		goto out;
	}

	result = xs_nl_register(&manager.netlink);
	if (result) {
		fprintf(stderr, "contactManager registration failed: %s\n",
			strerror(-result));
		goto out;
	}

	manager.timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
	if (manager.timer_fd < 0) {
		result = -errno;
		fprintf(stderr, "timerfd_create failed: %s\n", strerror(errno));
		goto out;
	}

	if (xs_now_ns() >= manager.epoch_ns) {
		result = -ETIME;
		fprintf(stderr,
			"shared monotonic epoch has already passed: %" PRIu64 "\n",
			manager.epoch_ns);
		goto out;
	}

	result = xs_schedule_all_open_buckets(&manager);
	if (result) {
		fprintf(stderr, "initial scheduling deferred: %s\n", strerror(-result));
		result = 0;
	}

	result = xs_arm_timer(&manager, true);
	if (result) {
		fprintf(stderr, "timer setup failed: %s\n", strerror(-result));
		goto out;
	}
	if (xs_now_ns() >= manager.epoch_ns) {
		result = -ETIME;
		fprintf(stderr,
			"shared monotonic epoch elapsed before readiness: %" PRIu64 "\n",
			manager.epoch_ns);
		goto out;
	}

	fprintf(stdout,
		"contactManager ready: local=%s store=%s recovered=%" PRIu64
		" epoch_monotonic_ns=%" PRIu64
		" confirmation_timeout_ms=%" PRIu64 "\n",
		local_address_text,
		store_dir,
		manager.stats.recovered_packets,
		manager.epoch_ns,
		timeout_ms);
	fflush(stdout);

	while (!xs_stop) {
		struct pollfd descriptors[2];
		int ready;

		descriptors[0].fd = manager.timer_fd;
		descriptors[0].events = POLLIN;
		descriptors[0].revents = 0;
		descriptors[1].fd = manager.netlink.rx_fd;
		descriptors[1].events = POLLIN;
		descriptors[1].revents = 0;

		ready = poll(descriptors, 2, -1);
		if (ready < 0) {
			if (errno == EINTR)
				continue;
			result = -errno;
			fprintf(stderr, "poll failed: %s\n", strerror(errno));
			break;
		}

		/* Process time boundaries before new packets at the same instant */
		if (descriptors[0].revents & POLLIN) {
			result = xs_handle_timer(&manager);
			if (result) {
				fprintf(stderr, "timer handling failed: %s\n", strerror(-result));
				break;
			}
		}

		if (descriptors[1].revents & POLLIN) {
			struct xs_nl_event event;

			result = xs_nl_receive_event(&manager.netlink, &event);
			if (result == -EINTR && xs_stop) {
				result = 0;
				break;
			}
			if (result) {
				fprintf(stderr, "Netlink receive failed: %s\n",
					strerror(-result));
				break;
			}

			if (event.type == XS_NL_EVENT_PACKET)
				result = xs_handle_packet(&manager, &event.data.packet);
			else
				result = xs_handle_confirmed(&manager,
						     &event.data.confirmed);
			if (result) {
				fprintf(stderr, "Netlink event processing failed: %s\n",
					strerror(-result));
				break;
			}

			result = xs_arm_timer(&manager, false);
			if (result) {
				fprintf(stderr, "timer update failed: %s\n",
					strerror(-result));
				break;
			}
		}

		if (descriptors[0].revents & (POLLERR | POLLHUP | POLLNVAL) ||
		    descriptors[1].revents & (POLLERR | POLLHUP | POLLNVAL)) {
			result = -EIO;
			fprintf(stderr, "poll reported a descriptor error\n");
			break;
		}

	}

out:
	xs_manager_print_stats(&manager);
	if (manager.timer_fd >= 0)
		close(manager.timer_fd);
	xs_nl_close(&manager.netlink);
	xs_manager_destroy_buckets(&manager);
	xs_store_close(&manager.store);
	xs_contact_plan_free(&manager);
	return result ? EXIT_FAILURE : EXIT_SUCCESS;
}
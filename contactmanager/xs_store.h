/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef XS_STORE_H
#define XS_STORE_H

#include <limits.h>
#include <linux/limits.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <linux/seg6_xs.h>

struct xs_record_header {
	uint32_t upstream_id;
	uint32_t iif;
	uint32_t flags;
};

_Static_assert(sizeof(struct xs_record_header) == 12,
	       "unexpected xs_record_header size");

/* Persistent-storage performance and occupancy metrics */
struct xs_store_stats {
	uint64_t commit_count;
	uint64_t committed_bytes;
	uint64_t write_ns;
	uint64_t file_sync_ns;
	uint64_t dir_sync_ns;
	uint64_t total_commit_ns;
	uint64_t max_commit_ns;

	uint64_t active_packets;
	uint64_t active_logical_bytes;
	uint64_t active_allocated_bytes;

	uint64_t peak_active_packets;
	uint64_t peak_logical_bytes;
	uint64_t peak_allocated_bytes;
};

struct xs_store {
	char root[PATH_MAX];
	int active_fd;
	uint32_t next_id;
	struct xs_store_stats stats;
};

typedef int (*xs_store_scan_cb)(const struct in6_addr *nh6,
				uint32_t local_id,
				void *arg);
                
int xs_store_init(struct xs_store *store, const char *root);
void xs_store_close(struct xs_store *store);

/* Create or open the storage bucket associated with an IPv6 nexthop */
int xs_store_open_bucket(struct xs_store *store,
			 const struct in6_addr *nh6,
			 int *bucket_fd);
void xs_store_close_bucket(int bucket_fd);

/* Recover all persistent packet records during startup */
int xs_store_scan(struct xs_store *store, xs_store_scan_cb callback, void *arg);

/* Allocate a 32-bit local packet ID */
int xs_store_allocate_id(struct xs_store *store, uint32_t *local_id);

/* Durably store one newly received packet */
int xs_store_save(struct xs_store *store,
			  int bucket_fd,
			  uint32_t local_id,
			  const struct xs_record_header *header,
			  const unsigned char *packet,
			  size_t packet_len);

/* Load one persistent packet record */
int xs_store_load(int bucket_fd,
		  uint32_t local_id,
		  struct xs_record_header *header,
		  unsigned char *packet,
		  size_t packet_capacity,
		  size_t *packet_len);

/* Delete one persistent packet and update active occupancy metrics */
int xs_store_delete(struct xs_store *store, int bucket_fd, uint32_t local_id);

/* Print accumulated storage performance and occupancy statistics */
void xs_store_print_stats(const struct xs_store *store, FILE *stream);

#endif

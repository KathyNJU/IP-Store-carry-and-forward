/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE

#include "xs_store.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/ipv6.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define XS_BUCKET_NAME_LEN 32U
#define XS_FILE_NAME_LEN   12U
#define XS_TEMP_NAME_LEN   13U

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif

/* Return the current monotonic time in ns */
static uint64_t xs_now_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;

	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t xs_allocated_bytes(const struct stat *status)
{
	return (uint64_t)status->st_blocks * 512ULL;
}

static void xs_store_add_active(struct xs_store *store,
				const struct stat *status)
{
	uint64_t logical_bytes = (uint64_t)status->st_size;
	uint64_t allocated_bytes = xs_allocated_bytes(status);

	store->stats.active_packets++;
	store->stats.active_logical_bytes += logical_bytes;
	store->stats.active_allocated_bytes += allocated_bytes;

	if (store->stats.active_packets > store->stats.peak_active_packets)
		store->stats.peak_active_packets = store->stats.active_packets;
	if (store->stats.active_logical_bytes > store->stats.peak_logical_bytes)
		store->stats.peak_logical_bytes =
			store->stats.active_logical_bytes;
	if (store->stats.active_allocated_bytes > store->stats.peak_allocated_bytes)
		store->stats.peak_allocated_bytes =
			store->stats.active_allocated_bytes;
}

static void xs_store_remove_active(struct xs_store *store,
				   const struct stat *status)
{
	uint64_t logical_bytes = (uint64_t)status->st_size;
	uint64_t allocated_bytes = xs_allocated_bytes(status);

	if (store->stats.active_packets)
		store->stats.active_packets--;
	if (store->stats.active_logical_bytes >= logical_bytes)
		store->stats.active_logical_bytes -= logical_bytes;
	else
		store->stats.active_logical_bytes = 0;
	if (store->stats.active_allocated_bytes >= allocated_bytes)
		store->stats.active_allocated_bytes -= allocated_bytes;
	else
		store->stats.active_allocated_bytes = 0;
}

/* Create a directory path */
static int xs_mkdir_p(const char *path, mode_t mode)
{
	char copy[PATH_MAX];
	char *cursor;

	if (!path || !*path || strlen(path) >= sizeof(copy))
		return -EINVAL;

	memcpy(copy, path, strlen(path) + 1);

	for (cursor = copy + 1; *cursor; cursor++) {
		if (*cursor != '/')
			continue;

		*cursor = '\0';
		if (mkdir(copy, mode) != 0 && errno != EEXIST)
			return -errno;
		*cursor = '/';
	}

	if (mkdir(copy, mode) != 0 && errno != EEXIST)
		return -errno;

	return 0;
}

static int xs_write_all(int fd, const void *buffer, size_t length)
{
	const unsigned char *cursor = buffer;

	while (length > 0) {
		ssize_t written = write(fd, cursor, length);

		if (written < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}

		if (written == 0)
			return -EIO;

		cursor += (size_t)written;
		length -= (size_t)written;
	}

	return 0;
}

static int xs_read_all(int fd, void *buffer, size_t length)
{
	unsigned char *cursor = buffer;

	while (length > 0) {
		ssize_t received = read(fd, cursor, length);

		if (received < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}

		if (received == 0)
			return -EIO;

		cursor += (size_t)received;
		length -= (size_t)received;
	}

	return 0;
}

/* Encode an IPv6 nexthop as a fixed 32-character bucket name */
static void xs_bucket_name(const struct in6_addr *address,
			   char name[XS_BUCKET_NAME_LEN + 1])
{
	static const char hex[] = "0123456789abcdef";
	unsigned int index;

	for (index = 0; index < sizeof(address->s6_addr); index++) {
		name[index * 2] = hex[address->s6_addr[index] >> 4];
		name[index * 2 + 1] = hex[address->s6_addr[index] & 0x0f];
	}

	name[XS_BUCKET_NAME_LEN] = '\0';
}

/* hexadecimal character -> numeric value */
static int xs_hex_value(char value)
{
	if (value >= '0' && value <= '9')
		return value - '0';
	if (value >= 'a' && value <= 'f')
		return value - 'a' + 10;
	if (value >= 'A' && value <= 'F')
		return value - 'A' + 10;
	return -1;
}

/* Decode a bucket directory name into an IPv6 nexthop */
static int xs_parse_bucket_name(const char *name, struct in6_addr *address)
{
	unsigned int index;

	if (strlen(name) != XS_BUCKET_NAME_LEN)
		return -EINVAL;

	for (index = 0; index < sizeof(address->s6_addr); index++) {
		int high = xs_hex_value(name[index * 2]);
		int low = xs_hex_value(name[index * 2 + 1]);

		if (high < 0 || low < 0)
			return -EINVAL;

		address->s6_addr[index] = (unsigned char)((high << 4) | low);
	}

	return 0;
}

/* Format a local packet ID as "<8-hex-digits>.pkt */
static void xs_packet_name(uint32_t local_id, char name[XS_FILE_NAME_LEN + 1])
{
	(void)snprintf(name, XS_FILE_NAME_LEN + 1, "%08" PRIx32 ".pkt",
		       local_id);
}

static void xs_temp_name(uint32_t local_id,
			 char name[XS_TEMP_NAME_LEN + 1])
{
	(void)snprintf(name, XS_TEMP_NAME_LEN + 1,
		       ".%08" PRIx32 ".tmp", local_id);
}

static int xs_parse_packet_name(const char *name, uint32_t *local_id)
{
	char id_text[9];
	char *end = NULL;
	unsigned long value;

	if (strlen(name) != XS_FILE_NAME_LEN || strcmp(name + 8, ".pkt") != 0)
		return -EINVAL;

	memcpy(id_text, name, 8);
	id_text[8] = '\0';

	errno = 0;
	value = strtoul(id_text, &end, 16);
	if (errno != 0 || !end || *end != '\0' || value == 0 || value > UINT32_MAX)
		return -EINVAL;

	*local_id = (uint32_t)value;
	return 0;
}

static int xs_parse_temp_name(const char *name, uint32_t *local_id)
{
	char id_text[9];
	char *end = NULL;
	unsigned long value;

	if (strlen(name) != XS_TEMP_NAME_LEN || name[0] != '.' ||
	    strcmp(name + 9, ".tmp") != 0)
		return -EINVAL;

	memcpy(id_text, name + 1, 8);
	id_text[8] = '\0';

	errno = 0;
	value = strtoul(id_text, &end, 16);
	if (errno != 0 || !end || *end != '\0' || value == 0 ||
	    value > UINT32_MAX)
		return -EINVAL;

	*local_id = (uint32_t)value;
	return 0;
}

static int xs_open_child_directory(int parent_fd, const char *name,
				   bool *created)
{
	bool made = false;
	int fd;

	if (mkdirat(parent_fd, name, 0700) == 0)
		made = true;
	else if (errno != EEXIST)
		return -errno;

	fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	if (created)
		*created = made;
	return fd;
}

static int xs_rename_noreplace(int old_dir_fd, const char *old_name,
				int new_dir_fd, const char *new_name)
{
#ifdef SYS_renameat2
	if (syscall(SYS_renameat2, old_dir_fd, old_name,
		    new_dir_fd, new_name, RENAME_NOREPLACE) == 0)
		return 0;
	return -errno;
#else
	(void)old_dir_fd;
	(void)old_name;
	(void)new_dir_fd;
	(void)new_name;
	return -ENOSYS;
#endif
}

int xs_store_init(struct xs_store *store, const char *root)
{
	char active[PATH_MAX];
	int result;

	if (!store || !root || !*root)
		return -EINVAL;

	memset(store, 0, sizeof(*store));
	store->active_fd = -1;
	store->next_id = 1;

	if (strlen(root) >= sizeof(store->root))
		return -ENAMETOOLONG;
	memcpy(store->root, root, strlen(root) + 1);

	result = xs_mkdir_p(root, 0700);
	if (result)
		return result;

	if (snprintf(active, sizeof(active), "%s/active", root) >= (int)sizeof(active))
		return -ENAMETOOLONG;

	result = xs_mkdir_p(active, 0700);
	if (result)
		return result;

	store->active_fd = open(active, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (store->active_fd < 0)
		return -errno;

	return 0;
}

void xs_store_close(struct xs_store *store)
{
	if (!store)
		return;

	if (store->active_fd >= 0)
		close(store->active_fd);
	store->active_fd = -1;
}

int xs_store_open_bucket(struct xs_store *store,
			 const struct in6_addr *nh6,
			 int *bucket_fd)
{
	char name[XS_BUCKET_NAME_LEN + 1];
	bool created = false;
	int fd;
	int result;

	if (!store || store->active_fd < 0 || !nh6 || !bucket_fd)
		return -EINVAL;

	xs_bucket_name(nh6, name);
	fd = xs_open_child_directory(store->active_fd, name, &created);
	if (fd < 0)
		return fd;

	if (created && fsync(store->active_fd) != 0) {
		result = -errno;
		close(fd);
		return result;
	}

	*bucket_fd = fd;
	return 0;
}

void xs_store_close_bucket(int bucket_fd)
{
	if (bucket_fd >= 0)
		close(bucket_fd);
}

static int xs_scan_bucket(struct xs_store *store,
			  int bucket_fd,
			  const struct in6_addr *nh6,
			  xs_store_scan_cb callback,
			  void *arg)
{
	DIR *directory;
	int duplicate_fd;
	int result = 0;

	duplicate_fd = dup(bucket_fd);
	if (duplicate_fd < 0)
		return -errno;

	directory = fdopendir(duplicate_fd);
	if (!directory) {
		close(duplicate_fd);
		return -errno;
	}

	for (;;) {
		struct dirent *entry;
		uint32_t local_id;

		errno = 0;
		entry = readdir(directory);
		if (!entry) {
			if (errno != 0)
				result = -errno;
			break;
		}

		if (entry->d_name[0] == '.') {
			if (xs_parse_temp_name(entry->d_name, &local_id) == 0 &&
			    unlinkat(bucket_fd, entry->d_name, 0) != 0 &&
			    errno != ENOENT) {
				result = -errno;
				break;
			}
			continue;
		}

		if (xs_parse_packet_name(entry->d_name, &local_id) != 0)
			continue;

		{
			struct stat status;

			if (fstatat(bucket_fd, entry->d_name, &status,
				    AT_SYMLINK_NOFOLLOW) != 0) {
				result = -errno;
				break;
			}
			if (!S_ISREG(status.st_mode))
				continue;

			xs_store_add_active(store, &status);
		}

		if (local_id >= store->next_id) {
			if (local_id == UINT32_MAX)
				store->next_id = 0;
			else if (store->next_id != 0)
				store->next_id = local_id + 1;
		}

		if (callback) {
			result = callback(nh6, local_id, arg);
			if (result)
				break;
		}
	}

	if (closedir(directory) != 0 && !result)
		result = -errno;
	return result;
}

/* Scan all nexthop buckets and rebuild the persistent packet index */
int xs_store_scan(struct xs_store *store, xs_store_scan_cb callback, void *arg)
{
	DIR *directory;
	int duplicate_fd;
	int result = 0;

	if (!store || store->active_fd < 0)
		return -EINVAL;

	store->stats.active_packets = 0;
	store->stats.active_logical_bytes = 0;
	store->stats.active_allocated_bytes = 0;
	store->stats.peak_active_packets = 0;
	store->stats.peak_logical_bytes = 0;
	store->stats.peak_allocated_bytes = 0;

	duplicate_fd = dup(store->active_fd);
	if (duplicate_fd < 0)
		return -errno;

	directory = fdopendir(duplicate_fd);
	if (!directory) {
		close(duplicate_fd);
		return -errno;
	}

	for (;;) {
		struct dirent *entry;
		struct in6_addr nh6;
		struct stat status;
		int bucket_fd = -1;

		errno = 0;
		entry = readdir(directory);
		if (!entry) {
			if (errno != 0)
				result = -errno;
			break;
		}

		if (entry->d_name[0] == '.')
			continue;

		if (xs_parse_bucket_name(entry->d_name, &nh6) != 0)
			continue;

		if (fstatat(store->active_fd, entry->d_name, &status,
			    AT_SYMLINK_NOFOLLOW) != 0) {
			result = -errno;
			break;
		}
		if (!S_ISDIR(status.st_mode))
			continue;

		result = xs_store_open_bucket(store, &nh6, &bucket_fd);
		if (result)
			break;

		result = xs_scan_bucket(store, bucket_fd, &nh6, callback, arg);
		xs_store_close_bucket(bucket_fd);
		if (result)
			break;
	}

	if (closedir(directory) != 0 && !result)
		result = -errno;
	return result;
}

int xs_store_allocate_id(struct xs_store *store, uint32_t *local_id)
{
	if (!store || !local_id)
		return -EINVAL;

	if (store->next_id == 0)
		return -ENOSPC;

	*local_id = store->next_id;
	if (store->next_id == UINT32_MAX)
		store->next_id = 0;
	else
		store->next_id++;

	return 0;
}

int xs_store_save(struct xs_store *store,
		  int bucket_fd,
		  uint32_t local_id,
		  const struct xs_record_header *header,
		  const unsigned char *packet,
		  size_t packet_len)
{
	struct xs_record_header disk_header;
	struct stat status;
	char temp_name[XS_TEMP_NAME_LEN + 1];
	char final_name[XS_FILE_NAME_LEN + 1];
	uint64_t start_ns;
	uint64_t write_start_ns;
	uint64_t sync_start_ns;
	uint64_t dir_sync_start_ns;
	uint64_t end_ns;
	int fd = -1;
	int result;
	bool renamed = false;

	if (!store || bucket_fd < 0 || !local_id || !header || !packet ||
	    packet_len < sizeof(struct ipv6hdr) || packet_len > SEG6_XS_PACKET_MAX)
		return -EINVAL;

	xs_temp_name(local_id, temp_name);
	xs_packet_name(local_id, final_name);

	start_ns = xs_now_ns();
	fd = openat(bucket_fd, temp_name,
		    O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;

	disk_header.upstream_id = htonl(header->upstream_id);
	disk_header.iif = htonl(header->iif);
	disk_header.flags = htonl(header->flags);

	write_start_ns = xs_now_ns();
	result = xs_write_all(fd, &disk_header, sizeof(disk_header));
	if (!result)
		result = xs_write_all(fd, packet, packet_len);
	store->stats.write_ns += xs_now_ns() - write_start_ns;
	if (result)
		goto out;

	sync_start_ns = xs_now_ns();
	if (fdatasync(fd) != 0)
		result = -errno;
	store->stats.file_sync_ns += xs_now_ns() - sync_start_ns;
	if (result)
		goto out;

	if (fstat(fd, &status) != 0) {
		result = -errno;
		goto out;
	}

	if (close(fd) != 0) {
		fd = -1;
		result = -errno;
		goto out;
	}
	fd = -1;

	result = xs_rename_noreplace(bucket_fd, temp_name,
				     bucket_fd, final_name);
	if (result)
		goto out;
	renamed = true;

	dir_sync_start_ns = xs_now_ns();
	if (fsync(bucket_fd) != 0)
		result = -errno;
	store->stats.dir_sync_ns += xs_now_ns() - dir_sync_start_ns;
	if (result)
		goto out;

	end_ns = xs_now_ns();
	store->stats.commit_count++;
	store->stats.committed_bytes += packet_len;
	store->stats.total_commit_ns += end_ns - start_ns;
	if (end_ns - start_ns > store->stats.max_commit_ns)
		store->stats.max_commit_ns = end_ns - start_ns;
	xs_store_add_active(store, &status);

	return 0;

out:
	if (fd >= 0)
		close(fd);
	if (!renamed)
		(void)unlinkat(bucket_fd, temp_name, 0);
	return result;
}

int xs_store_load(int bucket_fd,
		  uint32_t local_id,
		  struct xs_record_header *header,
		  unsigned char *packet,
		  size_t packet_capacity,
		  size_t *packet_len)
{
	struct xs_record_header disk_header;
	struct stat status;
	char name[XS_FILE_NAME_LEN + 1];
	size_t length;
	int fd;
	int result;

	if (bucket_fd < 0 || !local_id || !header || !packet || !packet_len)
		return -EINVAL;

	xs_packet_name(local_id, name);
	fd = openat(bucket_fd, name, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	if (fstat(fd, &status) != 0) {
		result = -errno;
		goto out;
	}

	if (status.st_size < (off_t)(sizeof(disk_header) + sizeof(struct ipv6hdr)) ||
	    status.st_size > (off_t)(sizeof(disk_header) + SEG6_XS_PACKET_MAX)) {
		result = -EINVAL;
		goto out;
	}

	length = (size_t)status.st_size - sizeof(disk_header);
	if (length > packet_capacity) {
		result = -EMSGSIZE;
		goto out;
	}

	result = xs_read_all(fd, &disk_header, sizeof(disk_header));
	if (!result)
		result = xs_read_all(fd, packet, length);
	if (result)
		goto out;

	header->upstream_id = ntohl(disk_header.upstream_id);
	header->iif = ntohl(disk_header.iif);
	header->flags = ntohl(disk_header.flags);
	*packet_len = length;

out:
	close(fd);
	return result;
}

/* Delete one persistent packet from its nexthop bucket */
int xs_store_delete(struct xs_store *store,
		    int bucket_fd,
		    uint32_t local_id)
{
	struct stat status;
	char name[XS_FILE_NAME_LEN + 1];

	if (!store || bucket_fd < 0 || !local_id)
		return -EINVAL;

	xs_packet_name(local_id, name);
	if (fstatat(bucket_fd, name, &status, AT_SYMLINK_NOFOLLOW) != 0)
		return -errno;
	if (!S_ISREG(status.st_mode))
		return -EINVAL;

	if (unlinkat(bucket_fd, name, 0) != 0)
		return -errno;

	xs_store_remove_active(store, &status);
	return 0;
}

/* Print accumulated persistent-storage latency and throughput statistics */
void xs_store_print_stats(const struct xs_store *store, FILE *stream)
{
	double mean_commit_us = 0.0;

	if (!store || !stream)
		return;

	if (store->stats.commit_count)
		mean_commit_us = (double)store->stats.total_commit_ns /
				 (double)store->stats.commit_count / 1000.0;

	fprintf(stream,
		"STORE_STATS commits=%" PRIu64
		" bytes=%" PRIu64
		" mean_commit_us=%.3f max_commit_us=%.3f"
		" write_ms=%.3f file_sync_ms=%.3f dir_sync_ms=%.3f"
		" active_packets=%" PRIu64
		" active_logical_bytes=%" PRIu64
		" active_allocated_bytes=%" PRIu64
		" peak_active_packets=%" PRIu64
		" peak_logical_bytes=%" PRIu64
		" peak_allocated_bytes=%" PRIu64 "\n",
		store->stats.commit_count,
		store->stats.committed_bytes,
		mean_commit_us,
		(double)store->stats.max_commit_ns / 1000.0,
		(double)store->stats.write_ns / 1000000.0,
		(double)store->stats.file_sync_ns / 1000000.0,
		(double)store->stats.dir_sync_ns / 1000000.0,
		store->stats.active_packets,
		store->stats.active_logical_bytes,
		store->stats.active_allocated_bytes,
		store->stats.peak_active_packets,
		store->stats.peak_logical_bytes,
		store->stats.peak_allocated_bytes);
}

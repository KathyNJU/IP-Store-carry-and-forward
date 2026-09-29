# Implementation

## Architecture

The prototype uses the following five-node topology:

```text
node1 -> node2 -> node3 -> node4 -> node5
server   headend   relay    egress   client
         End.XS    End.XS   End.XS
```

For QUIC transfers, node5 requests a file from node1. File DATA travels in the direction shown above.

Node2 inserts the SRH and executes the first local End.XS action. Node3 executes the intermediate action. Node4 executes the final action, removes the SRH, and forwards ordinary IPv6 traffic to node5. Reverse QUIC traffic follows ordinary IPv6 routes.

Custody transfers occur from node2 to node3 and from node3 to node4. 

## Persistence and confirmation

At an End.XS node, the kernel passes DATA to the local ContactManager through Generic Netlink. ContactManager assigns a local custody identifier and stores packet bytes and metadata in a `.pkt` record. Node3 and node4 send an upstream confirmation only after this commit. 

Node2 and node3 release their stored copies when a confirmation matches a waiting custody identifier and the expected downstream node identity. Node4 releases its copy after successful kernel acceptance of final IPv6 reinjection. This local event does not acknowledge receipt by node5 or its application.

Duplicates matching an active upstream custody record are recognized and confirmed again. After that record has been released, a later duplicate may be admitted as a new record.

## Contact scheduling and retransmission

Contact-plan entries have the following format:

```text
a contact +<start_s> +<end_s> <next_hop_ipv6> <rate_bps>
```

Intervals are `[start,end)`, relative to the shared monotonic epoch passed through `--epoch-monotonic-ns`.

Successful first transmissions and retransmissions consume contact capacity. Capacity accounting does not impose packet pacing.

The experiments configure a 10,000 ms confirmation timeout. This interval includes subsequent output queueing, downstream persistence, and confirmation return time. Expired records remain subject to contact availability and remaining capacity.

## QUIC profiles

The modified picoquic accepts a profile file through `-g`. Each entry contains:

```text
<peer_ipv6> <service_port> <initial_rtt_ms> <idle_timeout_ms>
```

For example, the server profile for the 4-second RTT reference case contains:

```text
fc00:5::1 4433 4000 150000
```

The prototype experiments use predefined endpoint profiles. A separate comparison of profile settings is outside the current evaluation.

The endpoints use ordinary IPv6 forwarding, but their picoquic implementation includes profile support and measurement instrumentation.

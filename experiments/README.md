# Experiments

## Test scenarios

Both experiments use five Linux network namespaces connected by virtual Ethernet links in one virtual machine:

```text
node1 -> node2 -> node3 -> node4 -> node5
server   headend   relay    egress   client
         End.XS    End.XS   End.XS
```

Node5 downloads a file from node1. Each configuration compares ordinary IPv6 forwarding (`plain`) with IPSNet (`ipsnet`). IPSNet runs the custom ContactManager on nodes2–4.

Only node2–node3 and node3–node4 receive added delay and bandwidth limits. Each direction has delay `T/4` and bandwidth `B`, where `T` is the nominal end-to-end RTT. Outer links have no additional shaping, and no random loss is configured. Both modes use the same picoquic executable, initial RTT `T`, and idle timeout of 150 s. The ContactManager confirmation timeout is 10 s.

**01: continuous connectivity.** Measures file completion time and goodput under five configurations:

| Case | RTT (s) | Bandwidth (Mbit/s) | File size (MiB) |
|---|---:|---:|---:|
| A | 0.1 | 1 | 5 |
| B | 1 | 1 | 5 |
| C | 4 | 1 | 5 |
| D | 4 | 0.25 | 5 |
| E | 4 | 1 | 1 |

**02: scheduled interruption.** Uses RTT 4 s, bandwidth 1 Mbit/s, and a 5 MiB file. Both directions of node3–node4 are blocked with `tc blackhole` queues from +20 s for 10, 30, or 60 s. Node3's outgoing contact plan follows the interruption. This experiment also measures retransmissions, signaling, received traffic volume, and logical storage peaks.

Each configuration and mode is repeated 10 times: **100 trials for 01 and 80 for 02**. Files contain repeated byte values 0–255.

## Script location

In the repository layout, the scripts are stored in `experiments/`:

```text
<workspace>/
  experiments/
    README.md
    test_connected.py
    test_interruption.py
```

The default workspace is `/home/host1/ipsnetdemo`. If using another location, update `BASE` near the top of both scripts. The output location is controlled by `WORK`, independently of the directory containing the scripts.

## Running the tests

Enter the script directory and check prerequisites:

```bash
cd /home/host1/ipsnetdemo/experiments
sudo python3 test_connected.py --check
sudo python3 test_interruption.py --check
```

Both checks should print `PREREQUISITES PASS`.

Run complete experiments **sequentially**, because they share the same namespaces:

```bash
sudo python3 test_connected.py
sudo python3 test_interruption.py
```

A successful trial prints `PASS`, its result directory, file completion time, and goodput.

The measured performance values may vary with the execution environment and are not used as pass/fail thresholds. The paper reports the reference measurements obtained in the evaluated environment.

## Finding the results

Default output locations are:

```text
/home/host1/ipsnetdemo/ivb-experiment-results/01-connected/<batch>/
/home/host1/ipsnetdemo/ivb-experiment-results/02-contact-interruption/<batch>/
```

| File within a batch | What to read |
|---|---|
| `<case>-rNN/result.json` | One trial: `metrics` contains measurements, `case_config` contains parameters, and `status` records the outcome. |
| `summary.json` | All individual trial results in one JSON array. |
| `statistics.json` | Grouped results: `cases → <case> → successful_transfer_metrics → <metric>` contains `n`, `mean`, `std`, `min`, and `max`. |
| `schedule.json`, `environment.txt` | Batch configuration and execution environment. |

For 01, read `metrics.fct_s` (seconds) and `metrics.goodput_mbps` (Mbit/s). For 02, the same object also contains:

- `server_quic_retrans_packets`
- `core_forward_received_mib`
- `confirmation_submission_kib`
- `cm_retransmission_submission_kib`
- `node2_peak_logical_storage_mib`
- `node3_peak_logical_storage_mib`

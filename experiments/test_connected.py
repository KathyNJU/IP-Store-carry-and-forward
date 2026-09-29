#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""01: continuously connected QUIC file transfer, plain IPv6 versus IPSNet.

Python 3.6+, standard library only; copy this file alone to the VM.
Read sections A-C first: test conditions, topology, and the test sequence.
The remaining sections group execution, validation, and reporting helpers.
No interruption or pacing is configured. UDP/Confirmation checks stay enabled.
Only compact results are retained after each trial, including failed trials.
"""
import argparse
import contextlib
import csv
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import statistics
import struct
import subprocess as sp
import sys
import time
from collections import Counter
from pathlib import Path


# A. EXPERIMENT SETTINGS: the five configurations included in the paper.
BASE = Path('/home/host1/ipsnetdemo')
IP, TC = '/usr/local/sbin/ip', '/usr/local/sbin/tc'
DEMO, CM = '/usr/local/bin/picoquicdemo', '/usr/local/sbin/contactmanager'
SRC = BASE / 'picoquic-master'
WORK = BASE / 'ivb-experiment-results'
EXPERIMENT = '01-connected'
LOCK_FILE = Path('/run/lock/ipsnet-ivb-experiments.lock')
DEFAULT_REPEATS = 10
PORT, MIB = 4433, 1048576
# Use the same fixed 10-second custody timeout in all comparison runs.
RTO_MS, IDLE_MS = 10000, 150000
QUEUE_LIMIT, CLIENT_LIMIT_S, DRAIN_LIMIT_S = 10000, 600, 180

# Nominal end-to-end RTT (ms), rate per core link (bit/s), file size (MiB).
TEST_SETTINGS = [
    (100,  1000000, 5),  # A: RTT comparison
    (1000, 1000000, 5),  # B: RTT comparison
    (4000, 1000000, 5),  # C: common reference
    (4000,  250000, 5),  # D: bandwidth comparison
    (4000, 1000000, 1),  # E: file-size comparison
]
CASES = [dict(name='%s-rtt%d-rate%dk-size%dm' % (mode, rtt, rate // 1000, size),
              mode=mode, rtt_ms=rtt, rate_bps=rate, file_mib=size,
              initial_rtt_ms=rtt, idle_ms=IDLE_MS)
         for rtt, rate, size in TEST_SETTINGS for mode in ('plain', 'ipsnet')]
NODES = ['node%d' % i for i in range(1, 6)]
SHAPED = {'23f': ('node2', 'n2-3'), '23r': ('node3', 'n3-2'),
          '34f': ('node3', 'n3-4'), '34r': ('node4', 'n4-3')}
RX = [('12f', 'node2', 'n2-1'), ('12r', 'node1', 'n1-2'),
      ('23f', 'node3', 'n3-2'), ('23r', 'node2', 'n2-3'),
      ('34f', 'node4', 'n4-3'), ('34r', 'node3', 'n3-4'),
      ('45f', 'node5', 'n5-4'), ('45r', 'node4', 'n4-5')]
COUNTER_PREFS = (10, 11, 12, 13, 99)


# B. TOPOLOGY: node1 (file server) -- node2 -- node3 -- node4 -- node5 (client).
def setup_topology(t):
    """Create fresh namespaces; only the two core links add delay and rate."""
    ensure_namespaces_free()
    for n in NODES:
        cmd([IP, 'netns', 'add', n])
        t.owned_names.append(n)
        cmd([IP, '-n', n, 'link', 'set', 'lo', 'up'])
        for key in ('all', 'default'):
            cmd(ns(n, ['sysctl', '-qw', 'net.ipv6.conf.%s.accept_dad=0' % key]))
    for i in range(1, 5):
        ta, tb = 'ivb%da%d' % (os.getpid(), i), 'ivb%db%d' % (os.getpid(), i)
        check(len(ta) <= 15 and len(tb) <= 15, 'Temporary interface name too long')
        cmd([IP, 'link', 'add', ta, 'type', 'veth', 'peer', 'name', tb])
        t.temporary_links.extend([ta, tb])
        for number, temporary, peer in ((i, ta, i + 1), (i + 1, tb, i)):
            n, d = 'node%d' % number, 'n%d-%d' % (number, peer)
            cmd([IP, 'link', 'set', temporary, 'netns', n])
            t.temporary_links.remove(temporary)
            cmd([IP, '-n', n, 'link', 'set', temporary, 'name', d])
            cmd([IP, '-n', n, 'link', 'set', d, 'mtu', '1500', 'up'])
            cmd([IP, '-n', n, '-6', 'addr', 'add',
                 '2001:db8:%d%d::%d/64' % (i, i + 1, number), 'dev', d, 'nodad'])
            cmd(ns(n, ['ethtool', '-K', d, 'gro', 'off', 'gso', 'off', 'tso', 'off']))
    for i, n in enumerate(NODES, 1):
        cmd([IP, '-n', n, '-6', 'addr', 'add', 'fc00:%d::1/128' % i, 'dev', 'lo', 'nodad'])
        if i in (2, 3, 4):
            cmd(ns(n, ['sysctl', '-qw', 'net.ipv6.conf.all.forwarding=1']))
            if t.mode == 'ipsnet':
                for d in ('all', 'default', 'lo', 'n%d-%d' % (i, i - 1), 'n%d-%d' % (i, i + 1)):
                    cmd(ns(n, ['sysctl', '-qw', 'net.ipv6.conf.%s.seg6_enabled=1' % d]))
        for peer in (i - 1, i + 1):
            if 1 <= peer <= 5:
                cmd([IP, '-n', n, '-6', 'route', 'replace', 'fc00:%d::1/128' % peer,
                     'via', '2001:db8:%d%d::%d' % (min(i, peer), max(i, peer), peer),
                     'dev', 'n%d-%d' % (i, peer)])
    setup_routes(t.mode)
    t.pinned = pin_neighbours()
    t.save_json('state/pinned-neighbours.json', t.pinned)
    for n, d in [('node1', 'n1-2'), ('node5', 'n5-4')]:
        # Software checksums allow strict receiver-PCAP verification.
        cmd(ns(n, ['ethtool', '-K', d, 'tx', 'off']))
        output = cmd(ns(n, ['ethtool', '-k', d]))
        t.save('logs/%s-offloads.txt' % n, output)
        check('tx-checksumming: off' in output, 'TX checksum offload still enabled')
    for n, d in SHAPED.values():
        # Four one-way delays per RTT: two core links in each direction.
        cmd(ns(n, [TC, 'qdisc', 'replace', 'dev', d, 'root', 'handle', '10:', 'netem',
                   'delay', str(t.case['rtt_ms'] / 4.0) + 'ms', 'rate',
                   str(t.case['rate_bps']) + 'bit', 'limit', str(QUEUE_LIMIT)]))
        install_egress_counters(n, d)
    # Keep the original open-queue configuration, without a link-gating state machine.
    for n, d in [('node3', 'n3-4'), ('node4', 'n4-3')]:
        cmd(ns(n, [TC, 'qdisc', 'replace', 'dev', d, 'parent', '10:1',
                   'handle', '20:', 'pfifo', 'limit', str(QUEUE_LIMIT)]))
    t.record_network_state('setup')


def setup_routes(mode):
    """Select ordinary forwarding or the three End.XS segments directly."""
    if mode == 'ipsnet':
        for i in (2, 3, 4):
            cmd([IP, '-n', 'node%d' % i, '-6', 'route', 'add', 'fc01:%d:0:0:100::/80' % i,
                 'encap', 'seg6local', 'action', 'End.XS', 'nh6', 'fc00:%d::1' % (i + 1),
                 'dev', 'n%d-%d' % (i, i + 1)])
        cmd([IP, '-n', 'node2', '-6', 'route', 'add', 'fc00:5::1/128',
             'encap', 'seg6', 'mode', 'inline', 'segs',
             'fc01:2:0:0:100::,fc01:3:0:0:100::,fc01:4:0:0:100::', 'dev', 'n2-3'])
    else:
        for i in (2, 3, 4):
            cmd([IP, '-n', 'node%d' % i, '-6', 'route', 'replace', 'fc00:5::1/128',
                 'via', '2001:db8:%d%d::%d' % (i, i + 1, i + 1), 'dev', 'n%d-%d' % (i, i + 1)])
    # The client request and QUIC ACKs return by ordinary IPv6 in both modes.
    for i in (2, 3, 4, 5):
        args = [IP, '-n', 'node%d' % i, '-6', 'route', 'replace', 'fc00:1::1/128',
                'via', '2001:db8:%d%d::%d' % (i - 1, i, i - 1), 'dev', 'n%d-%d' % (i, i - 1)]
        cmd(args + (['src', 'fc00:5::1'] if i == 5 else []))
    cmd([IP, '-n', 'node1', '-6', 'route', 'replace', 'fc00:5::1/128',
         'via', '2001:db8:12::2', 'dev', 'n1-2', 'src', 'fc00:1::1'])


# C. TEST SEQUENCE: one case, then the full list of repeated cases.
def run_case(case, repeat, suite):
    t = Trial(case, repeat, suite)
    try:
        print('  [1/4] Build topology and prepare the file', flush=True)
        setup_topology(t)
        t.prepare_files()
        print('  [2/4] Start captures, ContactManagers, and the QUIC server', flush=True)
        t.start_services()
        print('  [3/4] Download one file; wait for completion and custody release', flush=True)
        t.transfer_file()
        print('  [4/4] Validate file, checksums, custody, and link accounting', flush=True)
        validate_trial(t)
    except Exception as exc:
        t.result.update(status='FAIL', validation_status='FAIL',
                        failure_kind='harness_or_integrity', error=str(exc))
        if isinstance(exc, sp.CalledProcessError):
            t.result['error'] += '\n' + str(exc.output)
        t.diagnose_failure()
    except KeyboardInterrupt:
        t.result.update(status='INTERRUPTED', validation_status='INCOMPLETE',
                        failure_kind='interrupted', error='Interrupted by user or signal')
        t.diagnose_failure()
        raise
    finally:
        t.cleanup()
        t.save_result()
    return t.result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', choices=['all'] + [c['name'] for c in CASES], default='all')
    parser.add_argument('--repeats', type=int, default=DEFAULT_REPEATS)
    parser.add_argument('--list', '--dry-run', dest='list_cases', action='store_true')
    parser.add_argument('--check', action='store_true', help='Read-only prerequisite check')
    args = parser.parse_args()
    check(args.repeats > 0, '--repeats must be positive')
    selected = [c for c in CASES if args.case == 'all' or c['name'] == args.case]
    if args.list_cases:
        print(json.dumps(dict(experiment=EXPERIMENT, repeats=args.repeats,
                              planned_trials=len(selected) * args.repeats, cases=selected), indent=2))
        return 0
    preflight(selected)
    if args.check:
        print('PREREQUISITES PASS (read-only; no experimental validation performed)')
        return 0
    check(os.geteuid() == 0, 'Run with sudo python3 ' + Path(__file__).name)
    def terminate(signum, frame):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, terminate)
    with experiment_lock():
        preflight(selected)
        suite = WORK / EXPERIMENT / (EXPERIMENT + '-' + time.strftime('%Y%m%d-%H%M%S') + '-' + str(os.getpid()))
        suite.mkdir(parents=True)
        (suite / 'environment.txt').write_text(cmd(['uname', '-a']) + cmd(['lscpu']) + cmd(['df', '-h', str(suite)]))
        write_json(suite / 'schedule.json', dict(experiment=EXPERIMENT, cases=selected,
                   repeats=args.repeats, order='Declared order on odd repeats; reversed on even repeats'))
        print('EXPERIMENT RESULTS: ' + str(suite), flush=True)
        completed = 0
        try:
            for repeat in range(1, args.repeats + 1):
                # Alternate execution order to avoid always testing plain first.
                order = selected if repeat % 2 else list(reversed(selected))
                for case in order:
                    check_free_space(case)
                    print('\nTEST %d/%d: %s, repeat %d/%d' %
                          (completed + 1, len(selected) * args.repeats, case['name'], repeat, args.repeats), flush=True)
                    result = run_case(case, repeat, suite)
                    completed += 1
                    summarize_suite(suite, selected, args.repeats)
                    check(not result.get('cleanup_errors'), 'Cleanup incomplete; stop and preserve evidence')
        except BaseException as exc:
            write_json(suite / 'suite-stop.json', dict(reason=str(exc), exception=type(exc).__name__))
            raise
        finally:
            results = summarize_suite(suite, selected, args.repeats)
        return 0 if len(results) == len(selected) * args.repeats and all(r['status'] == 'PASS' for r in results) else 1


# D. EXECUTION HELPERS: resource ownership, services, sampling, and cleanup.
class Trial:
    """Own only this trial's resources; no mutable per-case global variables."""
    def __init__(self, case, repeat, suite):
        self.case, self.mode = dict(case), case['mode']
        self.size = int(case['file_mib']) * MIB
        self.name = '%s-r%02d' % (case['name'], repeat)
        self.run = suite / self.name
        for directory in ('logs', 'state', 'store', 'pcap', 'server-root', 'client-out', 'profiles', 'plans'):
            (self.run / directory).mkdir(parents=True, exist_ok=True)
        self.result = dict(case=case['name'], run=self.name, repeat=repeat, experiment=EXPERIMENT,
                           mode=self.mode, file_bytes=self.size, case_config=dict(case), status='FAIL',
                           validation_status='INCOMPLETE', handshake_success=None)
        self.children, self.handles, self.owned_names, self.temporary_links = [], [], [], []
        self.captures, self.cmproc, self.snapshots, self.window = {}, {}, {}, {}
        self.client = self.server = self.sample_file = None
        self.pinned, self.epoch = [], 0

    def save(self, name, text):
        (self.run / name).write_text(text)

    def save_json(self, name, value):
        write_json(self.run / name, value)

    def spawn(self, node, args, log):
        handle = open(str(self.run / log), 'w')
        self.handles.append(handle)
        process = sp.Popen(ns(node, args), stdout=handle, stderr=sp.STDOUT)
        self.children.append(process)
        return process

    def ready(self, process, log, marker):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            check(process.poll() is None, 'Early process exit: ' + log)
            if marker in (self.run / log).read_text():
                return
            time.sleep(.05)
        raise RuntimeError('Not ready: ' + log)

    def prepare_files(self):
        block = bytes(bytearray(range(256))) * 4096
        with open(str(self.run / 'server-root/ipsnet-profile.bin'), 'wb') as output:
            for unused in range(self.size // len(block)):
                output.write(block)
        for role, peer in [('server', 5), ('client', 1)]:
            self.save('profiles/' + role + '.conf', 'fc00:%d::1 %d %d %d\n' %
                      (peer, PORT, self.case['initial_rtt_ms'], self.case['idle_ms']))
        if self.mode == 'ipsnet':
            self.sample_file = open(str(self.run / 'storage.csv'), 'w', newline='')
            self.writer = csv.DictWriter(self.sample_file, fieldnames=[
                'node', 'mono_start', 'mono_end', 'relative_s', 'packets', 'logical', 'allocated', 'vanished', 'scan_ms'])
            self.writer.writeheader()

    def start_services(self):
        for tag, node, dev in RX:
            log = 'logs/' + tag + '-capture.log'
            process = self.spawn(node, ['tcpdump', '--immediate-mode', '-U', '-B', '4096', '-s', '0',
                '-Q', 'in', '-i', dev, '-w', self.run / 'pcap' / (tag + '.pcap'), 'ip6'], log)
            self.captures[tag] = process
            self.ready(process, log, 'listening on')
        self.epoch = time.monotonic() + 20
        metadata = dict(self.case, epoch=self.epoch, file_bytes=self.size,
                        nominal_rtt_ms=self.case['rtt_ms'], delay_ms=self.case['rtt_ms'] / 4.0,
                        confirmation_timeout_ms=RTO_MS, client_timeout_s=CLIENT_LIMIT_S,
                        neighbour_mode='permanent_underlay_both_directions',
                        accounting='connected_clsact_root_receiver_v3', kernel=cmd(['uname', '-a']).strip(),
                        demo_sha256=digest(Path(DEMO)), script_sha256=digest(Path(__file__).resolve()))
        if self.mode == 'ipsnet':
            metadata['cm_sha256'] = digest(Path(CM))
            for i in (2, 3, 4):
                node = 'node%d' % i
                self.save('plans/' + node + '.txt', 'a contact +0 +1000 fc00:%d::1 %d\n' % (i + 1, self.case['rate_bps']))
                process = self.spawn(node, ['stdbuf', '-oL', '-eL', CM,
                    '--store-dir', self.run / 'store' / node, '--contact-plan', self.run / 'plans' / (node + '.txt'),
                    '--local-address', 'fc00:%d::1' % i, '--epoch-monotonic-ns', str(int(self.epoch * 1e9)),
                    '--confirmation-timeout-ms', str(RTO_MS), '--verbose'], 'logs/' + node + '-cm.log')
                self.cmproc[node] = process

            for node, process in self.cmproc.items():
                log = 'logs/' + node + '-cm.log'
                self.ready(process, log, 'contactManager ready:')

                # Verify the actual socket setting before starting QUIC.
                matches = re.findall(
                    r'^Netlink RX buffer: requested=(\d+) actual=(\d+) method=(SO_RCVBUFFORCE|SO_RCVBUF)$',
                    (self.run / log).read_text(), re.M)
                check(len(matches) == 1,
                      node + ': missing/duplicate RX buffer report')

                requested, actual, method = matches[0]
                info = dict(requested=int(requested),
                            actual=int(actual), method=method)
                self.result.setdefault('netlink_rx_buffers', {})[node] = info

                check(info['requested'] == 4 * MIB and
                      info['actual'] >= 2 * info['requested'],
                      node + ': Netlink RX buffer does not meet the 4 MiB request')

            metadata['netlink_rx_buffers'] = self.result['netlink_rx_buffers']

        self.save_json('state/config.json', metadata)
        self.server = self.spawn('node1', self.quic_args('server') + [
            '-c', SRC / 'certs/cert.pem', '-k', SRC / 'certs/key.pem', '-w', self.run / 'server-root',
            '-p', str(PORT), '-1'], 'logs/server.log')
        self.ready(self.server, 'logs/server.log', 'Waiting for packets.')
        check(time.monotonic() < self.epoch, 'Setup missed common epoch')

    def quic_args(self, role):
        # -0 disables UDP GSO. Fresh per-trial ticket paths avoid session reuse.
        return ['stdbuf', '-oL', '-eL', DEMO, '-S', SRC, '-0', '-m', '1280',
                '-g', self.run / 'profiles' / (role + '.conf'),
                '-T', self.run / 'state' / (role + '-ticket.bin'),
                '-N', self.run / 'state' / (role + '-token.bin'),
                '-F', self.run / (role + '-perf.csv')]

    def transfer_file(self):
        sleep_until(self.epoch - 5)
        self.measurement_boundary('initial')
        sleep_until(self.epoch + 1)
        check(time.monotonic() < self.epoch + 1.5, 'Missed client launch schedule')
        self.client = self.spawn('node5', self.quic_args('client') + [
            '-t', SRC / 'certs/test-ca.crt', '-n', 'test.example.com', '-o', self.run / 'client-out',
            'fc00:1::1', str(PORT), 'ipsnet-profile.bin'], 'logs/client.log')
        self.wait_for_completion()
        self.result['client_os_rc'] = self.client.poll()
        self.result['server_natural_exit'] = self.server.poll()
        if self.server.poll() is None:
            stop(self.server)
        for node, process in self.cmproc.items():
            check(stop(process) == 0, 'ContactManager abnormal exit: ' + node)
        self.sample_storage()
        self.measurement_boundary('final')
        self.record_network_state('final')
        for tag, process in self.captures.items():
            check(stop(process) == 0, 'tcpdump abnormal exit: ' + tag)
            text = (self.run / 'logs' / (tag + '-capture.log')).read_text()
            check(re.search(r'^0 packets dropped by kernel$', text, re.M), 'Capture dropped packets: ' + tag)

    def wait_for_completion(self):
        next_sample, finished, quiet = 0, None, None
        while True:
            now = time.monotonic()
            for node, process in self.cmproc.items():
                check(process.poll() is None, 'ContactManager exited: ' + node)
            if self.client.poll() is None and now > self.epoch + 1 + CLIENT_LIMIT_S:
                self.result['client_timeout'] = True
                stop(self.client, signal.SIGTERM)
            if self.client.poll() is not None and finished is None:
                finished = time.monotonic()
            if now >= next_sample:
                active = self.sample_storage()
                next_sample = time.monotonic() + 1
                # Query queues only when both endpoints have exited, not during transfer.
                drained = (self.client.poll() is not None and self.server.poll() is not None
                           and active == 0 and queues_empty())
                quiet = (quiet or time.monotonic()) if drained else None
            if quiet is not None and time.monotonic() - quiet >= 4:
                return
            if finished is not None and time.monotonic() - finished > DRAIN_LIMIT_S:
                self.result['drain_timeout'] = True
                return
            time.sleep(.1)

    def sample_storage(self):
        if self.mode == 'plain':
            return 0
        total = 0
        for node in self.cmproc:
            begin = time.monotonic()
            row = scan(self.run / 'store' / node)
            row.update(node=node, mono_start=begin, mono_end=time.monotonic(), relative_s=begin - self.epoch)
            self.writer.writerow(row)
            total += row['packets']
        self.sample_file.flush()
        return total

    def counter_snapshot(self, tag):
        states = {}
        for link, (node, dev) in SHAPED.items():
            root = cmd(ns(node, [TC, '-s', 'qdisc', 'show', 'dev', dev]))
            egress = cmd(ns(node, [TC, '-s', 'filter', 'show', 'dev', dev, 'egress']))
            self.save('logs/%s-%s-%s-tc.txt' % (tag, node, dev), root)
            self.save('logs/%s-%s-%s-egress.txt' % (tag, node, dev), egress)
            states[link] = dict(root=parse_root(root), egress=parse_egress(egress))
        self.save_json('state/' + tag + '-network-snapshot.json', dict(links=states))
        return states

    def measurement_boundary(self, tag):
        before = self.counter_snapshot(tag + '-before')
        end = 'start' if tag == 'initial' else 'end'
        self.window['wall_' + end] = time.time()
        self.window['mono_' + end] = time.monotonic()
        self.snapshots[tag] = self.counter_snapshot(tag)
        check(same_quiet_counters(before, self.snapshots[tag]), 'Counters changed across ' + tag + ' boundary')
        self.save_json('state/audit-window.json', self.window)
        if tag == 'final':
            check(abs((self.window['wall_end'] - self.window['mono_end']) -
                      (self.window['wall_start'] - self.window['mono_start'])) < .05,
                  'Realtime clock shifted across measurement window')

    def record_network_state(self, tag, strict=True):
        neighbours, errors = {}, []
        for node in self.owned_names:
            for suffix, args in [('routes.txt', ['-d', '-6', 'route', 'show', 'table', 'all']),
                                 ('neigh.json', ['-j', '-6', 'neigh', 'show'])]:
                try:
                    output = cmd([IP, '-n', node] + args)
                    self.save('logs/%s-%s-%s' % (tag, node, suffix), output)
                    if suffix == 'neigh.json':
                        neighbours[node] = json.loads(output)
                except Exception as exc:
                    if strict:
                        raise
                    errors.append(node + ': ' + str(exc))
        if strict:
            verify_neighbours(self.pinned, neighbours)
        elif errors:
            self.result['diagnostic_errors'] = errors

    def diagnose_failure(self):
        if self.owned_names:
            try:
                self.record_network_state('failure', strict=False)
            except Exception as exc:
                self.result['diagnostic_error'] = str(exc)

    def cleanup(self):
        errors = []
        # Attempt every cleanup step even if an earlier command fails.
        for process in reversed(self.children):
            try:
                if process.poll() is None:
                    stop(process)
            except Exception as exc:
                errors.append('Process %s: %s' % (process.pid, exc))
        for handle in self.handles + ([self.sample_file] if self.sample_file else []):
            try:
                handle.close()
            except Exception as exc:
                errors.append('Log close: ' + str(exc))
        for node in self.owned_names:
            try:
                cmd([IP, 'netns', 'del', node])
            except Exception as exc:
                errors.append('Namespace %s: %s' % (node, exc))
        try:
            remaining = namespace_names()
            errors += ['Owned namespace remains: ' + n for n in self.owned_names if n in remaining]
            root_links = {x['ifname'] for x in json.loads(cmd([IP, '-j', 'link', 'show']))}
            for link in self.temporary_links:
                if link in root_links:
                    try:
                        cmd([IP, 'link', 'del', link])
                    except Exception as exc:
                        errors.append('Temporary link %s: %s' % (link, exc))
        except Exception as exc:
            errors.append('Cleanup verification: ' + str(exc))
        self.result['cleanup_errors'] = errors
        if errors:
            self.result.update(status='FAIL', validation_status='FAIL', failure_kind='cleanup')
            self.result['error'] = self.result.get('error', '') + '; ' + '; '.join(errors)

    def save_result(self):
        log = self.run / 'logs/client.log'
        if self.client is not None and log.exists():
            self.result['handshake_success'] = verified_handshake(log.read_text(errors='replace'))
        self.result['process_exit_codes'] = dict(
            client=self.client.poll() if self.client else None, server=self.server.poll() if self.server else None,
            contactmanagers={n: p.poll() for n, p in self.cmproc.items()},
            captures={n: p.poll() for n, p in self.captures.items()})

        # Preserve the original error and add the specific Netlink cause.
        cm_errors = {}
        for node in self.cmproc:
            path = self.run / 'logs' / (node + '-cm.log')
            try:
                lines = path.read_text(errors='replace').splitlines()
            except OSError as exc:
                self.result.setdefault('diagnostic_errors', []).append(
                    node + ': cannot read CM log: ' + str(exc))
                continue

            found = [s for s in lines if s.startswith((
                'Netlink receive failed:',
                'Netlink RX buffer insufficient:',
                'Generic Netlink open failed:'))]
            if found:
                cm_errors[node] = found

        if cm_errors:
            self.result['contactmanager_errors'] = cm_errors
            if self.result['status'] != 'INTERRUPTED':
                self.result.update(status='FAIL', validation_status='FAIL')
                detail = '; '.join(
                    node + ': ' + line
                    for node, lines in sorted(cm_errors.items())
                    for line in lines)

                if self.result.get('failure_kind') != 'cleanup':
                    self.result['failure_kind'] = (
                        'netlink_buffer_config'
                        if 'RX buffer insufficient:' in detail
                        else 'netlink_open'
                        if 'Generic Netlink open failed:' in detail
                        else 'netlink_enobufs'
                        if 'No buffer space available' in detail
                        else 'contactmanager_netlink')

                self.result['error'] = (
                    self.result.get('error') or '') + '; ' + detail

        self.result = compact_result(self)
        self.save_json('result.json', self.result)
        print('%s %s %s' % (self.result['status'], self.name, self.run), flush=True)
        if self.result['status'] == 'PASS':
            print('FCT=%.6fs goodput=%.6fMbps' % (self.result['fct_s'], self.result['goodput_mbps']), flush=True)
        elif self.result.get('error') or self.result.get('protocol_issues'):
            print(self.result.get('error') or '; '.join(self.result['protocol_issues']), flush=True)
        prune_trial_files(self)


# E. RESULT VALIDATION: application completion first, then custody and link evidence.
def validate_trial(t):
    issues = validate_application(t)
    pcaps = {tag: read_pcap(t.run / 'pcap' / (tag + '.pcap'),
                           since=t.window['wall_start'], until=t.window['wall_end']) for tag, node, dev in RX}
    t.result['pcap'] = {tag: value[0] for tag, value in pcaps.items()}
    check(pcaps['45f'][0]['data'] > 0, 'No final DATA')
    check(pcaps['45f'][0]['srh'] == 0, 'SRH remains on the final IPv6 link')
    check(set(pcaps['45f'][2]) <= set(pcaps['12f'][2]), 'Unexplained final UDP contents')
    check(not pcaps['12r'][0]['confirm'], 'Unexpected Confirmation to node1')
    stats = {}
    if t.mode == 'plain':
        check(all(p[0]['srh'] == p[0]['confirm'] == 0 for p in pcaps.values()), 'Plain mode used SRH/custody')
        check(all(pcaps[k][2] == pcaps['12f'][2] for k in ('23f', '34f', '45f')), 'Plain path lost/duplicated DATA')
    else:
        stats = {node: analyze_cm(t.run, node, pcaps) for node in t.cmproc}
        t.result['custody'] = stats
        count = lambda node, key: int(stats[node]['cm'][key])
        check(pcaps['12f'][0]['data'] == count('node2', 'received'), 'node2 input count')
        for link, upstream, downstream in [('23f', 'node2', 'node3'), ('34f', 'node3', 'node4')]:
            check(pcaps[link][0]['data'] == count(downstream, 'received') + count(downstream, 'duplicate_packets'), downstream + ' input count')
            check(pcaps[link][0]['srh'] == pcaps[link][0]['data'], 'Missing/extra SRH: ' + link)
            check(pcaps[link][0]['data'] == count(upstream, 'first_transmissions') + count(upstream, 'retransmissions'), 'Unexplained loss: ' + link)
        check(pcaps['45f'][0]['data'] == count('node4', 'first_transmissions'), 'Final forwarding count')
        check(pcaps['23r'][0]['confirm'] == count('node3', 'confirmations_sent'), 'C32 count')
        check(pcaps['34r'][0]['confirm'] == count('node4', 'confirmations_sent'), 'C43 count')
    accounting = audit_network(t.mode, pcaps, t.snapshots, t.run, stats)
    t.result['network_accounting'] = accounting
    t.save_json('state/network-accounting.json', accounting)
    check(not accounting['errors'], 'Network accounting failed: ' + '; '.join(accounting['errors']))
    add_measurement_metrics(t.result, pcaps, stats)
    t.result.update(validation_status='PASS', protocol_issues=issues,
                    status=('TIMEOUT' if t.result.get('client_timeout') else 'PROTOCOL_FAIL') if issues else 'PASS',
                    failure_kind='protocol' if issues else None)


def validate_application(t):
    result, issues = t.result, []
    logs = {role: (t.run / 'logs' / (role + '.log')).read_text() for role in ('client', 'server')}
    clientlog = logs['client']
    result['handshake_success'] = verified_handshake(clientlog)
    check(not result.get('drain_timeout'), 'Queues/storage failed to drain')
    if not result['handshake_success']:
        issues.append('Verified handshake not completed')
    if result.get('client_timeout'):
        issues.append('Client reached experiment deadline')
    result['termination'] = dict(client_os_rc=result['client_os_rc'], server_natural_exit=result['server_natural_exit'],
        client_deadline_exceeded=bool(result.get('client_timeout')), client_log_tail=clientlog.splitlines()[-15:],
        server_log_tail=logs['server'].splitlines()[-15:])
    for role, key in [('client', 'client_os_rc'), ('server', 'server_natural_exit')]:
        rc = result[key]
        check(rc is None or rc >= 0 or (role == 'client' and result.get('client_timeout')), role + ' terminated by unexpected signal')
        if rc != 0 or role.title() + ' exit with code = 0' not in logs[role]:
            issues.append(role + ' did not report successful natural completion')
    output = t.run / 'client-out/ipsnet-profile.bin'
    actual_size = output.stat().st_size if output.is_file() else 0
    result.update(received_file_bytes=actual_size, source_sha256=digest(t.run / 'server-root/ipsnet-profile.bin'),
                  received_sha256=digest(output) if output.is_file() else None)
    check(actual_size <= t.size, 'Received file exceeds requested size')
    if actual_size == t.size:
        check(result['source_sha256'] == result['received_sha256'], 'File hash mismatch')
    else:
        issues.append('File transfer incomplete')
    start = re.findall(r'^BENCH_CONN_START mono_us=(\d+)$', clientlog, re.M)
    ends = re.findall(r'^BENCH_FILE_COMPLETE mono_us=(\d+) stream_id=0 bytes=(\d+)$', clientlog, re.M)
    check(len(start) == 1 and len(ends) <= 1, 'Missing/ambiguous connection/completion events')
    if not ends or int(ends[0][1]) != t.size:
        issues.append('No complete application FIN')
    if ends:
        check(int(ends[0][1]) == actual_size, 'FIN byte count differs from received file')
        check(int(ends[0][0]) > int(start[0]), 'Invalid FCT timestamps')
    if actual_size == t.size and ends and int(ends[0][1]) == t.size:
        fct = (int(ends[0][0]) - int(start[0])) / 1e6
        result.update(fct_s=fct, goodput_mbps=t.size * 8 / fct / 1e6, sha256=result['received_sha256'])
    for role, peer in [('client', 1), ('server', 5)]:
        expected = ('TRANSPORT_PROFILE_APPLIED role=%s peer=fc00:%d::1 service_port=%d '
                    'initial_rtt_us=%d idle_timeout_ms=%d') % (role, peer, PORT, t.case['initial_rtt_ms'] * 1000, t.case['idle_ms'])
        check(logs[role].splitlines().count(expected) == 1 and 'TRANSPORT_PROFILE_MISS' not in logs[role], 'Profile mismatch: ' + role)
        perf = t.run / (role + '-perf.csv')
        rows = []
        if perf.exists():
            with open(str(perf), newline='') as source:
                rows = list(csv.DictReader(source, skipinitialspace=True))
        check(len(rows) <= 1, 'Ambiguous performance rows: ' + role)
        if rows:
            row = {k.strip(): v.strip() for k, v in rows[0].items() if k is not None}
            check(all(k in row for k in ('pkt_sent', 'retrans.', 'spurious')), 'Unexpected perf schema')
            check(row.get('is_client') == ('1' if role == 'client' else '0'), 'Performance role mismatch')
            result[role + '_performance'] = row
        else:
            check(bool(issues), 'Missing performance row on successful transfer: ' + role)
            result[role + '_performance_unavailable'] = True
    return issues


# Small helpers used by the visible experiment sequence and the Trial class.
def write_json(path, value):
    path.write_text(json.dumps(value, indent=2))


def namespace_names():
    return {line.split()[0] for line in cmd([IP, 'netns', 'list']).splitlines() if line.strip()}


def ensure_namespaces_free():
    check(not (namespace_names() & set(NODES)), 'node1..node5 already exist; preserve and clean the previous test first')


def verified_handshake(text):
    return any('Connection established.' in line and 'verified: 1' in line for line in text.splitlines())


def sleep_until(deadline):
    while time.monotonic() < deadline:
        time.sleep(min(.1, max(0, deadline - time.monotonic())))


def queues_empty():
    for node, dev in SHAPED.values():
        text = cmd(ns(node, [TC, '-s', 'qdisc', 'show', 'dev', dev]))
        backlogs = re.findall(r'backlog\s+\S+\s+(\d+)p', text)
        check(bool(backlogs) and 'qdisc netem 10:' in text, 'Cannot read netem backlog')
        if any(int(value) for value in backlogs):
            return False
    return True


def preflight(selected):
    os.environ['LC_ALL'] = 'C'
    executables = [IP, TC, DEMO] + ([CM] if any(c['mode'] == 'ipsnet' for c in selected) else [])
    for path in executables:
        check(Path(path).is_file() and os.access(path, os.X_OK), 'Missing executable: ' + path)
    for name in ('ethtool', 'tcpdump', 'stdbuf', 'sysctl'):
        check(shutil.which(name) is not None, 'Missing command: ' + name)
    for name in ('cert.pem', 'key.pem', 'test-ca.crt'):
        check((SRC / 'certs' / name).is_file(), 'Missing certificate: ' + name)
    binary = Path(DEMO).read_bytes()
    check(b'BENCH_CONN_START' in binary and b'BENCH_FILE_COMPLETE' in binary, 'Install picoquicdemo with both timestamp markers first')
    # Reject an old ContactManager binary before creating the topology.
    if any(c['mode'] == 'ipsnet' for c in selected):
        check(b'Netlink RX buffer: requested=' in Path(CM).read_bytes(),
              'Rebuild and install ContactManager with the Netlink RX buffer fix')
    for case in selected:
        check(case['file_mib'] > 0 and int(case['file_mib']) == case['file_mib'], 'File size must be whole MiB')
        check(all(case[key] > 0 for key in ('rtt_ms', 'rate_bps', 'initial_rtt_ms', 'idle_ms')), 'Invalid case parameters')
        check_free_space(case)
    ensure_namespaces_free()


# F. BASIC HELPERS: commands, processes, files, and storage scans.


def cmd(a):
    return sp.check_output([str(x) for x in a], stderr=sp.STDOUT,
                           universal_newlines=True, timeout=30)


def ns(n, a):
    return [IP, 'netns', 'exec', n] + [str(x) for x in a]


def check(ok, text):
    if not ok:
        raise RuntimeError(text)


def digest(p):
    h = hashlib.sha256()
    with open(str(p),'rb') as f:
        for b in iter(lambda: f.read(1048576), b''):
            h.update(b)
    return h.hexdigest()


def stop(p, sig=signal.SIGINT):
    if p.poll() is None:
        p.send_signal(sig)
    try:
        return p.wait(timeout=10)
    except sp.TimeoutExpired:
        p.kill()
        p.wait()
        return -999


def fields(line):
    return dict(re.findall(r'(\w+)=([^\s]+)',line))


def addr(b):
    return socket.inet_ntop(socket.AF_INET6,b)


def checksum(b):
    if len(b) & 1:
        b += b'\0'
    n = sum(struct.unpack('!%dH' % (len(b)//2),b))
    while n >> 16:
        n = (n & 65535) + (n >> 16)
    return n


def scan(root):
    out = {'packets':0,'logical':0,'allocated':0,'vanished':0}
    start = time.monotonic()
    active = root / 'active'
    if active.exists():
        with os.scandir(str(active)) as buckets:
            for bucket in buckets:
                if not bucket.is_dir(follow_symlinks=False):
                    continue
                with os.scandir(bucket.path) as entries:
                    for ent in entries:
                        if not ent.name.endswith('.pkt'):
                            continue
                        try:
                            st = ent.stat(follow_symlinks=False)
                        except FileNotFoundError:
                            out['vanished'] += 1
                            continue
                        out['packets'] += 1
                        out['logical'] += st.st_size
                        out['allocated'] += st.st_blocks * 512
    out['scan_ms'] = (time.monotonic()-start)*1000
    return out


@contextlib.contextmanager
def experiment_lock():
    # All five experiment scripts use this inode; never unlink the lock file.
    import fcntl
    fd = os.open(str(LOCK_FILE), os.O_CREAT | os.O_RDWR |
                 getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RuntimeError('Another IV-B experiment holds '+str(LOCK_FILE))
        yield
    finally:
        os.close(fd)


def check_free_space(case):
    # Stop before a new trial; never reclaim or overwrite previous evidence.
    required = max(1073741824, int(case['file_mib']) * 1048576 * 64)
    free = shutil.disk_usage(str(BASE)).free
    check(free >= required, 'Insufficient disk space: free=%d required=%d' %
          (free, required))


# G. NETWORK HELPERS: neighbours, counter snapshots, and connected-path audits.


def pin_neighbours():
    expected = []
    for i in range(1, 5):
        a, b = 'node%d' % i, 'node%d' % (i+1)
        da, db = 'n%d-%d' % (i,i+1), 'n%d-%d' % (i+1,i)
        ma = json.loads(cmd([IP,'-n',a,'-j','link','show','dev',da]))[0]['address']
        mb = json.loads(cmd([IP,'-n',b,'-j','link','show','dev',db]))[0]['address']
        for n,d,peer,mac in ((a,da,i+1,mb),(b,db,i,ma)):
            target = '2001:db8:%d%d::%d' % (i,i+1,peer)
            cmd([IP,'-n',n,'-6','neigh','replace',target,
                 'lladdr',mac,'nud','permanent','dev',d])
            expected.append(dict(node=n,dev=d,dst=target,lladdr=mac.lower()))
    return expected


def verify_neighbours(expected, observed):
    for entry in expected:
        rows = [r for r in observed[entry['node']]
                if r.get('dst') == entry['dst'] and r.get('dev') == entry['dev']]
        check(len(rows)==1,'Missing/ambiguous pinned neighbour: '+str(entry))
        row = rows[0]
        state = row.get('state',[])
        if isinstance(state,str):
            state = state.split()
        check(row.get('lladdr','').lower()==entry['lladdr'] and 'PERMANENT' in state,
              'Pinned neighbour changed: '+str(entry)+' observed='+str(row))


def install_egress_counters(n, d):
    # clsact runs after neighbour resolution and before the shaping qdisc.
    # gact continue only counts; it neither redirects nor drops packets.
    rules = {
        10:['match','ip6','src','fc00:1::1/128','match','ip6','protocol','17','0xff'],
        11:['match','ip6','src','fc00:1::1/128','match','ip6','protocol','43','0xff'],
        12:['match','ip6','src','fc00:5::1/128','match','ip6','protocol','17','0xff'],
        13:['match','ip6','protocol','58','0xff','match','u8','200','0xff','at','40'],
        99:['match','u32','0','0']}
    cmd(ns(n,[TC,'qdisc','add','dev',d,'clsact']))
    for pref in COUNTER_PREFS:
        cmd(ns(n,[TC,'filter','add','dev',d,'egress','protocol','ipv6',
                  'pref',str(pref),'u32','skip_hw']+rules[pref]+['action','gact','continue']))


def parse_egress(text):
    rows = {p:[] for p in COUNTER_PREFS}
    pref = None
    action = False
    for line in text.splitlines():
        m = re.match(r'filter .*?\bpref (\d+)\b',line)
        if m:
            pref = int(m.group(1))
            action = False
        if 'gact action continue' in line:
            action = True
        m = re.search(r'Sent (\d+) bytes (\d+) pkt \(dropped (\d+),',line)
        if m and pref in rows:
            check(action,'Unexpected egress action at pref '+str(pref))
            check(int(m.group(3))==0,'Counting action dropped packets')
            rows[pref].append(int(m.group(2)))
    check(all(len(rows[p])==1 for p in COUNTER_PREFS),'Missing/ambiguous egress counters')
    counts = {p:rows[p][0] for p in COUNTER_PREFS}
    out = dict(ipv6=counts[99],data=counts[10]+counts[11],
               reverse_udp=counts[12],confirm=counts[13])
    out['other'] = out['ipv6']-out['data']-out['reverse_udp']-out['confirm']
    check(out['other']>=0,'Overlapping IPv6 counter classes')
    return out


def parse_root(text):
    m = re.search(r'^qdisc netem 10: root[^\n]*\n\s*Sent (\d+) bytes (\d+) pkt '
                  r'\(dropped (\d+),[^\n]*\n\s*backlog \S+ (\d+)p',text,re.M)
    check(m is not None,'Cannot read persistent root netem counters')
    return dict(bytes=int(m.group(1)),packets=int(m.group(2)),
                dropped=int(m.group(3)),backlog=int(m.group(4)))


def same_quiet_counters(before, after):
    return (set(before)==set(after)==set(SHAPED) and
            all(before[k]==after[k] and after[k]['root']['backlog']==0
                for k in SHAPED))


def forward_ids(run, node):
    ids = Counter()
    for line in (run/'logs'/('%s-cm.log'%node)).read_text().splitlines():
        if line.startswith(('FORWARD ','RETRANSMIT ')):
            ids[int(fields(line)['local_id'])]+=1
    return ids


# H. PACKET AND CUSTODY VALIDATION: pure readers; never alter captured traffic.


def read_pcap(path, since=None, until=None):
    result = dict(ipv6=0,ipv6_bytes=0,data=0,data_bytes=0,udp=0,confirm=0,
                  confirm_bytes=0,srh=0,srh_bytes=0)
    ids = Counter()
    hashes = Counter()
    meta = {'data_ids':Counter(), 'udp_hashes':Counter(), 'data_id_hashes':{}}
    with open(str(path),'rb') as f:
        header = f.read(24)
        check(len(header)==24,'Missing PCAP header: '+str(path))
        variants = {b'\xd4\xc3\xb2\xa1':('<',1e6),
                    b'\xa1\xb2\xc3\xd4':('>',1e6),
                    b'\x4d\x3c\xb2\xa1':('<',1e9),
                    b'\xa1\xb2\x3c\x4d':('>',1e9)}
        check(header[:4] in variants,'Unknown PCAP format')
        endian, scale = variants[header[:4]]
        check(struct.unpack(endian+'I',header[20:24])[0]==1,'Expected Ethernet')
        while True:
            h=f.read(16)
            if not h:
                break
            check(len(h)==16,'Truncated record header')
            sec, frac, size, wire=struct.unpack(endian+'IIII',h)
            frame=f.read(size)
            check(len(frame)==size and size==wire,'Truncated capture')
            check(len(frame)>=14,'Short Ethernet frame')
            if frame[12:14]!=b'\x86\xdd':
                continue
            b=frame[14:]
            check(len(b)>=40 and b[0]>>4==6,'Malformed IPv6')
            total=40+struct.unpack('!H',b[4:6])[0]
            check(len(b)>=total,'Short IPv6 packet')
            b=b[:total]
            stamp=sec+frac/scale
            counted=(since is None or stamp>=since) and (until is None or stamp<until)
            if counted:
                result['ipv6']+=1
                result['ipv6_bytes']+=total
            src,dst=b[8:24],b[24:40]
            final=dst
            nh,pos=b[6],40
            while nh in (0,43,60):
                check(pos+8<=len(b),'Short extension header')
                length=(b[pos+1]+1)*8
                check(pos+length<=len(b),'Bad extension length')
                if nh==43:
                    check(b[pos+2]==4,'Unexpected routing header')
                    check(length>=24 and 8+16*(b[pos+4]+1)<=length and b[pos+3]<=b[pos+4]+1,'Invalid SRH')
                    final=b[pos+8:pos+24]
                    if counted:
                        result['srh']+=1
                        result['srh_bytes']+=length
                nh,pos=b[pos],pos+length
            check(nh!=44,'Unexpected IPv6 fragmentation')
            if nh not in (17,58):
                continue
            payload=b[pos:]
            relevant = nh==17 or (len(payload)>=1 and payload[0]==200)
            if not relevant:
                continue
            pseudo=src+final+struct.pack('!I3xB',len(payload),nh)
            check(checksum(pseudo+payload)==65535,
                  'Checksum mismatch: '+str(path))
            if nh==17:
                check(len(payload)>=8 and struct.unpack('!H',payload[4:6])[0]==len(payload),
                      'Invalid UDP length')
                check(payload[6:8]!=b'\0\0','IPv6 UDP zero checksum')
                if not counted:
                    continue
                result['udp']+=1
                udp_hash = hashlib.sha256(payload).hexdigest()
                meta['udp_hashes'][udp_hash] += 1
                if addr(src)=='fc00:1::1' and struct.unpack('!H',payload[:2])[0]==PORT:
                    result['data']+=1
                    result['data_bytes']+=total
                    hashes[udp_hash] += 1
                    if b[6]==43:
                        identity=struct.unpack('!I',dst[-4:])[0]
                        check(identity!=0,'Zero custody ID in forwarded DATA')
                        meta['data_ids'][identity]+=1
                        per_id = meta['data_id_hashes'].setdefault(identity, Counter())
                        per_id[udp_hash] += 1
                        check(len(per_id) == 1,
                              'Custody ID changed UDP contents: '+str(path))
            else:
                check(pos==40 and b[6]==58,'Confirmation must be ordinary IPv6')
                check(len(payload)==8 and payload[1]==0,'Invalid Confirmation')
                key=(addr(src),addr(dst),struct.unpack('!I',payload[4:8])[0])
                check(key[2]!=0,'Zero custody ID')
                if not counted:
                    continue
                ids[key]+=1
                result['confirm']+=1
                result['confirm_bytes']+=total
    return result,ids,hashes,meta


def analyze_cm(run, node, pcaps):
    lines=(run/'logs'/('%s-cm.log'%node)).read_text().splitlines()
    def stat(prefix):
        rows=[x for x in lines if x.startswith(prefix)]
        check(len(rows)==1,'Missing/duplicate final '+node+' '+prefix)
        return fields(rows[0])
    cm,st=stat('CONTACT_MANAGER_STATS '),stat('STORE_STATS ')
    val=lambda k:int(cm[k])
    R,F,T,D=[val(k) for k in ('received','first_transmissions','retransmissions','duplicate_packets')]
    check(R>0 and R==F==int(st['commits']),node+' receive/commit/forward mismatch')
    for k in ('recovered','forward_errors','confirmation_send_errors','invalid_confirmations'):
        check(val(k)==0,node+' '+k)
    check(val('forward_attempts')==F+T,node+' attempts')
    check(val('forwarded_from_memory')+val('forwarded_from_disk')==F+T,node+' forward sources')
    for k in ('active_packets','active_logical_bytes','active_allocated_bytes'):
        check(int(st[k])==0,node+' '+k)
    check(scan(run/'store'/node)['packets']==0,node+' remaining packets')
    check(val('confirmations_sent')==val('confirmation_attempts')==(0 if node=='node2' else R+D),
          node+' confirmations sent')
    check(val('confirmations_received')==(0 if node=='node4' else R),node+' confirmations received')
    rx='23r' if node=='node2' else '34r'
    downstream='fc00:3::1' if node=='node2' else 'fc00:4::1'
    local='fc00:%d::1'%int(node[-1])
    confirmed=set(); sent=set(); finals=set(); retx=0
    unknown=Counter()
    suppressed = Counter()
    duplicate_records = {}
    upstream = 'fc00:%d::1' % (int(node[-1]) - 1)
    for line in lines:
        if line.startswith('FORWARD ') or line.startswith('FORWARD_FINAL '):
            v=fields(line); identity=int(v['local_id'])
            target=finals if line.startswith('FORWARD_FINAL ') else sent
            check(identity not in target,node+' repeated first-forward ID')
            target.add(identity)
        elif line.startswith('RETRANSMIT '):
            identity=int(fields(line)['local_id'])
            check(identity in sent and identity not in confirmed,node+' invalid retransmission')
            retx+=1
        elif line.startswith('CONFIRMED '):
            v=fields(line); identity=int(v['local_id'])
            check(v['source']==downstream and identity not in confirmed,node+' bad CONFIRMED')
            confirmed.add(identity)
        elif line.startswith('CONFIRM_UNKNOWN '):
            v=fields(line); identity=int(v['custody_id'])
            check(v['source']==downstream and identity in confirmed,node+' unexplained UNKNOWN')
            unknown[identity]+=1
        elif line.startswith('DUPLICATE_DATA '):
            v = fields(line)
            identity = int(v['upstream_id'])
            local_id = int(v['existing_local_id'])
            check(node != 'node2' and v['upstream'] == upstream,
                  node+' invalid duplicate upstream')
            check(identity > 0 and local_id > 0,
                  node+' invalid duplicate identity')
            check(local_id not in confirmed and local_id not in finals,
                  node+' duplicate refers to an already released record')
            # A queued record can be duplicated before its first forwarding.
            # Require eventual forwarding below, not prior forwarding here.
            previous = duplicate_records.get(local_id)
            check(previous is None or previous == identity,
                  node+' active local record changed upstream identity')
            duplicate_records[local_id] = identity
            suppressed[identity] += 1
    check(retx==T,node+' retransmission event count')
    check((finals==set() and sent==confirmed and len(sent)==R) if node!='node4'
          else (not sent and len(finals)==R),node+' forward/confirmed ID sets')
    check(len(confirmed)==val('confirmations_received'),node+' confirmed IDs')
    check(sum(unknown.values())==val('unknown_confirmations'),node+' unknown count')
    check(sum(suppressed.values()) == D, node+' duplicate event count')
    check(set(duplicate_records).issubset(sent | finals),
          node+' duplicate refers to an unforwarded local record')
    if node != 'node2':
        incoming = '23f' if node == 'node3' else '34f'
        incoming_ids = pcaps[incoming][3]['data_ids']
        records_per_id = Counter(duplicate_records.values())
        for identity, count in suppressed.items():
            # Each distinct active record needed an original arrival as well
            # as the duplicate arrivals attributed to that upstream ID.
            check(incoming_ids[identity] >= count + records_per_id[identity],
                  node+' duplicate events exceed received custody ID count')
    if node!='node4':
        expected=Counter({(downstream,local,i):1+unknown[i] for i in confirmed})
        check(pcaps[rx][1]==expected,node+' received Confirmation/ID mismatch')
    else:
        check(not confirmed and not unknown,node+' unexpected confirmation')
        check(sum(x.startswith('FORWARD_FINAL ') for x in lines)==R,node+' final count')
    contacts=[fields(x) for x in lines if x.startswith('CONTACT_STATS ')]
    check(bool(contacts),node+' no contact stats')
    for c in contacts:
        check(int(c['scheduled_bytes'])==int(c['first_tx_bytes'])+int(c['retransmit_bytes'])
              <=int(c['capacity_bytes']),node+' contact budget')
    check(sum(int(c['first_tx_packets']) for c in contacts)==F,node+' contact first packets')
    check(sum(int(c['retransmit_packets']) for c in contacts)==T,node+' contact retrans packets')
    return dict(cm=cm,store=st,contacts=contacts,
                suppressed_data=dict(suppressed))


def audit_network(mode, pcaps, snapshots, run, stats):
    report = {'links':{},'errors':[],
               'scope':'IPv6 classes at clsact egress, persistent root netem, and receiver PCAP'}
    def require(ok, message):
        if not ok:
            report['errors'].append(message)
    def subset(sent, received, label):
        extra = received-sent
        missing = sent-received
        require(not extra,label+': unexpected/extra received identities (%d)'%sum(extra.values()))
        return sum(missing.values())
    for left,right in (('34f','45f'),('23r','12r')):
        expected = pcaps[left][3]['udp_hashes'].copy()
        if mode == 'ipsnet' and left == '34f':
            # node4 suppresses duplicates only while the corresponding record
            # is active. After its record is deleted, a repeated upstream ID
            # is forwarded again and must remain in this expected multiset.
            suppressed = stats['node4']['suppressed_data']
            per_id = pcaps[left][3]['data_id_hashes']
            removed = Counter()
            for identity, count in suppressed.items():
                hashes = per_id.get(identity, Counter())
                require(len(hashes) == 1,
                        'node4 duplicate ID lacks one unambiguous UDP hash: %d' % identity)
                if len(hashes) != 1:
                    continue
                udp_hash, arrivals = next(iter(hashes.items()))
                require(0 < count < arrivals,
                        'node4 duplicate count cannot be explained by arrivals: %d' % identity)
                removed[udp_hash] += count
            require(all(count <= expected[udp_hash]
                        for udp_hash, count in removed.items()),
                    'node4 suppressed more UDP copies than it received')
            expected.subtract(removed)
            # Preserve any negative count so it cannot silently disappear
            # through Counter's subtraction operator.
            expected = Counter({key:count for key,count in expected.items() if count})
            report['node4_suppressed_packets'] = sum(removed.values())
        require(expected==pcaps[right][3]['udp_hashes'],
                left+' -> '+right+': unshaped link changed UDP packet multiset')
    for tag,(n,d) in SHAPED.items():
        initial,final = snapshots['initial'][tag],snapshots['final'][tag]
        root = {k:final['root'][k]-initial['root'][k] for k in ('packets','dropped')}
        tx = {k:final['egress'][k]-initial['egress'][k] for k in final['egress']}
        p,confirm,data,meta = pcaps[tag]
        rx = dict(ipv6=p['ipv6'],data=p['data'],reverse_udp=p['udp']-p['data'],
                  confirm=p['confirm'])
        rx['other'] = rx['ipv6']-rx['data']-rx['reverse_udp']-rx['confirm']
        lost = {k:tx[k]-rx[k] for k in tx}
        details = dict(submitted=tx,received=rx,missing=lost,root=root)
        report['links'][tag]=details
        require(all(x>=0 for x in list(tx.values())+list(root.values())+list(lost.values())),
                tag+': counters went backwards or receiver exceeded egress submissions')
        require(final['root']['backlog']==0,tag+': root queue did not drain')
        require(root['packets']==rx['ipv6'],tag+': root transmitted count != captured IPv6')
        require(tx['ipv6']==root['packets']+root['dropped'],
                tag+': loss between egress counter and receiver is not accounted by root qdisc')
        require(sum(lost[k] for k in ('data','reverse_udp','confirm','other'))==root['dropped'],
                tag+': IPv6 class losses do not match root drops')
        require(root['dropped']==0,
                tag+': unexpected packet loss on a continuously connected link')

        if tag.endswith('f'):
            if mode=='ipsnet':
                upstream = 'node2' if tag=='23f' else 'node3'
                sent = forward_ids(run,upstream)
                received = meta['data_ids']
                require(sum(sent.values())==tx['data'],
                        tag+': CM submitted %d DATA but only %d reached egress (pre-qdisc loss)'%
                        (sum(sent.values()),tx['data']))
                missing = subset(sent,received,tag+' custody ID')
                details['cm_submitted_data']=sum(sent.values())
                details['missing_id_sample']=sorted((sent-received).items())[:20]
            else:
                source = '12f' if tag=='23f' else '23f'
                sent,received = pcaps[source][2],data
                require(sum(sent.values())==tx['data'],
                        tag+': incoming DATA != pre-qdisc DATA submissions')
                missing = subset(sent,received,tag+' DATA hash')
            require(missing==lost['data'],tag+': DATA identity losses != classified qdisc losses')
            require(tx['reverse_udp']==tx['confirm']==0,tag+': unexpected reverse traffic class')
        else:
            source = '34r' if tag=='23r' else '45r'
            sent_udp = pcaps[source][3]['udp_hashes']
            require(sum(sent_udp.values())==tx['reverse_udp'],
                    tag+': incoming reverse UDP != pre-qdisc submissions')
            missing_udp = subset(sent_udp,meta['udp_hashes'],tag+' reverse UDP')
            require(missing_udp==lost['reverse_udp'],tag+': reverse UDP losses not accounted')
            sent_confirm = Counter()
            if mode=='ipsnet':
                incoming = '23f' if tag=='23r' else '34f'
                src,dst = ('fc00:3::1','fc00:2::1') if tag=='23r' else ('fc00:4::1','fc00:3::1')
                sent_confirm = Counter({(src,dst,i):count
                                        for i,count in pcaps[incoming][3]['data_ids'].items()})
            require(sum(sent_confirm.values())==tx['confirm'],
                    tag+': expected Confirmations != pre-qdisc Confirmation submissions')
            missing_confirm = subset(sent_confirm,confirm,tag+' Confirmation ID')
            require(missing_confirm==lost['confirm'],tag+': Confirmation losses not accounted')
            require(tx['data']==0,tag+': unexpected forward DATA class')
    return report


# I. METRICS AND STATISTICS: retain failed trials and summarize successful FCT separately.


def add_measurement_metrics(result, pcaps, stats):
    result['received_link_bytes'] = {
        tag:{key:p[0][key] for key in
             ('ipv6_bytes','data_bytes','confirm_bytes','srh_bytes')}
        for tag,p in pcaps.items()}
    result['byte_metric_scope'] = (
        'Receiver PCAP IPv6 bytes per link over the audit window. '
        'Links are separate observations; summing them counts multiple hops. '
        'SRH bytes are already included in DATA bytes; no Ethernet overhead.')
    result['storage_metrics'] = {}
    result['contact_bytes'] = {}
    result['quic_retransmission_bytes'] = {
        role:dict(value=None,unavailable_reason=(
            'Picoquic -F CSV exposes a packet-level retrans. counter, '
            'not a retransmission-byte counter; no fixed packet size is assumed.'))
        for role in ('client','server')}
    for node,value in stats.items():
        st=value['store']
        result['contact_bytes'][node] = {
            key:sum(int(contact[key]) for contact in value['contacts'])
            for key in ('first_tx_bytes','retransmit_bytes','scheduled_bytes')}
        result['storage_metrics'][node] = {
            key:(float(st[key]) if '.' in st[key] else int(st[key]))
            for key in st}


def measurement_summary(values):
    values = [float(x) for x in values]
    return dict(n=len(values), min=min(values) if values else None,
                max=max(values) if values else None,
                mean=statistics.mean(values) if values else None,
                std=statistics.stdev(values) if len(values)>1 else None)


def numeric_metrics(result):
    """Summarize only the final paper metrics; omit unavailable observations."""
    return {key: float(value) for key, value in result.get('metrics', {}).items()
            if isinstance(value, (int, float)) and not isinstance(value, bool)}


def summarize_suite(suite, selected, repeats):
    # Re-read saved per-trial results, including an interrupted final trial.
    results = [json.loads(p.read_text()) for p in sorted(suite.glob('*/result.json'))]
    report = {'experiment':EXPERIMENT, 'repeats_requested':repeats,
              'std_definition':'sample standard deviation; null for fewer than two observations',
              'fct_scope':'Successful transfers only; failure counts are never omitted',
              'handshake_rate_scope':('valid_handshake_success_rate excludes runs without validated '
                  'protocol measurements; inspect total and status_counts as well.'),
              'cases':{}}
    for case in selected:
        rows = [r for r in results if r['case']==case['name']]
        successful = [r for r in rows if r.get('status')=='PASS']
        counts = dict(Counter(r.get('status','FAIL') for r in rows))
        valid=[r for r in rows if r.get('validation_status')=='PASS']
        delivered_metrics=[numeric_metrics(r) for r in successful]
        protocol_metrics=[numeric_metrics(r) for r in valid]
        success_keys=sorted(set(k for row in delivered_metrics for k in row))
        protocol_keys=sorted(set(k for row in protocol_metrics for k in row)
                             - {'fct_s','goodput_mbps'})
        report['cases'][case['name']] = dict(
            config=case,total=len(rows),requested=repeats,success=len(successful),
            valid_measurements=len(valid),status_counts=counts,
            verified_handshakes=sum(r.get('handshake_success') is True for r in rows),
            valid_verified_handshakes=sum(r.get('handshake_success') is True for r in valid),
            valid_handshake_observations=sum(r.get('handshake_success') is not None for r in valid),
            valid_handshake_success_rate=(sum(r.get('handshake_success') is True for r in valid)/
                float(sum(r.get('handshake_success') is not None for r in valid)))
                if any(r.get('handshake_success') is not None for r in valid) else None,
            successful_transfer_metrics={
                key:measurement_summary([r[key] for r in delivered_metrics if key in r])
                for key in success_keys},
            all_valid_measurement_metrics={
                key:measurement_summary([r[key] for r in protocol_metrics if key in r])
                for key in protocol_keys})
    (suite/'summary.json').write_text(json.dumps(results,indent=2))
    (suite/'statistics.json').write_text(json.dumps(report,indent=2))
    return results


# G. RETAINED RESULTS: compact only after measurement and validation finish.
def compact_result(t):
    """Keep paper metrics, their inputs, conditions, and validation outcomes."""
    source = t.result
    keys = ('case', 'run', 'repeat', 'experiment', 'mode', 'gap_s', 'file_bytes',
            'case_config', 'status', 'validation_status', 'handshake_success',
            'received_file_bytes', 'source_sha256', 'received_sha256', 'sha256',
            'fct_s', 'goodput_mbps', 'failure_kind', 'error', 'protocol_issues',
            'cleanup_errors', 'diagnostic_error', 'diagnostic_errors',
            'contactmanager_errors', 'process_exit_codes', 'netlink_rx_buffers',
            'client_timeout', 'drain_timeout', 'gap_condition_validated',
            'verified_blackout_s', 'final_blackhole_drops')
    result = {key: source[key] for key in keys if key in source}
    result['result_schema'] = 'ivb-minimal-v1'
    result['metrics'] = {key: source.get(key) for key in ('fct_s', 'goodput_mbps')}
    result['retention'] = 'Metrics, calculation inputs, conditions, and validation only'
    metadata = t.run / 'state/config.json'
    # Early failures or signals can leave the configuration absent or incomplete.
    result['configuration'] = dict(t.case, confirmation_timeout_ms=RTO_MS,
                                   client_timeout_s=CLIENT_LIMIT_S)
    if metadata.is_file():
        try:
            result['configuration'].update(json.loads(metadata.read_text()))
        except (OSError, ValueError, TypeError) as exc:
            result.setdefault('diagnostic_errors', []).append('Configuration: ' + str(exc))
    result['configuration'].update(queue_limit=QUEUE_LIMIT,
                                    drain_timeout_s=DRAIN_LIMIT_S)

    # Preserve the two timestamps underlying FCT before deleting client.log.
    clientlog = t.run / 'logs/client.log'
    if clientlog.is_file():
        text = clientlog.read_text(errors='replace')
        starts = re.findall(r'^BENCH_CONN_START mono_us=(\d+)$', text, re.M)
        ends = re.findall(r'^BENCH_FILE_COMPLETE mono_us=(\d+) stream_id=0 bytes=(\d+)$',
                          text, re.M)
        result['fct_events'] = dict(
            start_mono_us=int(starts[0]) if len(starts) == 1 else None,
            complete_mono_us=int(ends[0][0]) if len(ends) == 1 else None,
            complete_bytes=int(ends[0][1]) if len(ends) == 1 else None)
    if 'network_accounting' in source:
        result['network_accounting_errors'] = source['network_accounting']['errors']

    if EXPERIMENT == '02-contact-interruption':
        metrics = result['metrics']
        counter = source.get('server_performance', {}).get('retrans.')
        # Missing evidence is null, never a fabricated zero.
        result['server_performance'] = {'retrans.': counter}
        metrics['server_quic_retrans_packets'] = int(counter) if counter is not None else None
        result['received_link_bytes'] = {
            link: {'data_bytes': source.get('received_link_bytes', {}).get(link, {}).get('data_bytes')}
            for link in ('23f', '34f')}
        volumes = [result['received_link_bytes'][link]['data_bytes'] for link in ('23f', '34f')]
        metrics['core_forward_received_mib'] = (
            sum(volumes) / float(MIB) if all(x is not None for x in volumes) else None)

        # Keep the original counter paths so the published calculations remain auditable.
        result['custody'] = {
            node: {'cm': {'confirmations_sent': source.get('custody', {}).get(node, {}).get('cm', {}).get('confirmations_sent')}}
            for node in ('node3', 'node4')} if t.mode == 'ipsnet' else {}
        result['contact_bytes'] = {
            node: {'retransmit_bytes': source.get('contact_bytes', {}).get(node, {}).get('retransmit_bytes')}
            for node in ('node2', 'node3', 'node4')} if t.mode == 'ipsnet' else {}
        result['storage_metrics'] = {
            node: {key: source.get('storage_metrics', {}).get(node, {}).get(key)
                   for key in ('peak_logical_bytes', 'active_logical_bytes')}
            for node in ('node2', 'node3', 'node4')} if t.mode == 'ipsnet' else {}
        confirmations = [value['cm']['confirmations_sent'] for value in result['custody'].values()]
        retransmissions = [value['retransmit_bytes'] for value in result['contact_bytes'].values()]
        metrics['confirmation_submission_kib'] = (
            sum(int(x) for x in confirmations) * 48 / 1024.0
            if confirmations and all(x is not None for x in confirmations) else None)
        metrics['cm_retransmission_submission_kib'] = (
            sum(retransmissions) / 1024.0
            if retransmissions and all(x is not None for x in retransmissions) else None)
        for node in ('node2', 'node3'):
            peak = result['storage_metrics'].get(node, {}).get('peak_logical_bytes')
            metrics[node + '_peak_logical_storage_mib'] = peak / float(MIB) if peak is not None else None
        result['unavailable_metrics'] = {
            key: ('Not applicable to plain IPv6' if t.mode == 'plain' and
                  key not in ('fct_s', 'goodput_mbps', 'server_quic_retrans_packets',
                              'core_forward_received_mib') else 'Measurement unavailable')
            for key, value in metrics.items() if value is None}
    return result


def prune_trial_files(t):
    """Remove only this newly created trial's work files, after saving results."""
    try:
        root = (WORK / EXPERIMENT).resolve()
        run = t.run.resolve()
        check(not t.run.is_symlink() and run.parent.parent == root and
              run.name == t.name and run.parent.name.startswith(EXPERIMENT + '-'),
              'Refusing cleanup outside this experiment trial')
        check(all(p.poll() is not None for p in t.children),
              'A trial process is still running; work files are still in use')
        handles = t.handles + ([t.sample_file] if t.sample_file else [])
        check(all(handle.closed for handle in handles), 'A trial file is still open')
        check(json.loads((run / 'result.json').read_text()) == t.result,
              'Compact result was not saved correctly; work files retained')
        for path in run.iterdir():
            if path.name == 'result.json':
                continue
            if path.is_symlink():
                path.unlink()  # Remove the link itself, never its target.
            elif path.is_dir():
                check(path.resolve().parent == run, 'Unsafe work-directory path')
                shutil.rmtree(str(path))
            else:
                path.unlink()
    except Exception as exc:
        # Do not label an experimental PASS as FAIL because disk cleanup failed.
        t.result['retention_errors'] = [str(exc)]
        t.save_json('result.json', t.result)
        raise RuntimeError('Result saved, but work-file cleanup failed: ' + str(exc))



if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('Interrupted; inspect retained per-trial results.', file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print('ERROR: ' + str(exc), file=sys.stderr)
        sys.exit(1)

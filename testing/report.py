#!/usr/bin/env python3
"""report.py RUNDIR [checks] -- what a fleet run did, read from the node logs.

With no checks it prints the numbers.  With checks it also prints PASS or
FAIL with the reasons, and exits 1 on FAIL:

  --converge-within S   every node holds every peer, and the last convergence
                        event is within S seconds of the launch
  --max-removals K      at most K peer removals before the fault (or the end)
  --drop-within S       every other node dropped the faulted node within S
                        seconds of the fault
  --max-collateral K    at most K removals of other peers while the fault
                        was observed

A node that died on a signal other than the injected one always fails a run
that has checks.  See README.md for the log lines this reads.
"""
import argparse, collections, glob, json, os, re, statistics, sys, time

ap = argparse.ArgumentParser(add_help=True)
ap.add_argument('run')
ap.add_argument('--converge-within', type=float)
ap.add_argument('--max-removals', type=int)
ap.add_argument('--drop-within', type=float)
ap.add_argument('--max-collateral', type=int)
a = ap.parse_args()
run = a.run.rstrip('/')

def stamp(name):
    try:
        return float(open(os.path.join(run, name)).read().strip())
    except Exception:
        return None

info = {}
try:
    for line in open(os.path.join(run, 'run.info')):
        k, _, v = line.rstrip('\n').partition('=')
        info[k] = v
except Exception:
    pass
try:
    topo = json.loads(open(os.path.join(run, 'topo.info')).read().strip().split('\n')[-1])
except Exception:
    topo = {}

t_launch = stamp('t_launch')
if t_launch is None:
    sys.exit('report.py: %s has no t_launch, not a run directory' % run)
t_measure, t_inject = stamp('t_measure'), stamp('t_inject')
t_observed, t_end = stamp('t_observed'), stamp('t_end')
fault = info.get('fault', 'none')
victim = info.get('victim', '')
if t_inject is None:
    fault = 'none'

# the logs carry local time of day, no date
lt = time.localtime(t_launch)
launch_tod = lt.tm_hour * 3600 + lt.tm_min * 60 + lt.tm_sec + (t_launch % 1)
ts_re = re.compile(r'^\d{4} (\d\d):(\d\d):(\d\d)\.(\d+)')
def rel(line):
    m = ts_re.match(line)
    if not m:
        return None
    t = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3)) + float('0.' + m.group(4))
    t -= launch_tod
    return t + 86400 if t < -3600 else t

def since(t):
    return None if t is None else t - t_launch
cold_end = since(t_inject if fault != 'none' else (t_measure or t_end))
fault_at, seen_until = since(t_inject), since(t_observed)
if seen_until is not None:
    seen_until -= 0.002  # log times are cut to the millisecond

logs = sorted(glob.glob(os.path.join(run, '*.log')))
nodes = [os.path.basename(p)[:-4] for p in logs]
N = int(info.get('nodes') or topo.get('nodes') or len(nodes))

peers_cold, first_whole = {}, {}
after = collections.defaultdict(dict)  # node -> peer -> removed or added, after the fault
converges, removals = [], collections.Counter()
drops, collateral, collateral_peers = {}, collections.Counter(), set()
for path, node in zip(logs, nodes):
    for line in open(path, errors='replace'):
        conv = 'network converges' in line
        rm = 'remove auth' in line
        add = 'add authentication' in line
        if not (conv or rm or add):
            continue
        t = rel(line)
        if t is None:
            continue
        if conv:
            m = re.search(r'(\d+) uids authenticated', line)
            if m is None:
                continue
            count = int(m.group(1))
            if t <= cold_end:
                converges.append(t)
                peers_cold[node] = count
                if count == N - 1 and node not in first_whole:
                    first_whole[node] = t
            continue
        word = line.split()
        peer = word[2].split('.')[0] if len(word) > 2 else '?'
        if fault != 'none' and fault_at - 0.002 <= t < seen_until:
            after[node][peer] = 'removed' if rm else 'added'
        if add:
            continue
        reason = line.split('remove auth', 1)[1].split()
        reason = reason[0] if reason else '?'
        if t <= cold_end:
            removals[reason] += 1
        elif fault != 'none' and node != victim and t >= fault_at - 0.002 and t < seen_until:
            if peer == victim:
                if node not in drops:
                    drops[node] = (max(0.0, t - fault_at), reason)
            else:
                collateral[reason] += 1
                collateral_peers.add(peer)

# a node that died on a signal:  the injected kill -9 and the shutdown do not count
died = []
try:
    for line in open(os.path.join(run, 'status')):
        user, rc = line.split()
        rc = int(rc)
        if rc in (132, 134, 135, 136, 139) or (rc == 137 and not (fault == 'kill' and user == victim)):
            died.append('%s (signal %d)' % (user, rc - 128))
except Exception:
    pass
missing = [n for n in ('n%d' % i for i in range(N)) if n not in nodes] if nodes and nodes[0].startswith('n') else []

whole = sum(1 for n in nodes if peers_cold.get(n) == N - 1)
last_conv = max(converges) if converges else None
quiet = sum(1 for t in converges if t > cold_end - 10)
print('run        %s: %d nodes, %s links, diameter %s, topology %s' % (
    info.get('name', os.path.basename(run)), N, topo.get('links', '?'), topo.get('diameter', '?'),
    info.get('topology', '?')))
if info.get('parameters'):
    print('parameters %s' % info['parameters'])
print('cold start %d of %d nodes hold every peer %.0f s after launch' % (whole, N, cold_end))
if first_whole:
    v = sorted(first_whole.values())
    print('           every peer first held: median %.0f s, slowest node %.0f s' % (statistics.median(v), v[-1]))
print('           last convergence event at %s, %d in the last 10 s' % (
    '%.0f s' % last_conv if last_conv is not None else 'none', quiet))
print('           removals %d %s' % (sum(removals.values()), dict(removals) if removals else ''))
others = [n for n in nodes if n != victim]
if fault != 'none':
    v = sorted(d[0] for d in drops.values())
    why = collections.Counter(d[1] for d in drops.values())
    print('fault      %s %s at %.1f s, observed %.0f s' % (fault, victim, fault_at, seen_until - fault_at))
    print('           dropped by %d of %d other nodes%s' % (len(drops), len(others),
          '' if not v else ': first %.1f s, median %.1f s, last %.1f s %s' % (v[0], statistics.median(v), v[-1], dict(why))))
    print('           removals of other peers meanwhile: %d%s' % (sum(collateral.values()),
          '' if not collateral else ' %s, %d different peers' % (dict(collateral), len(collateral_peers))))
    # no convergence line follows every removal, so count from the removals and additions
    left = sum(1 for n in others if peers_cold.get(n) == N - 1 and after[n].get(victim) == 'removed'
               and not any(s == 'removed' for p, s in after[n].items() if p != victim))
    print('           at the end %d of %d other nodes hold every peer but %s' % (left, len(others), victim))
if died or missing:
    print('died       %s' % ', '.join(died + ['%s (no log)' % n for n in missing]))

checks = [a.converge_within, a.max_removals, a.drop_within, a.max_collateral]
if all(c is None for c in checks):
    sys.exit(0)
bad = []
if died or missing:
    bad.append('%d node(s) died' % (len(died) + len(missing)))
if a.converge_within is not None:
    if whole != N:
        bad.append('%d of %d nodes hold every peer' % (whole, N))
    if last_conv is None or last_conv > a.converge_within:
        bad.append('last convergence event at %s, limit %.0f s' % (
            'none' if last_conv is None else '%.0f s' % last_conv, a.converge_within))
if a.max_removals is not None and sum(removals.values()) > a.max_removals:
    bad.append('%d removals, limit %d' % (sum(removals.values()), a.max_removals))
if a.drop_within is not None:
    if fault == 'none':
        bad.append('no fault was injected')
    elif len(drops) != len(others):
        bad.append('faulted node dropped by %d of %d' % (len(drops), len(others)))
    elif max(d[0] for d in drops.values()) > a.drop_within:
        bad.append('last drop after %.1f s, limit %.0f s' % (max(d[0] for d in drops.values()), a.drop_within))
if a.max_collateral is not None and sum(collateral.values()) > a.max_collateral:
    bad.append('%d removals of other peers, limit %d' % (sum(collateral.values()), a.max_collateral))
print('result     %s' % ('PASS' if not bad else 'FAIL: ' + '; '.join(bad)))
sys.exit(1 if bad else 0)

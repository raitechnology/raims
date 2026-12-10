#!/usr/bin/env python3
"""topogen.py N [knobs]  -- write a fleet topology: net.txt on stdout, topo.info (JSON) on stderr.

  --offsets 1,2   ring chords: node i links to i+off for each offset (degree 2 x count)
  --rewire P      chance that each chord beyond the first offset is replaced by a link
                  from i to a random node more than max(offsets) ring steps away
  --long K        K extra random links between nodes more than 4 ring steps apart
  --hubs H:D      H hub nodes, each with D extra random links
  --line          drop the link between the first and the last node: a line, not a ring
  --seed S        random seed
  --name NAME     label recorded in topo.info

Nodes are named n0 .. n(N-1).  Link cost is 100 on every link.  net.txt is the
input of "ms_test_adj -l".  See README.md.
"""
import sys, random, collections, json, argparse

ap = argparse.ArgumentParser()
ap.add_argument('n', type=int)
ap.add_argument('--offsets', default='1,2')
ap.add_argument('--rewire', type=float, default=0.0)
ap.add_argument('--long', type=int, default=0, dest='klong')
ap.add_argument('--hubs', default='')
ap.add_argument('--seed', type=int, default=1)
ap.add_argument('--name', default='')
ap.add_argument('--line', action='store_true')  # drop the wrap link n0 - n(N-1): a line, not a ring
a = ap.parse_args()
n = a.n
rnd = random.Random(a.seed)
offs = sorted(set(int(x) for x in a.offsets.split(',') if x.strip())) or [1]
far0 = max(offs)

def rdist(x, y):
    return min((x - y) % n, (y - x) % n)

edges = set()
def add(x, y, far=0):
    if x == y or rdist(x, y) <= far:
        return False
    e = (min(x, y), max(x, y))
    if e in edges:
        return False
    edges.add(e)
    return True

for i in range(n):
    for off in offs:
        add(i, (i + off) % n)
rewired = 0
for off in offs[1:]:
    for i in range(n):
        j = (i + off) % n
        if rnd.random() < a.rewire:
            edges.discard((min(i, j), max(i, j)))
            for _ in range(1000):
                k = rnd.randrange(n)
                if add(i, k, far=far0):
                    rewired += 1
                    break
k = 0
guard = 0
while k < a.klong and guard < 100000:
    guard += 1
    if add(rnd.randrange(n), rnd.randrange(n), far=4):
        k += 1
hubs = []
for spec in [s for s in a.hubs.split(',') if s.strip()]:
    h, d = (int(x) for x in spec.split(':'))
    hub_nodes = rnd.sample(range(n), h)
    hubs += hub_nodes
    for x in hub_nodes:
        c = 0
        guard = 0
        while c < d and guard < 100000:
            guard += 1
            if add(x, rnd.randrange(n), far=4):
                c += 1

adj = collections.defaultdict(set)
if a.line:
    edges.discard((0, n - 1))
for x, y in edges:
    adj[x].add(y)
    adj[y].add(x)
deg = [len(adj[i]) for i in range(n)]
diam = 0
tot = 0
cnt = 0
reach = 0
for s in range(n):
    dist = {s: 0}
    q = collections.deque([s])
    while q:
        x = q.popleft()
        for y in adj[x]:
            if y not in dist:
                dist[y] = dist[x] + 1
                q.append(y)
    reach += len(dist) - 1
    tot += sum(dist.values())
    cnt += len(dist) - 1
    if len(dist) > 1:
        diam = max(diam, max(dist.values()))
long_links = sum(1 for x, y in edges if rdist(x, y) > far0)
name = a.name or ('ring' if not (rewired or k or hubs) else 'custom')
print('node ' + ' '.join('n%d' % i for i in range(n)))
for x, y in sorted(edges):
    print('tcp_l%d_%d n%d n%d : 100' % (x, y, x, y))
sys.stderr.write(json.dumps({
    'topo': name, 'nodes': n, 'links': len(edges), 'degree_min': min(deg), 'degree_max': max(deg),
    'diameter': diam, 'mean_hops': round(tot / cnt, 2) if cnt else 0,
    'connected': reach == n * (n - 1), 'long_links': long_links, 'offsets': offs,
    'rewire': a.rewire, 'rewired': rewired, 'long': k, 'hubs': sorted(set(hubs)), 'seed': a.seed,
}) + '\n')

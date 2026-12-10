# Testing raims

These tests start many `ms_server` processes on one machine, wire them into a
network, and check two things from the logs: that the network converges after
all nodes start at once, and that the rest of the network reacts correctly
when one node dies or hangs.

Every fleet runs in its own network namespace on loopback, so nothing is
visible outside it and no ports on the host are used.

## Requirements

- Linux with unprivileged user namespaces. This must work: `unshare -Urn true`
- `unshare` (util-linux), `ip` (iproute2), `pgrep` (procps), `timeout` (coreutils)
- python3, standard library only
- a build of this repository: `ms_server` and `ms_test_adj`

## Running the standard tests

```
$ make
$ testing/run_tests.sh
PASS ring_cold_start
PASS line_cold_start
PASS compact_cold_start
PASS ring_kill
PASS compact_kill
PASS compact_stop
6 of 6 passed
```

This takes about 5 minutes and starts at most 96 processes at a time. The exit
status is 0 only if every test passed.

| Test | Network | What must hold |
|---|---|---|
| `ring_cold_start` | ring of 96, two links a node | every node holds every peer, the last convergence event is within 30 s of the start, no peer is removed |
| `line_cold_start` | line of 96 | the same |
| `compact_cold_start` | 96 nodes, four links a node, half of them to random far nodes | the same |
| `ring_kill` | ring of 32 | after `kill -9` of one node every other node drops it within 5 s, drops nobody else, and no node dies |
| `compact_kill` | compact network of 32 | the same |
| `compact_stop` | compact network of 32 | after `SIGSTOP` of one node every other node drops it within 30 s and drops nobody else |

Run some of them by name:

```
$ testing/run_tests.sh ring_kill compact_stop
```

Settings, all optional, from the environment:

| Variable | Meaning | Default |
|---|---|---|
| `NODES` | size of the cold start fleets | 96 |
| `FAULT_NODES` | size of the fleets that get a fault | 32 |
| `WORK` | where the run directories go | `$TMPDIR/raims-testing` or `/tmp/raims-testing` |
| `MS_SERVER`, `MS_TEST_ADJ` | the binaries to test | the newest build in this repository |

## Running one fleet by hand

`fleet.sh` starts one fleet, waits, and prints a report and the run directory.

```
$ testing/fleet.sh -n myring -t "--offsets 1" -s 20 -f kill -v n5 -o 20 32
run        myring: 32 nodes, 32 links, diameter 16, topology --offsets 1
cold start 32 of 32 nodes hold every peer 20 s after launch
           every peer first held: median 1 s, slowest node 2 s
           last convergence event at 6 s, 0 in the last 10 s
           removals 0
fault      kill n5 at 20.5 s, observed 20 s
           dropped by 31 of 31 other nodes: first 1.0 s, median 1.0 s, last 1.0 s {'orphaned': 31}
           removals of other peers meanwhile: 0
           at the end 31 of 31 other nodes hold every peer but n5
/tmp/raims-testing/myring
```

| Option | Meaning | Default |
|---|---|---|
| `-t "ARGS"` | topology, the arguments of `topogen.py` | `--offsets 1,2` |
| `-s SECS` | settle time after the last node starts | 60 |
| `-f kill\|stop` | after the settle time, `kill -9` or `SIGSTOP` one node | no fault |
| `-v NODE` | the node the fault hits | n5 |
| `-o SECS` | time to observe after the fault | 40 |
| `-p FILE` | parameter lines to add to the config, e.g. `hop_sync: false` | none |
| `-d FLAGS` | `ms_server` debug flags, e.g. `peer,link_state` | none |
| `-n NAME` | name of the run, and of its directory | fleet |
| `-w DIR` | work directory | as `WORK` above |
| `-q` | do not print the report | |

A stopped node is resumed at the end of the observe time, so it rejoins just
before the fleet shuts down.

## Topologies

`topogen.py N [options]` writes the list of links. Nodes are named n0 to n(N-1).

| Option | Meaning |
|---|---|
| `--offsets 1,2` | node i links to node i+1 and i+2: a ring with four links a node. `--offsets 1` is a plain ring |
| `--line` | drop the link between the first and the last node |
| `--rewire P` | with chance P, a link beyond the first offset goes to a random far node instead |
| `--long K` | K extra links between random far nodes |
| `--hubs H:D` | H hub nodes, each with D extra links |
| `--seed S` | seed for the random choices, so a topology can be repeated |

Some networks and their diameter, the longest shortest path in hops (the
ones with random links are for the default seed):

| Arguments | Nodes | Diameter |
|---|---|---|
| `--offsets 1` | 96 | 48 |
| `--offsets 1 --line` | 128 | 127 |
| `--offsets 1,2` | 128 | 32 |
| `--offsets 1,2 --long 8` | 128 | 18 |
| `--offsets 1,2 --hubs 4:8` | 128 | 8 |
| `--offsets 1,2 --rewire 0.5` | 256 | 9 |

Long thin networks are the hard case for convergence. The diameter is written
to `topo.info` in the run directory and shown on the first line of the report.

## The run directory

| File | Content |
|---|---|
| `run.info` | the options of the run |
| `net.txt`, `topo.info` | the links, and the size and diameter of the network |
| `topo.yaml` | the config every node loads, written by `ms_test_adj` |
| `cmds.txt` | the command line of every node |
| `n0.log` ... | the log of each node |
| `status` | the exit status of each node |
| `t_launch`, `t_launched`, `t_measure`, `t_inject`, `t_observed`, `t_end` | when each step happened, seconds since the epoch |
| `report.txt` | the report, when `run_tests.sh` made the run |

## Reading the report

`report.py RUNDIR` prints the report again. With checks it ends with a
`result` line and exits 1 on failure:

```
$ testing/report.py /tmp/raims-testing/myring --converge-within 15 --drop-within 5 --max-collateral 0
...
result     PASS
```

| Check | Fails when |
|---|---|
| `--converge-within S` | some node does not hold every peer, or a convergence event is later than S seconds after the start |
| `--max-removals K` | more than K peers were removed before the fault, or before the end if there is no fault |
| `--drop-within S` | some node has not dropped the faulted node S seconds after the fault |
| `--max-collateral K` | more than K other peers were removed while the fault was observed |

A node that died on a signal fails any run that has checks. The `kill -9`
the test itself sends does not count.

The report reads three kinds of log line, so a change to their wording
breaks it:

```
network converges 0.054 secs, 1 path, 31 uids authenticated, adj_change from n6.4 (seqno: 92)
n5.6 [k9JB38v7Z+8WkAlLVvBBpw] remove auth orphaned
n5.6 [k9JB38v7Z+8WkAlLVvBBpw] add authentication from peer_add
```

## When a test fails

1. Read `report.txt` in the run directory. The `result` line says which check failed.
2. If a node died, `status` has its exit status (139 is a segmentation fault)
   and `coredumpctl list ms_server` has the core.
3. Run the same fleet by hand with debug flags. The options are in `run.info`.
   Flags that have been useful: `peer`, `link_state`, `adj`, `user`, `transport`.

```
$ testing/fleet.sh -n again -t "--offsets 1" -s 40 -d peer,link_state 96
$ grep -c 'remove auth' /tmp/raims-testing/again/n*.log
```

Debug logs are large and slow the nodes down, so a run with flags can behave
differently from one without.

## Adding a test

A test is one line in the table in `run_tests.sh`:

```
NAME|NODES|TOPOLOGY|fleet.sh options|report.py checks
```

- Give limits room. The cold start tests converge in about 10 s and allow 30.
- Say in the table above what the test guards.
- To test a setting, put it in a file and pass it with `-p`.

## Limits

- Run one fleet at a time. Fleets that compete for the processors do not
  settle: three fleets of 256 at once on 32 cores never did, one alone took 11 s.
- All nodes are on one host. There is no latency, loss or reordering.
- A stopped node is dropped when its heartbeats time out, about 22 s with the
  default 10 s interval. That is why `compact_stop` allows 30 s.
- A node stopped in a ring swallows the traffic routed through it until it is
  dropped. A few far nodes can drop a live peer in that time and add it back,
  so there is no `ring_stop` test.

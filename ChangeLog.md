# ChangeLog

## 2026-12-16 — adjacency_hold: forwarding paths are recalculated at most so often, on by default

Fixes a large network that does not settle after all nodes start at once
because every node spends its time recalculating the forwarding paths. The
paths were calculated again at the first use after every link-state change,
and during a join the changes arrive faster than the calculation runs. Seen
on loopback with the `hop_sync` fix: 512 nodes in a compact graph ended two
107 s runs with 110 and 107 nodes holding every peer and 10,960 and 10,516
removals, with 89 percent of each node's cpu in the calculation.

Adds two parameters, `adjacency_hold` (time, default 1 sec) and
`adjacency_hold_max` (time, default 10 secs), and the console command
`show calc`. The hold is on by default.

Touches `raims` only: `AdjDistance::hold_dirty_cache()`, `clear_cache()` and
`calc_source_path()` in `src/adjacency.cpp`, `include/raims/adjacency.h`,
`UserDB::converge_network()` and the defaults in `src/user_db.cpp`, the
parameters in `src/session.cpp` and `include/raims/config_const.h`,
`show calc` in `src/console.cpp` and `include/raims/console.h`, and
`doc/configuration.adoc`.

Commits: `raims` `build_120` (1.62.0-120).

### Background

A node keeps the forwarding paths it has calculated in a cache. Any
link-state change marks the cache dirty, and the next use clears it and
calculates again. One calculation on the 512-node compact graph costs about
36 ms of cpu, and a node heard about 2,300 changes in a join, so the
calculation took nearly all of the cpu. A node that is busy calculating
misses pings and heartbeats, its peers drop it, and the drops are more
changes.

---

### New parameters

#### `adjacency_hold` (time, default 1 sec)

A dirty cache is kept, and its paths are used, until this much time has
passed since the last calculation.

- Only a change heard from another node, or a new peer, is held. A change
  of the node's own links is calculated at once.
- The first change after a quiet period is calculated at once.
- The hold backs off. It starts at 1/32 of `adjacency_hold` (31 msecs at the
  default) and doubles with each calculation that follows another closely,
  up to `adjacency_hold`. It starts over when a change arrives after twice
  `adjacency_hold` with no calculation. A burst of changes on a quiet
  network waits a fraction of the hold, a storm of them waits all of it.
- `0` turns the hold off: the paths are calculated at every change, as
  before.

#### `adjacency_hold_max` (time, default 10 secs)

The hold a network needs depends on its size and on how busy the machine
is. With `adjacency_hold_max` set, the hold is ten times the time the last
calculation took, no less than the hold `adjacency_hold` gives and no more
than `adjacency_hold_max`, so a node spends at most about a tenth of its
time calculating. `0` leaves the hold to `adjacency_hold` alone.

---

### Changed behavior

The hold is on after an upgrade unless the configuration sets
`adjacency_hold: 0`. While a cache is held:

- the node forwards on the paths it calculated before the change;
- a peer added meanwhile has no path until the next calculation;
- the convergence check waits, so `network converges` is logged later.

There is no new message and no new field.

---

### Other

`show calc` prints the counts and times of the calculation: graphs, paths,
cache clears, holds, cpu and elapsed time, the hold now in use with its
floor and limits, and the changes by reason. `MS_ADJ_STATS=secs` in the
environment logs the same counts at that interval.

---

### Testing

All nodes on one 32-core machine on loopback, started at once, with the
defaults. A node is killed after the network has had time to settle.

- 512 nodes in a compact graph, 150 s, two runs: every node holds every
  peer and no peer is removed in both. One run is quiet after 74 s; the
  other is still converging at 150 s. The killed node is dropped by every
  other node, within 0.2 s and 4.8 s.
- 200 nodes in a cube, 60 s, two runs: every node holds every peer, no
  removals, the last convergence event at 24 and 23 s. The killed node is
  dropped by every other node within 0.3 s.
- Small networks, time from the kill to the next `network converges` on
  each node: 0.12 s on a 32-node ring, against 0.05 s with the hold off and
  1.04 s with a 1 sec hold that does not back off. On a 32-node compact
  graph the median is 0.08 s and the slowest node 0.14 s, against 0.07 s and
  0.11 s with the hold off.
- `testing/run_tests.sh` passes 6 of 6 with the hold on and with it off.
- Not tested: more than one machine, messages published while a cache is
  held, a fault during a join, and a network of nodes with and without the
  hold.

---

## 2026-12-10 — hop_sync: missing link state is asked of direct peers, not of the far peer

Fixes a network that never converges after all nodes start at once when it is
long and thin: a ring or a line of two-link nodes, or a ring of four-link
nodes. Nodes drop live peers with `remove auth ping` and `remove auth
orphaned`, add them back and drop them again for as long as the network runs.
Seen on 1.61.0-119 on loopback: a 96-node ring ended a 100 s run with 68 nodes
holding every peer and 1,927 removals, a 128-node line with 5 nodes and 2,026
removals, a 256-node ring with none and 4,836.

Adds one parameter, `hop_sync` (boolean, default true).

Touches `raims` only: `recv_adjacency_change()`, `send_adjacency_request()`,
`recv_adjacency_request()` and `recv_adjacency_result()` in
`src/link_state.cpp`, with the new `hop_is_direct()`, `hop_sync_mark()`,
`hop_sync_mark_neighbours()` and `hop_sync_push()` there; the idle loop and
the parameter in `src/session.cpp`; `include/raims/user_db.h`,
`include/raims/config_const.h` and `doc/configuration.adoc`.

Commits: `raims` `build_119` (1.61.0-119).

### Background

Every node numbers the changes to its own links. A peer applies a change only
when its number is the one after the number it holds for that node
(`recv_adjacency_change()`). When there is a gap it logs `missing link
state` and asks for the whole link state with an adjacency request.

That request was addressed to the node the links belong to. A node learns of
a far peer second hand, from the sync result of a neighbour, and that record
carries who the peer is but not its links. The request then has to cross the
network to the far peer and the answer has to come back, over routes that
are computed from the very links being asked for. The request is repeated
with a growing delay.

A peer with no links in the map has no route. It is taken for an orphan and
dropped, added again from a neighbour, and dropped again.

### Sequence of events

Node `n2` and peer `n10` in a 128-node ring, each node linked to its two
neighbours, traced with peer drops held off so the link map could be
followed. Times are seconds after the start.

1. **0.24** The first link of `n10` comes up. A millisecond later `n2`
   learns that `n10` exists, from the sync result of `n3`, with link state 0.
   `n3` had it from `n4`, also with 0.
2. **0.28** `n10` is at link state 2.
3. **0.36** Changes 3 and 4 of `n10` reach `n2`: `missing link state 0 + 1
   != 3`. `n2` asks `n10` for its link state. It has no route to `n10`.
   `n3` logs the same gap.
4. **8.5**, **13.7**, **25.3** `n2` asks `n10` again. Nothing comes back.
5. **38.9** A request is answered, with the links of `n10` and of 12 other
   peers `n2` was behind on.

At 5.5 s `n2` held 108 of the 128 links. The rest arrived at 14, 19, 39,
74, 79 and 82 s. The same links were missing on `n0`, the other node checked.

A second gap showed once the first was closed. In 2 of 9 runs a node never
authenticated the peer two hops away: the first sync result of its neighbour
was built 10 ms after that neighbour authenticated the peer and did not
carry it, and an adjacency request lists only the peers the asker already
holds, so nothing offered it later.

---

### The fix

With `hop_sync` a node asks its direct peers. The request is the existing
adjacency request with the peer list (`PEERDB_SYNC_REQ`), which carries the
link state number the asker holds for every peer. The answering side is
unchanged: it sends the links of every peer it is ahead on. There is no new
message and no new field.

A direct peer is asked:

- when a change cannot be applied: the peer the change arrived through;
- when a request goes out to a peer that is not direct: every direct peer,
  as well as that request;
- when a request shows that the asker is ahead on some peer: the asker;
- when a result brought new link state: the other direct peers. One that is
  behind sees the higher numbers and asks back, so the state moves on one hop.

For such a request from a direct peer the answer also offers the peers the
asker did not list, as sync replies (`make_peer_sync_msg()`), which carry
the identity and key of a peer.

`hop_sync_push()` runs from the idle loop: one outstanding request to each
direct peer, 10 msecs apart, no backoff.

With `hop_sync: false` the request goes only to the peer the links belong
to, as before.

---

### Testing

All nodes started at once on loopback, 100 s, one or two runs a network.
`testing/run_tests.sh` has the ring and the line as `ring_cold_start` and
`line_cold_start`.

- With the fix every node holds every peer and no peer is removed. The last
  convergence event is at 9 and 10 s on a 96-node ring, 8 and 9 s on a
  128-node ring, 11 s on a 256-node ring, 11 s on a 128-node line, 11 s on
  256 compact nodes and 2 s on a 128-node ring with four hubs.
- With `hop_sync: false` on the 96-node ring: 68 of 96 nodes hold every
  peer, 1,927 removals, never quiet.
- A network that converged before does so sooner: 256 compact nodes in 11 s
  against 21 s.
- A killed peer is dropped in 1.0 s on a 32-node graph and at once on a
  96-node ring. A silent one is dropped in 12.2 to 21.8 s on the graph and
  21.5 s on the ring, where three far nodes also dropped a live neighbour of
  the silent node and added it back.
- Cost, counted on a test build that logs each request: 80 to 116 requests
  a node on a 96-node ring. On a 128-node ring all of them fell in the first
  20 s.
- Not tested: a network of nodes with and without the fix, and more than 256
  nodes.

---

## 2026-12-09 — empty key: a peer was authenticated before its session key arrived

Fixes a node that logs `verify failed` for one peer on every message from it,
drops the peer with `remove auth ping` and re-adds it in a loop, and hands the
same unusable peer on to its neighbours. Seen on 1.59.0-117 in a 128-node test
ring on loopback: 38 nodes unable to verify one peer for the rest of the run.

Touches `raims` only: `UserDB::decode_peer_msg()`, `make_peer_session()` and
`recv_peer_add()` in `src/peer.cpp`, the reanimation in the adjacency-result
path in `src/link_state.cpp`, and `UserBridge::has_peer_key()` in
`include/raims/user_db.h`.

Commits: `raims` `build_118` (1.60.0-118).

### Background

A node signs every message with a session key it makes at startup. Each peer
verifies with the copy it holds in `peer_key`. The key reaches a peer in two
ways: from the hello exchange with a direct neighbour, or inside a peer record
sent by any authenticated neighbour (`make_peer_sync_msg()` encrypts it for
the receiver, `decode_peer_msg()` decrypts it).

A node can hold a bridge for a peer before it has that peer's record, with
`peer_key` of all zeros. `remove_authenticated()` runs for such a bridge too
when a neighbour relays a drop notice for the peer, and it turns any bridge
into a zombie.

### Sequence of events

Node `n9` and peer `n51` in a 128-node ring, each node linked to its four
nearest. Times are seconds after the node started.

1. **45.77** Messages from `n51` reach `n9`. The bridge (uid 48) is not
   authenticated and has no key, so they fail verification and are ignored.
   Nothing is wrong at this point.
2. **51.73** A neighbour drops `n51` and relays the drop: `recv Z_DEL(148) for
   n51 from n8`, `remove auth ping`. The bridge becomes a zombie, still
   without a key.
3. **60.93** A peer-add from `n8` brings the record for `n51`. In
   `decode_peer_msg()` the record's key is compared with the stored key, and
   against an empty key that comparison fails, so the decode returns false.
   `make_peer_session()` ignored that result and returned the bridge
   unchanged, and `recv_peer_add()` took the zombie branch:
   `add authentication from peer_add via n8 ... state reanimated`, with the
   key still empty.
4. **86.77** onward, every message from `n51` fails: `verify failed _Z.ADJ`,
   then `_M.sync`. The node drops the peer by ping at 92.26 and re-adds it at
   99.05 from a peer-add, drops it at 101.12 and re-adds it at 103.04 from an
   adjacency result: the second path did the same thing without any key.
5. The records `n9` now sends for `n51` carry the empty key. `n11` takes the
   peer from `n9` as new at 60.93 and cannot verify it from 86.77 on, then
   `n13`, `n15` and so on: 38 nodes in all. `n10`, which took the same peer
   from the same `n8` record as a new peer, is unaffected.

---

### The fix

`UserBridge::has_peer_key()` says whether the bridge ever received a key.

- `decode_peer_msg()` applies the mismatch check only to a bridge that has a
  key. A bridge that never received one takes the key from the record.
- `make_peer_session()` returns NULL when nothing was decoded and the bridge
  is not authenticated, instead of handing it back as if it had been keyed.
- `recv_peer_add()` reanimates a zombie, or adds from a record, only when the
  bridge has a key; otherwise it asks a neighbour for the record again. The
  reanimation in `recv_adjacency_result()` requires a key too.

A peer that already holds a key is handled as before: a record with a
different key is still refused.

---

### Testing

The same ring with a build that prints the key it holds for a peer at every
failed verification, the peer and link_state debug logs on, and
`peer_orphan_grace` at 45 secs.

- Without the fix, in two of the first eight runs, 38 nodes (690 failures)
  and 5 nodes (125) held an empty key for one peer while it was
  authenticated. In the next 48 runs there was none.
- With the fix, none in 56 runs, 40 of them side by side with 40 without.
  The fault is too rare for that to measure a difference; the fix rests on
  the captured sequence above.
- Unchanged with the fix: on a 32-node graph a killed peer is dropped in
  1.0 s and a silent one in 21.2 s; cold starts of 128 and 256 compact nodes
  settle in 6 s and 19 s with no peer dropped.
- Not fixed: a long chain still ends some starts with nodes missing peers
  (23 of 40 runs with the fix, 20 of 40 without), and a ring of two-link
  nodes still storms.

---

## 2026-12-07 — stale route: a peer dropped before it authenticated left its uid in the transport

Fixes a node that logs `bloom check failed 2` on every route check after a
rolling restart, with every peer re-syncing its adjacency on each heartbeat,
until the node is restarted. Seen on 1.53.0-110 in production, where it lasted
12 hours.

Touches `raims` only: `UserDB::remove_authenticated()` in `src/user_db.cpp`.

Commits: `raims` `build_117` (1.59.0-117).

### Background

A hello or heartbeat from a peer the node has not authenticated yet still gets
a route. The heartbeat is signed with the peer's hello key, and the handler
calls `add_inbox_route()` before `on_heartbeat()`, with the comment
`need an inbox`: the challenge that starts the authentication goes to the
peer's inbox. `push_user_route()` links the route into the socket's route
list and `push_connected_user_route()` sets the peer's uid in the transport's
`uid_connected`. Only `AUTHENTICATED_STATE` is missing until the challenge
exchange completes.

### Sequence of events

On a node that has just started, with a peer that goes away before it is
authenticated. Times are from the production log; the node started at 04:43:01.

1. **04:43:02.034** The peer's first heartbeat arrives, before the node has
   authenticated it. The node logs `i_am false oldest false` and pushes a
   route for the peer, which sets the peer's uid in `uid_connected`.
2. **04:43:02.070** The peer is dropped. A neighbour relays the peer's bye,
   and the node runs `remove_authenticated( BYE_BYE )` for a bridge that never
   had `AUTHENTICATED_STATE`: `remove auth bye`. That path did not call
   `pop_source_route()`, and `user_route_reset()` then cleared
   `IN_ROUTE_LIST_STATE` on routes that stayed linked in the route list.
3. **04:43:02.077** The connection to the peer closes. `close_source_route()`
   finds the routes without the flag, logs `not in route list fd 54` and pops
   them without the bookkeeping `pop_user_route()` does, so the uid stays in
   `uid_connected`.

From then on `check_blooms()` fails on every check. `update_graph()` has no
user for that uid and maps it to index 0, so the dead peer is drawn as a link
to the oldest peer; the adjacency keeps advertising it and every peer re-syncs
the node's adjacency on each heartbeat. A restart of the node clears it.

The peer's own bye does not do this: `on_bye()` ignores a bye from a peer that
is not authenticated. It takes a neighbour's relay, which the node accepts once
it has authenticated that neighbour.

---

### The fix

`remove_authenticated()` now calls `pop_source_route()` for a bridge that was
never authenticated too, in an `else` branch after the authenticated block.
The authenticated path is unchanged.

---

### Testing

A topology of 19 nodes, replaying the sequence under gdb. The relayed bye was
applied by calling `remove_authenticated( BYE_BYE )` on the node, because a
real relay did not arrive in time in the lab.

- Without the fix, on 1.53.0-110 and 1.58.0-116: `not in route list fd 15`,
  then 39 and 37 `bloom check failed 2` in 60 seconds, and no `bloom check ok`.
- With the fix on both: no `not in route list` and no bloom failure, in five
  runs on 1.58 and one on 1.53.
- A rolling restart of all 19 nodes ends in `bloom check ok` on every node,
  with and without the fix. The transient failures while it runs are the same
  kind on both: 15 on 1.58 without the fix, 7 and 37 on 1.58 with it, 17 on
  1.53 with it.
- Mixed fleets, two nodes of one version among 17 of the other, converge in
  both directions and log only `version diff`. A node still on the old code
  gets stuck the same way: the fix protects only the node that runs it.

---

## 2026-07-08 — write-path back-pressure: buffer ceiling, stall detection, split keepalive

Reworks how a slow or wedged TCP consumer is bounded on the write side, and
splits TCP keepalive out from the write timeout so the two can be tuned
independently. Adds two new tunables (`max_write_buffer`, `blocked_stall_window`),
promotes `tcp_keepalive` to a first-class parameter, and makes the existing
`blocked_read_rate` / write-timeout knobs behave more predictably.

Touches `raims` (config plumbing in `src/session.cpp`, constants in
`include/raims/config_const.h`) and `raikv` (enforcement in `ev_net`, socket
options in `ev_tcp`).

Commits: `raims` e7239bf (`add max_buffer, stall_window, keepalive vars`),
`raikv` febf6fa (`add max_buffer, stall_window, remove linger`),
building on `raims` 84d3d4d / `raikv` 6746845 (original `blocked_read_rate`)
and `raikv` 9e04ecd (`fix blocked_read_rate`).

### Background

A single slow or frozen consumer must not be allowed to consume unbounded
memory or to hold-of-line (HOL) block every other leg it is fanned out to.
Three independent limits now govern a backed-up leg, each with a distinct job:

1. **`blocked_read_rate`** — *rate*: how fast a back-pressured leg is allowed to
   keep releasing parked readers while its own write buffer is draining.
2. **`max_write_buffer`** — *memory ceiling*: an absolute per-leg cap on
   send-buffer growth, independent of fanout or of whether anyone is parked
   behind this leg.
3. **`blocked_stall_window`** — *liveness*: how long a leg may make zero send
   progress (while backed up past `tcp_write_highwater`) before it is declared
   wedged and dropped — but only when it is actually HOL-blocking parked
   readers.

Kernel-side, `tcp_write_timeout` now also arms `TCP_USER_TIMEOUT`
(Linux) / `TCP_MAXRT` (Windows) so the OS reaps an *active* wedged-write peer
that `SO_KEEPALIVE` (idle-only) can never see.

---

### New parameters

#### `max_write_buffer` (bytes, default 256 MB)

Hard per-leg ceiling on outstanding write-buffer bytes (`wr_pending`). When a
leg's buffered send data exceeds this cap, the leg is closed with
`EV_ERR_MAX_BUFFER` ("exceeded write buffer space"). Enforced in two places:

- from `write()` on `EAGAIN`, and
- from the `check_write_poll_timeout` sweep.

This is a fanout-independent memory guard: it fires regardless of whether any
readers are parked in `bp_wait` behind the socket. Replaces the old, disabled
(`#if 0`) budget clamp inside `bp_rate_ready()`. Reloadable.

Internally the `EvConnection` field was renamed `max_buffer` →
`max_write_buffer` to match the parameter name, and it now initializes from
`poll.max_write_buffer` rather than the compile-time default.

#### `blocked_stall_window` (time, default 3 secs)

Wedged-leg detector. If a leg is backed up past `tcp_write_highwater` and makes
**zero** successful send progress within this window, it is closed with
`EV_ERR_STALL` ("exceeded write stall time"). Progress is tracked via
`active_ns`, which is bumped only by real sends — reads cannot mask a write
stall. This is a liveness trigger and only applies when the leg is HOL-blocking
parked readers, so `check_write_poll_timeout` gates it on a non-empty `bp_wait`;
a healthy consumer draining one large message keeps bumping `active_ns` and
never trips. Reloadable.

#### `tcp_keepalive` (time, default 30 secs)

Now a first-class, independently configurable parameter (`so_keepalive_ns`).
**Previously keepalive was silently aliased to `tcp_write_timeout`** — setting
the write timeout also moved the keepalive interval. That coupling is removed:
the two are now set and reloaded separately. Default raised 10s → 30s.

`SO_KEEPALIVE` only probes *idle* connections; it does nothing for a connection
with data queued unacked in the send buffer. See `tcp_write_timeout` below for
how active wedged writes are now reaped.

---

### Changed behavior

#### `tcp_write_timeout` (time, default raised 15s → 20s)

- Now also arms the kernel's unacked-data timeout so an *active* wedged-write
  peer is dropped by the OS, not left to the ~15-minute `tcp_retries2`
  retransmit horizon:
  - **Linux:** `TCP_USER_TIMEOUT` = `tcp_write_timeout` (ms).
  - **Windows:** `TCP_MAXRT` = `tcp_write_timeout` (secs, rounded up).
- The app-level write-poll timeout is now `tcp_write_timeout * 5/4` (a small
  margin over the kernel timeout so attribution stays clean).
- On an `EPOLLERR` close, `SO_ERROR` is now captured so the disconnect is
  attributable: an `ETIMEDOUT` from a `TCP_USER_TIMEOUT` abort is recorded as
  `EV_ERR_WRITE_TIMEOUT`, a peer `RST`/`HUP` as `EV_ERR_WRITE_RESET`.
- No longer aliases keepalive (see `tcp_keepalive`).

#### `blocked_read_rate` (bytes, default 25 MB)

- Now **reloadable** at runtime — moved into the `reload_parameters()` set
  alongside the other write-path knobs. Previously it could only be set at
  startup.
- `bp_rate_ready()` is now strictly rate-only: the absolute memory clamp was
  removed from the budget calculation (that job belongs to `max_write_buffer`),
  and `bp_block_ns` anchors the budget from the start of a block episode so
  partial sends don't reset it. (raikv 9e04ecd groundwork.)

---

### Other

- **`idle_busy` default lowered 16 → 8** (`raims` `SessionMgr` ctor).
- **`OPT_LINGER` removed from the default TCP listen/connect/accept option
  sets** (`raikv`). `SO_LINGER` is no longer applied by default; wedged/aborted
  connections are governed by the timeouts above instead.
- New socket error codes: `EV_ERR_MAX_BUFFER` (19), `EV_ERR_STALL` (20),
  `EV_ERR_LAST` bumped to 21. Both have `err_string()` entries.
- New virtual hooks `EvSocket::bp_check_write_max_buffer()` /
  `bp_check_write_stall()` (base returns false; `EvConnection` implements the
  real checks).
- All five parameters are printed at startup and log a line on live reload when
  their value changes.

### Config summary

| parameter              | type  | default  | reloadable | on breach            |
|------------------------|-------|----------|-----------|----------------------|
| `tcp_keepalive`        | time  | 30 secs  | yes       | (idle probe only)    |
| `tcp_write_timeout`    | time  | 20 secs  | yes       | close, WRITE_TIMEOUT |
| `blocked_read_rate`    | bytes | 25 MB    | yes       | (throttles releases) |
| `max_write_buffer`     | bytes | 256 MB   | yes       | close, MAX_BUFFER    |
| `blocked_stall_window` | time  | 3 secs   | yes       | close, STALL         |

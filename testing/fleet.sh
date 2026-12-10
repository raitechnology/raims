#!/bin/bash
# fleet.sh -- start a fleet of ms_server nodes on this machine inside a private
# network namespace, let it settle, optionally kill or stop one node, and leave
# the logs in a run directory.  report.py reads that directory.  See README.md.
set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)

usage() {
  cat <<EOF
usage: fleet.sh [options] NODES

  -t "ARGS"     topology, arguments for topogen.py     (default "--offsets 1,2")
  -s SECS       settle time after the last node starts (default 60)
  -f kill|stop  after the settle time, kill -9 or SIGSTOP one node
  -v NODE       the node the fault hits                (default n5)
  -o SECS       time to observe after the fault        (default 40)
  -p FILE       parameter lines to put under "parameters:" in the config
  -d FLAGS      ms_server debug flags, e.g. peer,link_state
  -n NAME       name of the run                        (default fleet)
  -w DIR        work directory       (default \${TMPDIR:-/tmp}/raims-testing)
  -q            do not print the report at the end

  MS_SERVER, MS_TEST_ADJ: the binaries (default: newest build under $root)
EOF
  exit 1
}

# pids of the nodes of this run: the -l argument of each is under the run directory
fleet_pids() {
  local p
  for p in $(pgrep -x "$2"); do
    if tr '\0' '\n' < /proc/$p/cmdline 2>/dev/null | grep -q -F -- "$1/"; then echo "$p"; fi
  done
}
node_pid() {
  local p
  for p in $(fleet_pids "$1" "$2"); do
    if tr '\0' '\n' < /proc/$p/cmdline | grep -A1 -x -- '-u' | grep -q -x -- "$3"; then echo "$p"; fi
  done
}

# runs inside the namespace: fleet.sh --inner RUN SETTLE FAULT VICTIM OBSERVE NAME
inner() {
  local run=$1 settle=$2 fault=$3 victim=$4 observe=$5 comm=$6
  local life=$(( settle + observe + 60 )) n=0 vpid="" user cmd
  ip link set lo up
  cd "$run" || exit 1
  date +%s.%N > t_launch
  while read -r user cmd; do
    ( timeout "$life" $cmd < /dev/null > /dev/null 2>&1; echo "$user $?" >> status ) &
    n=$(( n + 1 ))
    if [ $(( n % 8 )) -eq 0 ]; then sleep 0.1; fi
  done < cmds.txt
  date +%s.%N > t_launched
  sleep "$settle"
  date +%s.%N > t_measure
  if [ "$fault" != none ]; then
    vpid=$(node_pid "$run" "$comm" "$victim")
    date +%s.%N > t_inject
    if [ -z "$vpid" ]; then echo "no process for $victim" > fault_error
    elif [ "$fault" = kill ]; then kill -9 "$vpid"
    else kill -STOP "$vpid"
    fi
    sleep "$observe"
    date +%s.%N > t_observed
    if [ "$fault" = stop ] && [ -n "$vpid" ]; then kill -CONT "$vpid" 2>/dev/null; fi
  fi
  date +%s.%N > t_end
  # all at once, so the byes of the shutdown are not acted on by the rest
  kill $(fleet_pids "$run" "$comm") 2>/dev/null
  sleep 2
  kill -9 $(fleet_pids "$run" "$comm") 2>/dev/null
  wait
}

if [ "${1:-}" = "--inner" ]; then
  shift
  inner "$@"
  exit 0
fi

topo="--offsets 1,2"; settle=60; fault=none; victim=n5; observe=40
params=""; debug=""; name=fleet; work=${TMPDIR:-/tmp}/raims-testing; quiet=0
while getopts "t:s:f:v:o:p:d:n:w:qh" opt; do
  case $opt in
    t) topo=$OPTARG ;;   s) settle=$OPTARG ;;  f) fault=$OPTARG ;;
    v) victim=$OPTARG ;; o) observe=$OPTARG ;; p) params=$OPTARG ;;
    d) debug=$OPTARG ;;  n) name=$OPTARG ;;    w) work=$OPTARG ;;
    q) quiet=1 ;;        *) usage ;;
  esac
done
shift $(( OPTIND - 1 ))
[ $# -eq 1 ] || usage
nodes=$1
case $fault in none|kill|stop) ;; *) echo "fleet.sh: -f takes kill or stop" >&2; exit 1 ;; esac
[ "$fault" = none ] && observe=0

newest() { ls -t "$root"/*/bin/"$1" 2>/dev/null | head -1; }
server=${MS_SERVER:-$(newest ms_server)}
tool=${MS_TEST_ADJ:-$(newest ms_test_adj)}
for b in "$server" "$tool"; do
  if [ -z "$b" ] || [ ! -x "$b" ]; then
    echo "fleet.sh: ms_server or ms_test_adj not found, build first or set MS_SERVER and MS_TEST_ADJ" >&2
    exit 1
  fi
done
if ! unshare -Urn true 2>/dev/null; then
  echo "fleet.sh: unshare -Urn failed, unprivileged user namespaces are needed" >&2
  exit 1
fi
if [ -n "$params" ] && [ ! -r "$params" ]; then
  echo "fleet.sh: cannot read $params" >&2
  exit 1
fi

run=$work/$name
rm -rf "$run"
mkdir -p "$run/tmp" || exit 1
export TMPDIR=$run/tmp

if ! python3 "$here/topogen.py" "$nodes" $topo > "$run/net.txt" 2> "$run/topo.info"; then
  echo "fleet.sh: topogen.py failed:" >&2; cat "$run/topo.info" >&2
  exit 1
fi
( cd "$run" && "$tool" -l net.txt > topo.yaml 2> gen.err )
if ! grep -q '^# ms_server -d' "$run/topo.yaml"; then
  echo "fleet.sh: ms_test_adj wrote no node commands, see $run/gen.err" >&2
  exit 1
fi
if [ -n "$params" ]; then
  python3 - "$run/topo.yaml" "$params" <<'PY'
import sys
path, params = sys.argv[1], sys.argv[2]
lines = open(path).read().split("\n")
extra = ["  " + l.strip() for l in open(params).read().split("\n") if l.strip()]
out = []
done = False
for l in lines:
    out.append(l)
    if not done and l.rstrip() == "parameters:":
        out.extend(extra)
        done = True
if not done:
    out = ["parameters:"] + extra + out
open(path, "w").write("\n".join(out) + "\n")
PY
fi
dflag=""
[ -n "$debug" ] && dflag=" -f $debug"
# one line a node: user, then its command
grep -E '^# ms_server -d' "$run/topo.yaml" | sed -E 's/^# //' |
  sed -E "s#^ms_server -d [^ ]+ -u ([^ ]+)#\1 $server -d topo.yaml -u \1 -l $run/\1.log$dflag#" > "$run/cmds.txt"
{
  echo "name=$name"
  echo "nodes=$nodes"
  echo "topology=$topo"
  echo "settle=$settle"
  echo "fault=$fault"
  echo "victim=$victim"
  echo "observe=$observe"
  echo "server=$server"
  echo "debug=$debug"
  echo "parameters=$( [ -n "$params" ] && tr '\n' ';' < "$params" )"
} > "$run/run.info"

unshare -Urn bash "$0" --inner "$run" "$settle" "$fault" "$victim" "$observe" \
  "$(basename "$server")" > "$run/inner.out" 2>&1

[ $quiet -eq 1 ] || python3 "$here/report.py" "$run"
echo "$run"

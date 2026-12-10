#!/bin/bash
# run_tests.sh [TEST ...] -- the standard checks, one fleet at a time.
# With no arguments it runs all of them.  See README.md.
set -u
here=$(cd "$(dirname "$0")" && pwd)
work=${WORK:-${TMPDIR:-/tmp}/raims-testing}
nodes=${NODES:-96}        # size of the cold start fleets
fnodes=${FAULT_NODES:-32} # size of the fleets that get a fault
compact="--offsets 1,2 --rewire 0.5"

# NAME NODES TOPOLOGY "fleet.sh options" "report.py checks"
all_tests() {
  cat <<EOF
ring_cold_start|$nodes|--offsets 1|-s 40|--converge-within 30 --max-removals 0
line_cold_start|$nodes|--offsets 1 --line|-s 40|--converge-within 30 --max-removals 0
compact_cold_start|$nodes|$compact|-s 40|--converge-within 30 --max-removals 0
ring_kill|$fnodes|--offsets 1|-s 20 -f kill -o 20|--converge-within 15 --drop-within 5 --max-collateral 0
compact_kill|$fnodes|$compact|-s 20 -f kill -o 20|--converge-within 15 --drop-within 5 --max-collateral 0
compact_stop|$fnodes|$compact|-s 20 -f stop -o 40|--converge-within 15 --drop-within 30 --max-collateral 0
EOF
}

failed=0; ran=0
while IFS='|' read -r name n topo opts checks; do
  if [ $# -gt 0 ]; then
    case " $* " in *" $name "*) ;; *) continue ;; esac
  fi
  ran=$(( ran + 1 ))
  run=$work/$name
  if ! "$here/fleet.sh" -q -w "$work" -n "$name" -t "$topo" $opts "$n" > /dev/null; then
    echo "FAIL $name: fleet.sh could not run"
    failed=$(( failed + 1 ))
    continue
  fi
  if python3 "$here/report.py" "$run" $checks > "$run/report.txt" 2>&1; then
    echo "PASS $name"
  else
    echo "FAIL $name: $(grep '^result' "$run/report.txt" | sed 's/^result *FAIL: //')"
    echo "     see $run/report.txt"
    failed=$(( failed + 1 ))
  fi
done < <(all_tests)

if [ $ran -eq 0 ]; then
  echo "no such test: $*" >&2
  echo "tests: $(all_tests | cut -d'|' -f1 | tr '\n' ' ')" >&2
  exit 2
fi
echo "$(( ran - failed )) of $ran passed"
[ $failed -eq 0 ]

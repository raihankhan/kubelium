#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# KUBELIUM soak harness.
#
# A 30-second benchmark cannot detect a slow leak. A leak that grows 1 MB/hour
# looks perfect in every benchmark and OOMs the node in week three. This runs
# sustained load for hours and records a time series, so a growth SLOPE is
# visible rather than inferred.
#
# What it proves, and what it does not:
#   - A flat RSS and flat table sizes over hours is evidence of no leak.
#   - It does not prove the absence of a leak that only appears under
#     conditions this harness does not reproduce.
#
# The generator is restarted per window rather than run once for hours: a single
# long run would exhaust the ephemeral port range and start failing
# connections, which would reduce load and mask a leak.

set -uo pipefail

SENSOR=${SENSOR:-/tmp/v3/kubelium}
CFG=${CFG:-/tmp/bench-cfg.yaml}
LOADGEN=${LOADGEN:-/tmp/loadgen}
SINK=${SINK:-/tmp/sink}
SOCK=${SOCK:-/var/run/kubelium/kubelium.sock}
OUT=${OUT:-/tmp/soak}
DURATION=${DURATION:-3600}      # total soak seconds
WINDOW=${WINDOW:-60}            # per generator invocation
RATE=${RATE:-1000}
MODE=${MODE:-connect}
SAMPLE_INTERVAL=${SAMPLE_INTERVAL:-10}

SUDO=sudo

ulimit -n 65536 2>/dev/null || echo "WARN: could not raise ulimit -n"
$SUDO sysctl -w net.ipv4.ip_local_port_range="10000 65000" >/dev/null 2>&1 || true
# Reuse TIME_WAIT sockets for loopback: without this a 1000/s churn exhausts
# the port range inside the TIME_WAIT window and the generator starts failing,
# which would reduce load and mask a leak.
$SUDO sysctl -w net.ipv4.tcp_tw_reuse=2 >/dev/null 2>&1 || true

mkdir -p "$OUT"
SERIES="$OUT/series.csv"
EVENTS="$OUT/events.log"
: > "$SERIES"

log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/soak.log"; }

$SUDO pkill -9 -f "^$SENSOR run" 2>/dev/null
$SUDO pkill -9 -f "^$SINK" 2>/dev/null
sleep 2

setsid "$SINK" -tcp 127.0.0.1:19999 -tcp6 "[::1]:19999" -udp 127.0.0.1:5353 \
    >"$OUT/sink.log" 2>&1 </dev/null &
sleep 2

$SUDO setsid "$SENSOR" run --config="$CFG" >/dev/null 2>"$OUT/sensor-err.log" &
sleep 8

spid=$(pgrep -f "^$SENSOR run" 2>/dev/null | head -1)
if [ -z "$spid" ]; then
    log "FAIL: sensor did not start"
    tail -5 "$OUT/sensor-err.log" 2>/dev/null
    exit 1
fi

comm=$(cat "/proc/$spid/comm" 2>/dev/null || echo unknown)
if [ "$comm" != "kubelium" ]; then
    log "FAIL: pid $spid is '$comm', not kubelium; refusing to report"
    exit 1
fi
log "sensor pid=$spid comm=$comm"

# sample writes one row of resource usage and internal table sizes.
sample() {
    local stat rest utime stime rss_kb json
    stat=$(cat "/proc/$spid/stat" 2>/dev/null) || return 1
    rest=${stat#*') '}
    # shellcheck disable=SC2086
    set -- $rest
    utime=${12:-0}
    stime=${13:-0}
    rss_kb=$(awk '/^VmRSS:/ {print $2}' "/proc/$spid/status" 2>/dev/null || echo 0)

    json=$($SUDO curl -s --max-time 3 --unix-socket "$SOCK" \
        http://kubelium/v1/status 2>/dev/null)

    local row
    # Column order is load-bearing: the analysis below indexes these positionally.
    #   5  flowTable.entries        6  flowTable.maxEntries   7  flowTable.evicted
    #   8  processCache.entries     9  udp.buckets           10  reader.recordsLost
    #  11  reader.recordsRead      12  export.written        13  export.writeFailures
    #  14  active_sockets          15  process_state         16  ringbuf_reserve_failures
    #  17  map_update_failures
    row=$(echo "$json" | jq -r '
        def n(f): (f // 0);
        def me(name): ([.maps[]? | select(.name == name) | .entries][0] // 0);
        [ n(.flowTable.entries), n(.flowTable.maxEntries), n(.flowTable.evicted),
          n(.processCache.entries), n(.udp.buckets),
          n(.reader.recordsLost), n(.reader.recordsRead),
          n(.export.written), n(.export.writeFailures),
          me("active_sockets"), me("process_state"),
          n(.kernelCounters.ringbuf_reserve_failures),
          n(.kernelCounters.map_update_failures) ] | @csv' 2>/dev/null)

    echo "$(date +%s),$utime,$stime,$rss_kb,${row:-,,,,,,,,,,,}" >> "$SERIES"
}

log "soak: ${DURATION}s at ${RATE}/s mode=$MODE window=${WINDOW}s sample=${SAMPLE_INTERVAL}s"

start=$(date +%s)
elapsed=0
window=0

while [ $elapsed -lt "$DURATION" ]; do
    window=$((window + 1))

    # Restart the generator each window so TIME_WAIT pressure stays bounded.
    $LOADGEN -mode "$MODE" -rate "$RATE" -duration "${WINDOW}s" \
        >"$OUT/gen-$window.out" 2>/dev/null &
    genpid=$!

    # Sample while the window runs.
    wend=$(( $(date +%s) + WINDOW ))
    while [ $(date +%s) -lt $wend ]; do
        sample
        sleep "$SAMPLE_INTERVAL"
    done

    wait $genpid 2>/dev/null
    result=$(grep RESULT "$OUT/gen-$window.out" 2>/dev/null)
    elapsed=$(( $(date +%s) - start ))

    rss_now=$(awk -F, 'END {print $4/1024}' "$SERIES" 2>/dev/null)
    log "window=$window elapsed=${elapsed}s rss=${rss_now}MB $result"
done

# Drain, then final sample.
sleep 5
sample

$SUDO kill -TERM "$spid" 2>/dev/null
sleep 3
$SUDO kill -KILL "$spid" 2>/dev/null
$SUDO pkill -9 -f "^$SINK" 2>/dev/null

log ""
log "=== SOAK ANALYSIS ==="

# A leak shows as a positive slope. Comparing the mean of the last quarter
# against the first quarter is robust against GC sawtooth, which a
# first-vs-last comparison would misread.
#
# Column indices MUST match the jq projection in sample(). Getting these wrong
# silently reports one counter as another, which is worse than reporting
# nothing: an earlier version of this script read recordsRead as recordsLost
# and declared a 1.9M-record loss that never happened.
#
#   4 rss_kb   5 flowEntries   7 flowEvicted   8 procEntries   9 udpBuckets
#  10 recordsLost  11 recordsRead  13 writeFailures  14 activeSockets
#  16 ringbufReserveFailures  17 mapUpdateFailures
awk -F, '
NR == 1 { next }
{
    n++
    rss[n] = $4/1024
    t[n]  = $1
    flow[n] = $5
    proc[n] = $8
    if ($5  > maxflow) maxflow = $5
    if ($7  > maxevict) maxevict = $7
    if ($8  > maxproc) maxproc = $8
    if ($9  > maxudp)  maxudp  = $9
    if ($10 > maxlost) maxlost = $10
    if ($13 > maxwf)   maxwf   = $13
    if ($14 > maxsock) maxsock = $14
    if ($16 > maxrb)   maxrb   = $16
    if ($17 > maxmu)   maxmu   = $17
    if (n == 1 || rss[n] < rssmin) rssmin = rss[n]
    if (n == 1 || rss[n] > rssmax) rssmax = rss[n]
}
END {
    if (n < 8) { print "FAIL: too few samples to detect a trend"; exit }

    span = (t[n] - t[1]) / 3600.0
    printf "samples=%d span=%.2fh\n", n, span
    printf "rss min=%.1fMB max=%.1fMB final=%.1fMB\n", rssmin, rssmax, rss[n]

    # The whole-run slope is dominated by WARMUP: the flow table fills to its
    # ceiling and the heap grows to hold it. That growth is bounded and
    # expected, so a whole-run slope overstates the leak risk and would report
    # a leak on a perfectly healthy process.
    #
    # The leak question is whether RSS keeps climbing AFTER the tables reach
    # steady state, so the slope is measured over the second half only.
    half = int(n/2); if (half < 4) half = 4
    sx=0; sy=0; sxy=0; sxx=0; m=0
    for (i = n-half+1; i <= n; i++) {
        x = (t[i] - t[n-half+1]) / 3600.0
        y = rss[i]
        sx += x; sy += y; sxy += x*y; sxx += x*x; m++
    }
    denom = (m*sxx - sx*sx)
    if (denom > 0) {
        slope = (m*sxy - sx*sy) / denom
        printf "steady-state rss slope (second half, n=%d) = %+.2f MB/hour\n", m, slope
        if (slope > 5.0)
            print "  VERDICT: GROWING - investigate; a leak is not ruled out"
        else if (slope > 1.0)
            print "  VERDICT: SLIGHT GROWTH - within GC sawtooth, but re-check with a longer run"
        else
            print "  VERDICT: FLAT - no leak evident at this duration"
    } else {
        print "steady-state slope: insufficient time span"
    }

    printf "peak flowTable=%d/100000 evicted=%d\n", maxflow, maxevict
    printf "peak processCache=%d udpBuckets=%d active_sockets=%d\n", maxproc, maxudp, maxsock
    printf "peak recordsLost=%d writeFailures=%d ringbufReserveFailures=%d mapUpdateFailures=%d\n",
        maxlost, maxwf, maxrb, maxmu
    if (maxlost > 0 || maxwf > 0 || maxrb > 0 || maxmu > 0)
        print "NOTE: loss counters non-zero; a leak assessment is only valid with no loss"
    else
        print "loss counters all zero"
}' "$SERIES" | tee -a "$OUT/soak.log"

log ""
log "series: $SERIES"
log "log:    $OUT/soak.log"

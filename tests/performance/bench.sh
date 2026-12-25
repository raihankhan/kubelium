#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# KUBELIUM performance benchmark harness.
#
# Measures the SENSOR process's CPU and RSS while a separate load generator
# drives traffic. The generator runs as a different process, so its cost is
# never attributed to the sensor.
#
# Targets from PLAN.md §22:
#   - CPU under 5% of ONE core at 1,000 new TCP connections/sec
#   - Memory under 150 MB
#   - No unbounded map or cache growth
#
# These are ENGINEERING TARGETS, not proven properties (PLAN.md §22). This
# harness produces the evidence; it does not assert the targets are met.
#
# Requires root for the sensor and for reading the 0600 status socket.

set -uo pipefail

SENSOR=${SENSOR:-/tmp/kubelium}
CFG=${CFG:-/tmp/bench-cfg.yaml}
LOADGEN=${LOADGEN:-/tmp/loadgen}
SINK=${SINK:-/tmp/sink}
SOCK=${SOCK:-/var/run/kubelium/kubelium.sock}
RESULTS=${RESULTS:-/tmp/bench-results.txt}
SAMPLE_INTERVAL=${SAMPLE_INTERVAL:-1}
OUTDIR=${OUTDIR:-/tmp}

# The sensor runs as root and its socket is 0600 in a 0750 root-owned
# directory, so every readiness check, kill, and status query needs sudo. A
# non-root `test -S` on the socket fails with EACCES and would make every case
# report "sensor did not start".
SUDO=sudo

# Raise the fd limit: the default 1024 throttles a high-churn generator and
# would understate the achieved rate.
ulimit -n 65536 2>/dev/null || echo "WARN: could not raise ulimit -n"

# Widen the ephemeral port range so connection churn does not exhaust 4-tuples.
$SUDO sysctl -w net.ipv4.ip_local_port_range="10000 65000" >/dev/null 2>&1 || true

: > "$RESULTS"

log() { echo "$*" | tee -a "$RESULTS"; }

# kill_sensor stops any running sensor.
#
# The pattern is ANCHORED so it cannot match this script's own command line:
# an unanchored `pkill -f "/tmp/kubelium run"` matches the `bash -c` wrapper
# that carries the pattern as an argument, and kills the harness itself.
kill_sensor() {
    $SUDO pkill -f "^$SENSOR run" 2>/dev/null
    sleep 2
    # A sensor that ignored SIGTERM would still hold the socket.
    $SUDO pkill -9 -f "^$SENSOR run" 2>/dev/null
    return 0
}

# sample_proc writes a CSV row of the sensor's resource usage.
#
# utime+stime are in clock ticks (USER_HZ=100), so the delta divided by the
# elapsed interval and by USER_HZ gives cores consumed.
sample_proc() {
    local pid=$1
    local out=$2

    if [ ! -r "/proc/$pid/stat" ]; then
        return 1
    fi

    # Field 14 = utime, 15 = stime. The comm field can contain spaces and
    # parens, so fields are taken after the LAST ')'.
    local stat
    stat=$(cat "/proc/$pid/stat" 2>/dev/null) || return 1
    local rest=${stat#*') '}
    # shellcheck disable=SC2086
    set -- $rest
    # After the comm, field indices shift by 2: utime is $12, stime is $13.
    local utime=${12:-0}
    local stime=${13:-0}

    local rss_kb=0
    if [ -r "/proc/$pid/status" ]; then
        rss_kb=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo 0)
    fi

    echo "$(date +%s.%N),$utime,$stime,$rss_kb" >> "$out"
}

# sample_status writes a CSV row of the sensor's internal table sizes.
#
# This is the evidence for the third PLAN.md §22 target: an entry count that
# climbs toward its ceiling and then plateaus is bounded; one that climbs
# without limit is a leak. recordsLost is included because a reader that falls
# behind makes every other number meaningless.
sample_status() {
    local out=$1

    local json
    json=$($SUDO curl -s --max-time 2 --unix-socket "$SOCK" \
        http://kubelium/v1/status 2>/dev/null) || return 1
    [ -z "$json" ] && return 1

    local row
    row=$(echo "$json" | jq -r '
        def n(f): (f // 0);
        def mapEntries(name): ([.maps[]? | select(.name == name) | .entries][0] // 0);
        [
            n(.flowTable.entries),
            n(.flowTable.maxEntries),
            n(.flowTable.evicted),
            n(.processCache.entries),
            n(.processCache.maxEntries),
            n(.processCache.evictions),
            n(.udp.buckets),
            n(.reader.recordsLost),
            n(.reader.recordsRead),
            n(.export.written),
            n(.export.writeFailures),
            mapEntries("active_sockets"),
            mapEntries("process_state"),
            n(.kernelCounters.ringbuf_reserve_failures),
            n(.kernelCounters.map_update_failures)
        ] | @csv' 2>/dev/null) || return 1

    [ -z "$row" ] && return 1
    echo "$(date +%s.%N),$row" >> "$out"
}

# wait_ready blocks until the sensor's status socket is being served.
#
# Readiness is the socket, not a log line: the benchmark runs at log level
# warn, where info messages such as "waiting for network activity" are never
# emitted. The socket check needs sudo because it is 0600 in a 0750 dir.
wait_ready() {
    local spid=$1
    local waited=0

    while [ $waited -lt 40 ]; do
        if [ -n "$spid" ] && [ -d "/proc/$spid" ] && $SUDO test -S "$SOCK"; then
            # A socket file can linger after the listener dies; a successful
            # status query proves the API is actually serving.
            if $SUDO curl -s --max-time 2 --unix-socket "$SOCK" \
                http://kubelium/healthz >/dev/null 2>&1; then
                echo "$waited"
                return 0
            fi
        fi
        sleep 1
        waited=$((waited + 1))
    done

    return 1
}

# run_case runs one benchmark scenario.
run_case() {
    local name=$1 mode=$2 rate=$3 duration=$4 extra=${5:-}
    local discard=${6:-no}

    log ""
    log "=== CASE: $name (mode=$mode rate=$rate duration=$duration $extra discard=$discard) ==="

    # Guarantee a clean slate: a previous case's sensor would otherwise still
    # hold the status socket, and the new sensor refuses to start.
    kill_sensor

    local samples="$OUTDIR/bench-samples-$name.csv"
    local stats="$OUTDIR/bench-stats-$name.csv"
    local outfile="$OUTDIR/bench-out-$name.jsonl"
    local errfile="$OUTDIR/bench-err-$name.log"
    : > "$samples"
    : > "$stats"

    # Start the sensor. discard=yes sends events to /dev/null, which isolates
    # the eBPF and aggregation cost from the JSON encoding and disk write cost.
    if [ "$discard" = "yes" ]; then
        $SUDO setsid "$SENSOR" run --config="$CFG" >/dev/null 2>"$errfile" &
    else
        $SUDO setsid "$SENSOR" run --config="$CFG" >"$outfile" 2>"$errfile" &
    fi
    local wrapper=$!

    # Find the REAL kubelium PID. $! is the PID of sudo, not of the sensor, and
    # sampling sudo measures nothing: its CPU is ~0 and its RSS is a few MB.
    local spid=""
    local waited=0
    while [ $waited -lt 15 ]; do
        spid=$(pgrep -f "^$SENSOR run" 2>/dev/null | head -1)
        [ -n "$spid" ] && break
        sleep 1
        waited=$((waited + 1))
    done

    if [ -z "$spid" ]; then
        log "FAIL: sensor process never appeared"
        log "$(tail -5 "$errfile" 2>/dev/null)"
        kill_sensor
        return 1
    fi

    local ready_after
    if ! ready_after=$(wait_ready "$spid"); then
        log "FAIL: sensor pid=$spid never served its status socket"
        log "$(tail -5 "$errfile" 2>/dev/null)"
        kill_sensor
        return 1
    fi

    log "sensor pid=$spid ready after ${ready_after}s (wrapper pid=$wrapper)"

    # Confirm we are sampling the sensor and not a wrapper.
    local comm
    comm=$(cat "/proc/$spid/comm" 2>/dev/null || echo unknown)
    log "sampling process comm=$comm"
    if [ "$comm" != "kubelium" ]; then
        log "FAIL: pid $spid is '$comm', not kubelium; refusing to report a bogus number"
        kill_sensor
        return 1
    fi

    # Baseline: table sizes before any load. Growth is measured against this.
    sample_status "$stats"
    local baseline
    baseline=$(tail -1 "$stats" 2>/dev/null)

    # Start sampling in the background.
    local sampler statsampler
    (
        while [ -d "/proc/$spid" ]; do
            sample_proc "$spid" "$samples"
            sleep "$SAMPLE_INTERVAL"
        done
    ) &
    sampler=$!

    (
        while [ -d "/proc/$spid" ]; do
            sample_status "$stats"
            sleep "$SAMPLE_INTERVAL"
        done
    ) &
    statsampler=$!

    # Drive load. The window is bracketed so CPU can be attributed to the load
    # period alone rather than diluted by the idle lead-in and drain.
    local load_start load_end
    load_start=$(date +%s.%N)
    local gen_out
    gen_out=$($LOADGEN -mode "$mode" -rate "$rate" -duration "$duration" $extra 2>/dev/null | grep RESULT)
    load_end=$(date +%s.%N)
    log "generator: $gen_out"

    # Let the sensor drain, then stop it.
    sleep 2
    sample_status "$stats"
    local final
    final=$(tail -1 "$stats" 2>/dev/null)

    $SUDO kill -TERM "$spid" 2>/dev/null
    sleep 3
    $SUDO kill -KILL "$spid" 2>/dev/null
    wait "$sampler" 2>/dev/null
    wait "$statsampler" 2>/dev/null
    kill_sensor

    analyse "$name" "$samples" "$stats" "$gen_out" "$load_start" "$load_end" \
        "$baseline" "$final" "$outfile"
}

# analyse computes CPU and memory from the samples.
analyse() {
    local name=$1 samples=$2 stats=$3 gen_out=$4
    local load_start=$5 load_end=$6 baseline=$7 final=$8 outfile=$9

    if [ ! -s "$samples" ]; then
        log "FAIL: no samples collected for $name"
        return 1
    fi

    # Whole-window and load-window CPU. The load window is the honest number
    # for "CPU at N connections/sec": averaging over idle time would understate
    # it by however long the harness spent starting and draining.
    local report
    report=$(awk -F, -v ls="$load_start" -v le="$load_end" '
    NR == 1 { t0=$1; u0=$2; s0=$3; maxrss=$4; first=$4; next }
    {
        dt = $1 - t0
        if (dt <= 0) next
        du = $2 - u0
        ds = $3 - s0
        cpu_sec = (du + ds) / 100.0
        cores = cpu_sec / dt
        if ($4 > maxrss) maxrss = $4
        last = $4
        n++
        if ($1 >= ls && $1 <= le) {
            if (!inwin) { win_t0=$1; win_u0=$2; win_s0=$3; inwin=1 }
            win_t1=$1; win_u1=$2; win_s1=$3
            win_n++
            if ($4 > win_maxrss) win_maxrss = $4
        }
    }
    END {
        if (n == 0) { print "FAIL: insufficient samples"; exit }
        win_dt = win_t1 - win_t0
        win_cpu = ((win_u1 - win_u0) + (win_s1 - win_s0)) / 100.0
        win_cores = (win_dt > 0) ? win_cpu / win_dt : 0
        printf "samples=%d window=%.1fs cpu_seconds=%.2f avg_cores=%.4f avg_pct_of_one_core=%.2f max_rss_mb=%.1f last_rss_mb=%.1f load_window=%.1fs load_cpu_seconds=%.2f load_pct_of_one_core=%.2f load_max_rss_mb=%.1f rss_growth_mb=%.1f",
            n, dt, cpu_sec, cores, cores*100, maxrss/1024, last/1024,
            win_dt, win_cpu, win_cores*100, win_maxrss/1024,
            (last - first)/1024
    }' "$samples")

    log "RESULT $name: $report"

    # Extract the headline numbers and compare with the targets.
    local pct rss
    pct=$(echo "$report" | grep -oE 'load_pct_of_one_core=[0-9.]+' | cut -d= -f2)
    rss=$(echo "$report" | grep -oE 'load_max_rss_mb=[0-9.]+' | cut -d= -f2)

    if [ -n "$pct" ]; then
        if awk -v p="$pct" 'BEGIN { exit (p < 5.0) ? 0 : 1 }'; then
            log "  CPU: ${pct}% of one core -> WITHIN the 5% target"
        else
            log "  CPU: ${pct}% of one core -> EXCEEDS the 5% target"
        fi
    fi

    if [ -n "$rss" ]; then
        if awk -v r="$rss" 'BEGIN { exit (r < 150.0) ? 0 : 1 }'; then
            log "  MEM: ${rss} MB -> WITHIN the 150 MB target"
        else
            log "  MEM: ${rss} MB -> EXCEEDS the 150 MB target"
        fi
    fi

    # Table growth: the third PLAN.md §22 target.
    log "  --- table growth (baseline -> peak -> final) ---"
    if [ -s "$stats" ]; then
        awk -F, '
        NR == 1 {
            for (i = 2; i <= NF; i++) { base[i] = $i; peak[i] = $i }
            next
        }
        {
            for (i = 2; i <= NF; i++) if ($i > peak[i]) peak[i] = $i
            for (i = 2; i <= NF; i++) fin[i] = $i
            rows++
        }
        END {
            if (rows == 0) { print "    (no status samples)"; exit }
            split("flowEntries flowMaxEntries flowEvicted procEntries procMaxEntries procEvictions udpBuckets recordsLost recordsRead exported writeFailures activeSockets processState ringbufReserveFailures mapUpdateFailures", names, " ")
            for (i = 2; i <= length(names) + 1; i++) {
                idx = i - 1
                printf "    %-24s base=%-9s peak=%-9s final=%-9s\n", names[idx], base[i], peak[i], fin[i]
            }
        }' "$stats" | tee -a "$RESULTS"
    else
        log "    (no status samples collected)"
    fi

    # A bounded table plateaus; a leak climbs. Peak-vs-ceiling is the check.
    local peak_flow peak_proc peak_sock
    peak_flow=$(awk -F, 'NR>1 { if ($2 > m) m=$2 } END { print m+0 }' "$stats" 2>/dev/null)
    peak_proc=$(awk -F, 'NR>1 { if ($5 > m) m=$5 } END { print m+0 }' "$stats" 2>/dev/null)
    peak_sock=$(awk -F, 'NR>1 { if ($13 > m) m=$13 } END { print m+0 }' "$stats" 2>/dev/null)

    log "  --- boundedness ---"
    log "    flow table peak=${peak_flow:-?} / ceiling=$(awk -F, 'NR==2 {print $3}' "$stats" 2>/dev/null)"
    log "    process cache peak=${peak_proc:-?} / ceiling=$(awk -F, 'NR==2 {print $6}' "$stats" 2>/dev/null)"
    log "    active_sockets peak=${peak_sock:-?} / ceiling=65536 (LRU)"

    # Event and loss counters from the sensor's own output.
    local events lost
    if [ -f "$outfile" ]; then
        events=$(grep -c '"eventType"' "$outfile" 2>/dev/null || echo 0)
        local bytes
        bytes=$(stat -c %s "$outfile" 2>/dev/null || echo 0)
        log "  events exported: $events (${bytes} bytes)"
        if [ "$events" -gt 0 ]; then
            log "  export amplification: $(awk -v e="$events" -v b="$bytes" 'BEGIN { printf "%.0f bytes/event", b/e }')"
        fi
        # Event mix, which shows what the sensor actually produced.
        log "  event mix:"
        grep -oE '"eventType":"[^"]+"' "$outfile" 2>/dev/null | sort | uniq -c | \
            sort -rn | head -8 | sed 's/^/    /' | tee -a "$RESULTS"
    fi

    lost=$(awk -F, 'NR>1 { if ($9 > m) m=$9 } END { print m+0 }' "$stats" 2>/dev/null)
    log "  reader records lost (peak): ${lost:-?}"
}

# --- main --------------------------------------------------------------------

log "KUBELIUM performance benchmark"
log "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "host: $(uname -srm)"
log "cpus: $(nproc)"
log "kernel: $(uname -r)"
log "ulimit -n: $(ulimit -Sn)"
log "sensor: $SENSOR"
log "config: $CFG"
log ""

# Start the responder.
#
# A single-accept tool like nc exits after one connection, so a churn benchmark
# would measure the sink's restart latency rather than the sensor. The sink
# binary accepts concurrently for its whole lifetime.
start_sink() {
    $SUDO pkill -f "^$SINK" 2>/dev/null
    sleep 1

    setsid "$SINK" \
        -tcp 127.0.0.1:19999 \
        -tcp6 "[::1]:19999" \
        -udp 127.0.0.1:5353 \
        >"$OUTDIR/sink.log" 2>&1 </dev/null &

    sleep 2
    if ! pgrep -f "^$SINK" >/dev/null 2>&1; then
        log "FAIL: sink did not start"
        cat "$OUTDIR/sink.log" 2>/dev/null
        exit 1
    fi
    log "sink started: $(head -3 "$OUTDIR/sink.log" 2>/dev/null | tr '\n' ' ')"
}

start_sink

# Case 1: the PLAN.md §22 headline workload — 1,000 new TCP connections/sec.
run_case "tcp-1000cps" connect 1000 30s

# Case 2: the headline workload with export discarded, to separate the eBPF and
# aggregation cost from the JSON encoding and disk write cost.
run_case "tcp-1000cps-nodisk" connect 1000 30s "" yes

# Case 3: high connection churn, well above the headline rate.
run_case "tcp-5000cps" connect 5000 30s

# Case 4: low connection rate, the other end of the range.
run_case "tcp-100cps" connect 100 30s

# Case 5: DNS volume, which exercises the parser.
run_case "dns-2000qps" dns 2000 30s "-target 127.0.0.1:5353"

# Case 6: IPv6, verified separately because the tuple handling differs.
run_case "tcp-v6-1000cps" connect 1000 30s "-target [::1]:19999 -v6"

log ""
log "=== SUMMARY ==="
grep "^RESULT" "$RESULTS" | tail -20
log ""
log "full results: $RESULTS"

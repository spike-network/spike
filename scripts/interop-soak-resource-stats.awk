BEGIN {
    FS = "\t"
}

NR > 1 {
    timestamp = $5
    pid = $6
    observed[timestamp] = 1
    snapshot_pid[timestamp, pid] = 1
    fd[timestamp] += $7
    rss[timestamp] += $8
    rss_by_pid[timestamp, pid] = $8
    tasks[timestamp] += $9
    if ($10 == "baseline") {
        baseline_observed[timestamp] = 1
        baseline_pid[pid] = 1
    }
    if ($10 == "final") {
        final_observed[timestamp] = 1
        final_pid[pid] = 1
    }
}

function complete_snapshot(timestamp, pid) {
    if (baseline_pid_count == 0) {
        return 1
    }
    for (pid in baseline_pid) {
        if (!((timestamp, pid) in snapshot_pid)) {
            return 0
        }
    }
    return 1
}

END {
    for (pid in baseline_pid) {
        baseline_pid_count++
        if (!(pid in final_pid)) {
            pid_mismatch = 1
        }
    }
    for (pid in final_pid) {
        if (!(pid in baseline_pid)) {
            pid_mismatch = 1
        }
    }

    for (timestamp in observed) {
        if (!complete_snapshot(timestamp)) {
            continue
        }
        count++
        if (first == "" || timestamp < first) {
            first = timestamp
        }
        if (last == "" || timestamp > last) {
            last = timestamp
        }
        if (fd[timestamp] > peak_fd) {
            peak_fd = fd[timestamp]
        }
        if (rss[timestamp] > peak_rss) {
            peak_rss = rss[timestamp]
        }
        if (tasks[timestamp] > peak_tasks) {
            peak_tasks = tasks[timestamp]
        }
    }
    for (timestamp in baseline_observed) {
        if (!complete_snapshot(timestamp)) {
            continue
        }
        baseline_count++
        if (baseline_last == "" || timestamp > baseline_last) {
            baseline_last = timestamp
        }
    }
    for (timestamp in final_observed) {
        if (!complete_snapshot(timestamp)) {
            continue
        }
        final_count++
        if (final_last == "" || timestamp > final_last) {
            final_last = timestamp
        }
    }

    initial = baseline_last == "" ? first : baseline_last
    final = final_last == "" ? last : final_last
    for (pid in baseline_pid) {
        growth = rss_by_pid[final, pid] - rss_by_pid[initial, pid]
        if (growth > max_process_rss_growth) {
            max_process_rss_growth = growth
        }
    }
    printf "%d %d %d %d %d %d %d %d %d %d %d %d %d %d %d", \
        count, baseline_count, final_count, baseline_pid_count, pid_mismatch, \
        fd[initial], fd[final], peak_fd, rss[initial], rss[final], peak_rss, \
        max_process_rss_growth, tasks[initial], tasks[final], peak_tasks
}

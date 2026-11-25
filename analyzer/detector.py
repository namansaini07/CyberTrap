"""Detect repeated failed logins in parsed Cowrie events."""

from datetime import timedelta

import pandas as pd


def highest_count_in_window(timestamps, window):
    """Find the largest number of attempts within a time window."""
    start = 0
    highest_count = 0

    # The timestamps must already be sorted from oldest to newest.
    for end in range(len(timestamps)):
        # Move the start forward until it is inside the window.
        while timestamps[end] - timestamps[start] > window:
            start += 1

        count = end - start + 1
        highest_count = max(highest_count, count)

    return highest_count


def assign_severity(peak_failures, fast_failures, threshold):
    """Assign a severity to a suspicious IP."""
    if peak_failures >= 4 * threshold or fast_failures >= 2 * threshold:
        return "High"

    if peak_failures >= 2 * threshold or fast_failures >= threshold:
        return "Medium"

    return "Low"


def detect_suspicious_ips(events, threshold=5, window_minutes=10):
    """Summarize failed logins and flag IPs with repeated failures.

    threshold: Minimum failures in the time window to flag an IP.
    window_minutes: Length of the detection window in minutes.
    """
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
        raise ValueError("threshold must be a positive whole number")

    if window_minutes <= 0:
        raise ValueError("window_minutes must be greater than zero")

    columns = [
        "src_ip",
        "total_failures",
        "peak_failures",
        "fast_failures",
        "suspicious",
        "severity",
    ]

    # Work only with failed login events.
    failures = events.loc[
        events["event_type"] == "cowrie.login.failed",
        ["src_ip", "timestamp"],
    ].copy()

    # Convert times to UTC; invalid timestamps become NaT.
    failures["timestamp"] = pd.to_datetime(
        failures["timestamp"], utc=True, errors="coerce"
    )

    # Without an IP or valid time, an event cannot be counted reliably.
    failures = failures.dropna(subset=["src_ip", "timestamp"])
    failures = failures[failures["src_ip"].astype(str).str.strip() != ""]

    window = timedelta(minutes=window_minutes)

    # The speed check uses one minute, or the detection window if shorter.
    fast_window = min(timedelta(minutes=1), window)

    summary = []

    for src_ip, group in failures.groupby("src_ip"):
        timestamps = sorted(group["timestamp"].tolist())

        peak_failures = highest_count_in_window(timestamps, window)
        fast_failures = highest_count_in_window(timestamps, fast_window)
        suspicious = peak_failures >= threshold

        severity = None
        if suspicious:
            severity = assign_severity(
                peak_failures, fast_failures, threshold
            )

        summary.append(
            {
                "src_ip": src_ip,
                "total_failures": len(timestamps),
                "peak_failures": peak_failures,
                "fast_failures": fast_failures,
                "suspicious": suspicious,
                "severity": severity,
            }
        )

    return pd.DataFrame(summary, columns=columns)
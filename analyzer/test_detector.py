"""Check detector severity using sample failed logins."""

import pandas as pd

from detector import detect_suspicious_ips


def make_events(times):
    """Create sample failed-login events for one IP."""
    return pd.DataFrame(
        {
            "event_type": ["cowrie.login.failed"] * len(times),
            "src_ip": ["192.0.2.1"] * len(times),
            "timestamp": times,
        }
    )


# Two failures two minutes apart: suspicious, but not fast.
events = make_events(
    ["2026-01-01T10:00:00Z", "2026-01-01T10:02:00Z"]
)

result = detect_suspicious_ips(events, threshold=2, window_minutes=10)
print(result.to_string(index=False))

# Four failures within one minute: High severity for threshold 2.
events = make_events(
    [
        "2026-01-01T10:00:00Z",
        "2026-01-01T10:00:10Z",
        "2026-01-01T10:00:20Z",
        "2026-01-01T10:00:30Z",
    ]
)

result = detect_suspicious_ips(events, threshold=2, window_minutes=10)
print("\nHigh severity test:")
print(result.to_string(index=False))
# Two failures more than 10 minutes apart should not be flagged.
events = make_events(
    ["2026-01-01T10:00:00Z", "2026-01-01T10:11:00Z"]
)

result = detect_suspicious_ips(events, threshold=2, window_minutes=10)
print("\nTime window test:")
print(result.to_string(index=False))
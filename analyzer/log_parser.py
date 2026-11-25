"""Read Cowrie JSON logs into a pandas DataFrame."""

import json
from pathlib import Path

import pandas as pd


COLUMNS = [
    "timestamp",
    "src_ip",
    "username",
    "password",
    "event_type",
    "login_result",
    "session_id",
    "command",
]


def get_login_result(event_type):
    """Return the result for a login event."""
    if event_type == "cowrie.login.success":
        return "success"

    if event_type == "cowrie.login.failed":
        return "failed"

    # Other events don't have a login result.
    return None


def parse_log_file(file_path):
    """Read a JSON-lines file and return its events as a DataFrame."""
    rows = []
    skipped_lines = 0

    # Read one line at a time.
    with Path(file_path).open("r", encoding="utf-8") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(f"Skipping malformed JSON on line {line_number}.")
                skipped_lines += 1
                continue

            if not isinstance(event, dict):
                print(f"Skipping non-object JSON on line {line_number}.")
                skipped_lines += 1
                continue

            event_type = event.get("eventid")

            # Missing fields become None instead of causing an error.
            rows.append(
                {
                    "timestamp": event.get("timestamp"),
                    "src_ip": event.get("src_ip"),
                    "username": event.get("username"),
                    "password": event.get("password"),
                    "event_type": event_type,
                    "login_result": get_login_result(event_type),
                    "session_id": event.get("session"),
                    "command": event.get("input"),
                }
            )

    if skipped_lines:
        print(f"Skipped {skipped_lines} invalid line(s).")

    return pd.DataFrame(rows, columns=COLUMNS)
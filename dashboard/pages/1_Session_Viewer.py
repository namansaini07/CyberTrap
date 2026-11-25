"""View Cowrie events grouped by SSH session."""

import sys
from pathlib import Path

import pandas as pd
import streamlit as st


# Locate the project and its analyzer folder.
PROJECT_FOLDER = Path(__file__).resolve().parent.parent.parent
ANALYZER_FOLDER = PROJECT_FOLDER / "analyzer"
LOG_FILE = PROJECT_FOLDER / "logs" / "cowrie.json"

sys.path.insert(0, str(ANALYZER_FOLDER))

from log_parser import parse_log_file


# These are simple keyword examples, not proof of attacker intent.
COMMAND_TAGS = {
    "reconnaissance": [
        "whoami", "id", "uname", "hostname", "pwd", "ls",
        "ifconfig", "ip", "netstat", "ps",
    ],
    "persistence": [
        "crontab",
    ],
    "download attempt": [
        "wget", "curl",
    ],
}


def tag_command(command):
    """Assign simple tags based on the first command word."""
    if not isinstance(command, str) or not command.strip():
        return "None"

    # Use the command name, ignoring a path such as /usr/bin/wget.
    first_word = command.strip().split()[0]
    command_name = first_word.rsplit("/", 1)[-1].lower()

    tags = [
        tag
        for tag, keywords in COMMAND_TAGS.items()
        if command_name in keywords
    ]

    return ", ".join(tags) if tags else "Uncategorized"


def describe_event(row):
    """Create a short description of a session event."""
    event_type = row["event_type"]

    if event_type == "cowrie.session.connect":
        return "Connection started"

    if event_type == "cowrie.login.failed":
        return f"Failed login for {row['username'] or 'unknown user'}"

    if event_type == "cowrie.login.success":
        return f"Successful login for {row['username'] or 'unknown user'}"

    if event_type == "cowrie.command.input":
        return f"Command: {row['command'] or '(not recorded)'}"

    if event_type == "cowrie.session.closed":
        return "Connection closed"

    return str(event_type)


def main():
    """Display a timeline for a selected session."""
    st.set_page_config(page_title="CyberTrap Session Viewer", layout="wide")

    st.title("Session Viewer")
    st.caption("Explore connection, login, command, and disconnect events.")

    try:
        events = parse_log_file(LOG_FILE)
    except FileNotFoundError:
        st.error(f"Log file not found: {LOG_FILE}")
        return
    except OSError as error:
        st.error(f"Could not read the log: {error}")
        return

    # Only include events with a session ID.
    events = events.dropna(subset=["session_id"]).copy()

    if events.empty:
        st.info("No session events are available.")
        return

    session_ids = sorted(events["session_id"].astype(str).unique())
    selected_session = st.selectbox("Choose a session", session_ids)

    session = events[events["session_id"] == selected_session].copy()

    # Show only the event types needed for the timeline.
    timeline_types = [
        "cowrie.session.connect",
        "cowrie.login.failed",
        "cowrie.login.success",
        "cowrie.command.input",
        "cowrie.session.closed",
    ]
    timeline = session[session["event_type"].isin(timeline_types)].copy()

    if timeline.empty:
        st.info("No timeline events were found for this session.")
        return

    # Sort valid timestamps chronologically; missing times come last.
    timeline["sort_time"] = pd.to_datetime(
        timeline["timestamp"], utc=True, errors="coerce"
    )
    timeline = timeline.sort_values(
        "sort_time", kind="stable", na_position="last"
    )

    timeline["description"] = timeline.apply(describe_event, axis=1)
    timeline["tag"] = timeline["command"].apply(tag_command)

    # Non-command events do not need a command tag.
    timeline.loc[
        timeline["event_type"] != "cowrie.command.input", "tag"
    ] = ""

    st.subheader(f"Timeline: {selected_session}")
    st.dataframe(
        timeline[
            ["timestamp", "src_ip", "description", "tag"]
        ],
        hide_index=True,
        use_container_width=True,
    )

    st.caption(
        "Tags are simple command-name matches loosely inspired by "
        "MITRE ATT&CK. They indicate possible activity, not proof of intent."
    )


if __name__ == "__main__":
    main()
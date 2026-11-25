"""CyberTrap dashboard for local Cowrie logs."""

import sys
from pathlib import Path

import pandas as pd
import streamlit as st


# Find the project folders and log file.
PROJECT_FOLDER = Path(__file__).resolve().parent.parent
ANALYZER_FOLDER = PROJECT_FOLDER / "analyzer"
LOG_FILE = PROJECT_FOLDER / "logs" / "cowrie.json"

sys.path.insert(0, str(ANALYZER_FOLDER))

from log_parser import parse_log_file
from detector import detect_suspicious_ips
from geo_lookup import get_country
from integrity_view import show_integrity_status


def load_events():
    """Read Cowrie's JSON log."""
    try:
        return parse_log_file(LOG_FILE)
    except FileNotFoundError:
        st.error(f"Log file not found: {LOG_FILE}")
        st.stop()
    except OSError as error:
        st.error(f"Could not read the log file: {error}")
        st.stop()


def filter_events(events):
    """Apply the sidebar filters."""
    st.sidebar.header("Filters")

    times = pd.to_datetime(
        events["timestamp"], utc=True, errors="coerce"
    )
    valid_times = times.dropna()

    if not valid_times.empty:
        start_date = st.sidebar.date_input(
            "From date (UTC)",
            value=valid_times.min().date(),
        )
        end_date = st.sidebar.date_input(
            "To date (UTC)",
            value=valid_times.max().date(),
        )

        if start_date > end_date:
            st.sidebar.error("From date must not be after To date.")
            st.stop()

        dates = times.dt.date
        events = events[
            dates.notna()
            & (dates >= start_date)
            & (dates <= end_date)
        ].copy()
    else:
        st.sidebar.info("No valid timestamps are available.")

    ip_options = sorted(
        events["src_ip"].dropna().astype(str).unique().tolist()
    )
    selected_ip = st.sidebar.selectbox(
        "Source IP", ["All IPs"] + ip_options
    )

    if selected_ip != "All IPs":
        events = events[events["src_ip"] == selected_ip].copy()

    selected_result = st.sidebar.selectbox(
        "Login result", ["All", "Success", "Failed"]
    )

    if selected_result == "Success":
        events = events[
            events["event_type"] == "cowrie.login.success"
        ].copy()
    elif selected_result == "Failed":
        events = events[
            events["event_type"] == "cowrie.login.failed"
        ].copy()

    return events


def show_top_values(login_events, column, title):
    """Show the ten most common usernames or passwords."""
    st.subheader(title)
    counts = login_events[column].dropna().value_counts().head(10)

    if counts.empty:
        st.info("No values available for the current filters.")
    else:
        table = counts.rename_axis(column).reset_index(name="attempts")
        st.dataframe(
            table,
            hide_index=True,
            use_container_width=True,
        )


def show_country_chart(login_events):
    """Show login attempts grouped by estimated country."""
    st.subheader("Login attempts by country")
    st.caption(
        "Country locations are estimates. Local and non-public "
        "addresses are counted separately."
    )

    if login_events.empty:
        st.info("No login attempts match the current filters.")
        return

    countries = login_events["src_ip"].apply(get_country)

    local_count = int((countries == "Local or non-public").sum())
    st.write(f"Local or non-public attempts: {local_count}")

    excluded = [
        "Local or non-public",
        "Invalid IP",
        "Database unavailable",
        "Country unknown",
    ]
    country_counts = countries[~countries.isin(excluded)].value_counts()

    unavailable_count = int((countries == "Database unavailable").sum())
    if unavailable_count:
        st.warning(
            "The GeoLite2 database could not be read for "
            f"{unavailable_count} attempt(s)."
        )

    unknown_count = int(
        countries.isin(["Invalid IP", "Country unknown"]).sum()
    )
    if unknown_count:
        st.info(f"Country unknown for {unknown_count} attempt(s).")

    if country_counts.empty:
        st.info("No public-IP countries are available to chart.")
    else:
        country_counts.index.name = "Country"
        country_counts.name = "Attempts"
        st.bar_chart(country_counts)


def main():
    """Build the dashboard."""
    st.set_page_config(page_title="CyberTrap", layout="wide")

    st.title("CyberTrap")
    st.caption("Local honeypot attack detection and monitoring")
    st.button("Refresh data")

    events = load_events()
    events = filter_events(events)

    # Count only failed and successful logins as attempts.
    login_events = events[
        events["event_type"].isin(
            ["cowrie.login.success", "cowrie.login.failed"]
        )
    ].copy()

    failed = login_events["event_type"] == "cowrie.login.failed"
    successful = login_events["event_type"] == "cowrie.login.success"

    st.subheader("Login overview")
    total_col, failed_col, success_col, ip_col = st.columns(4)

    total_col.metric("Total attempts", len(login_events))
    failed_col.metric("Failed attempts", int(failed.sum()))
    success_col.metric("Successful attempts", int(successful.sum()))
    ip_col.metric(
        "Unique IPs",
        login_events["src_ip"].dropna().nunique(),
    )

    st.subheader("Login activity")

    if login_events.empty:
        st.info("No login attempts match the current filters.")
    else:
        display_columns = [
            "timestamp",
            "src_ip",
            "username",
            "login_result",
            "session_id",
        ]
        st.dataframe(
            login_events[display_columns],
            hide_index=True,
            use_container_width=True,
        )

    st.subheader("Attempts over time")
    st.caption("Login attempts grouped by hour in UTC.")

    attempt_times = pd.to_datetime(
        login_events["timestamp"], utc=True, errors="coerce"
    ).dropna()

    if attempt_times.empty:
        st.info("No valid timestamps match the current filters.")
    else:
        hourly_counts = (
            attempt_times.dt.floor("h")
            .value_counts()
            .sort_index()
        )
        hourly_counts.index = hourly_counts.index.strftime(
            "%Y-%m-%d %H:%M UTC"
        )
        hourly_counts.index.name = "Hour (UTC)"
        hourly_counts.name = "Attempts"
        st.line_chart(hourly_counts)

    left_col, right_col = st.columns(2)

    with left_col:
        show_top_values(login_events, "username", "Top 10 usernames")

    with right_col:
        st.caption("Passwords are shown as recorded in the log.")
        show_top_values(login_events, "password", "Top 10 passwords")

    show_country_chart(login_events)

    # New integrity section; this checks the saved baseline.
    show_integrity_status()

    st.subheader("Suspicious IPs")
    st.caption(
        "Threshold: 5 failed attempts within 10 minutes. "
        "The detector checks the selected log history."
    )

    summary = detect_suspicious_ips(
        events,
        threshold=5,
        window_minutes=10,
    )
    suspicious_ips = summary[summary["suspicious"]].copy()

    if suspicious_ips.empty:
        st.success("No IPs match the current warning threshold.")
    else:
        for _, row in suspicious_ips.iterrows():
            st.warning(
                f"IP: {row['src_ip']} | "
                f"Severity: {row['severity']} | "
                f"Peak failures: {row['peak_failures']} in 10 minutes"
            )

        st.dataframe(
            suspicious_ips,
            hide_index=True,
            use_container_width=True,
        )

    csv_data = suspicious_ips.to_csv(index=False).encode("utf-8")

    st.download_button(
        label="Download suspicious IPs as CSV",
        data=csv_data,
        file_name="suspicious_ips.csv",
        mime="text/csv",
    )


if __name__ == "__main__":
    main()
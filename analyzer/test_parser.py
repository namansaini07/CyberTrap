"""Test the Cowrie log parser."""

from pathlib import Path

from log_parser import parse_log_file


def main():
    # Find the log relative to this script's location.
    project_folder = Path(__file__).resolve().parent.parent
    log_file = project_folder / "logs" / "cowrie.json"

    try:
        events = parse_log_file(log_file)
    except FileNotFoundError:
        print(f"Log file not found: {log_file}")
        return
    except PermissionError:
        print(f"Cannot read the log file: {log_file}")
        return

    print(f"Parsed {len(events)} event(s).")
    print("\nFirst 10 rows:")
    print(events.head(10).to_string(index=False))


if __name__ == "__main__":
    main()
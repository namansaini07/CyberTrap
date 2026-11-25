"""Generate a small set of local Cowrie login events for a demo.

WARNING: Use this script only against your own Cowrie honeypot.
The target is fixed to this computer's loopback address.
"""

import argparse
import time

import paramiko


# Fixed local target: this script cannot select a remote host.
HOST = "127.0.0.1"
PORT = 2222

# Small test wordlist. Use only dummy passwords.
USERNAMES = ["root", "admin"]
PASSWORDS = ["root", "123456", "honeypot"]

# Two rounds produce 12 attempts in total.
ROUNDS = 2


def attempt_login(username, password):
    """Try one SSH login and return its result."""
    client = paramiko.SSHClient()

    # Accept Cowrie's host key for this local demo connection.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        client.connect(
            hostname=HOST,
            port=PORT,
            username=username,
            password=password,
            timeout=5,
            auth_timeout=5,
            banner_timeout=5,
            allow_agent=False,
            look_for_keys=False,
        )
        return "success"

    except paramiko.AuthenticationException:
        return "failed"

    except (paramiko.SSHException, OSError) as error:
        # Stop the demo if Cowrie can't be reached or SSH fails.
        raise RuntimeError(f"Could not complete the SSH connection: {error}")

    finally:
        client.close()


def main():
    """Run the local demo with a configurable delay."""
    parser = argparse.ArgumentParser(
        description="Generate a small number of login events on local Cowrie."
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=1.0,
        help="Seconds to wait between attempts (default: 1).",
    )
    args = parser.parse_args()

    if args.delay < 0:
        parser.error("--delay must be zero or greater")

    print(f"Local Cowrie target: {HOST}:{PORT}")
    print("Starting demo login attempts...")

    total_attempts = ROUNDS * len(USERNAMES) * len(PASSWORDS)
    attempt_number = 0

    for round_number in range(1, ROUNDS + 1):
        for username in USERNAMES:
            for password in PASSWORDS:
                attempt_number += 1

                try:
                    result = attempt_login(username, password)
                except RuntimeError as error:
                    print(f"Stopped: {error}")
                    return

                # Do not print passwords in the terminal.
                print(
                    f"Attempt {attempt_number}/{total_attempts} "
                    f"(round {round_number}, user {username}): {result}"
                )

                if attempt_number < total_attempts:
                    time.sleep(args.delay)

    print("Demo complete. Refresh the CyberTrap dashboard to see the events.")


if __name__ == "__main__":
    main()
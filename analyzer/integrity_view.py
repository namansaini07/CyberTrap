"""Display evidence-integrity results in Streamlit."""

import json

import streamlit as st

from integrity import MANIFEST_FILE, verify_manifest


def show_integrity_status():
    """Show current evidence status and hashes."""
    st.subheader("Evidence integrity")

    if not MANIFEST_FILE.exists():
        st.warning("No evidence manifest has been created yet.")
        return

    try:
        manifest, results = verify_manifest()
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        st.error(f"Could not verify the evidence manifest: {error}")
        return

    st.caption(f"Baseline created: {manifest.get('created_utc', 'Unknown')}")

    log_results = [r for r in results if r["file"].startswith("logs/")]
    download_results = [
        r for r in results if r["file"].startswith("downloads/")
    ]

    if not log_results:
        st.warning("No log files were found in the baseline or log folder.")
    else:
        for result in log_results:
            if result["status"] == "Verified":
                st.success(f"Log verified: {result['file']}")
            else:
                st.warning(
                    f"Log {result['status'].lower()}: {result['file']}"
                )

            st.write(f"Current SHA-256: {result['current_sha256'] or 'Unavailable'}")

    st.caption(
        "A growing Cowrie log changes its hash. A match confirms only "
        "that the file matches the saved baseline."
    )

    st.write("Downloaded-file snapshot hashes:")
    if not download_results:
        st.info("No downloaded evidence files are in the local snapshot.")
    else:
        for result in download_results:
            st.code(result["current_sha256"] or "Unavailable")
            st.write(f"Status: {result['status']}")
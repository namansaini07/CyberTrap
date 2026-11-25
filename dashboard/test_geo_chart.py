"""Test the country chart with sample IP addresses."""

import pandas as pd
import streamlit as st

from app import show_country_chart


st.title("Geolocation chart test")

# These are sample records, not real attack events.
sample_events = pd.DataFrame(
    {
        "src_ip": [
            "8.8.8.8",
            "8.8.8.8",
            "172.18.0.1",
        ]
    }
)

show_country_chart(sample_events)
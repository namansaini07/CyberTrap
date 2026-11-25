"""Look up an IP address using the local GeoLite2 Country database."""

import ipaddress
from functools import lru_cache
from pathlib import Path

import geoip2.database
import geoip2.errors
import maxminddb


# The database is in the same folder as this Python file.
DATABASE_FILE = Path(__file__).resolve().parent / "GeoLite2-Country.mmdb"


@lru_cache(maxsize=1024)
def get_country(ip_address):
    """Return a country name or a label explaining why it is unavailable."""
    try:
        address = ipaddress.ip_address(ip_address)
    except (ValueError, TypeError):
        return "Invalid IP"

    # Private, loopback, and other non-public addresses have no public origin.
    if not address.is_global:
        return "Local or non-public"

    if not DATABASE_FILE.is_file():
        return "Database unavailable"

    try:
        with geoip2.database.Reader(str(DATABASE_FILE)) as reader:
            response = reader.country(str(address))
            return response.country.name or "Country unknown"
    except geoip2.errors.AddressNotFoundError:
        return "Country unknown"
    except (OSError, maxminddb.InvalidDatabaseError):
        return "Database unavailable"
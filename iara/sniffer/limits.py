"""Shared capture bounds. A session may use all of them on one adapter."""
MAX_SECONDS = 12 * 60 * 60
MAX_BYTES = 1024**3
MAX_PACKETS = 8_000_000
# WoW opens a new connection on every realm, continent and instance change.
MAX_CONNECTIONS = 256
MAX_SNAPSHOTS = 256
# Compressed traffic expands, and one packet may carry several messages.
MAX_PKT_BYTES = 4 * 1024**3
MAX_PKT_RECORDS = 50_000_000

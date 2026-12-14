"""Constants for the Leviton LDATA integration."""

DOMAIN = "ldata"
MANUFACTURER = "Leviton"

# Config subentry type used to group each panel's devices/entities separately
# from the rest of the account in HA's Devices & Services UI. One subentry is
# created per discovered panel (unique_id = panel id), keyed by the panel's
# own id/serialNumber — see __init__.py's subentry reconciliation.
PANEL_SUBENTRY_TYPE = "panel"

# Same idea as PANEL_SUBENTRY_TYPE, but for Decora Smart Wi-Fi devices, which
# have no panel to group under. Leviton's own "room" concept (residentialRoomId
# on each iotSwitch/iotBridge device, residentialRooms for the id -> name map)
# is the natural grouping — it's what the Leviton app itself organizes devices
# by (e.g. "Basement Office"). One subentry per discovered room (unique_id =
# residentialRoomId) — see __init__.py's subentry reconciliation.
DECORA_ROOM_SUBENTRY_TYPE = "decora_room"

# Config entry data key holding the single residence this entry is scoped
# to. Set during config flow for new setups (see config_flow.py's residence
# picker); absent on entries created before this feature existed, in which
# case ldata_service.py falls back to its original behavior of discovering
# and using every residence the account has access to.
CONF_RESIDENCE_ID = "residence_id"
RESIDENCE_IMPORT_SOURCE = "residence_import"

LOGGER_NAME = "ldata"

THREE_PHASE = "three_phase"
THREE_PHASE_DEFAULT = False
ALLOW_BREAKER_CONTROL = "allow_breaker_control"
ALLOW_BREAKER_CONTROL_DEFAULT = False
ALLOW_LED_BLINK = "allow_led_blink"
ALLOW_LED_BLINK_DEFAULT = False
ENABLE_DECORA = "enable_decora"
ENABLE_DECORA_DEFAULT = False
# Adds the load center card to Home Assistant's sidebar as a page of its own
# (see sidebar.py). Off unless the user turns it on.
SHOW_SIDEBAR_PANEL = "show_sidebar_panel"
SHOW_SIDEBAR_PANEL_DEFAULT = False

# What the panel card's "Panel load" shows: what the breakers add up to, or the
# grid clamp's reading split into monitored and unmonitored load. A display
# option (see display_options.py): changing it does not reload the entry.
PANEL_LOAD = "panel_load"
PANEL_LOAD_MONITORED = "monitored"
PANEL_LOAD_GRID = "grid"
PANEL_LOAD_DEFAULT = PANEL_LOAD_MONITORED
PANEL_LOAD_LABELS = {
    PANEL_LOAD_MONITORED: "What the breakers add up to",
    PANEL_LOAD_GRID: "Grid power, split into monitored and unmonitored",
}

HA_INFORM_RATE = "ha_inform_rate"
HA_INFORM_RATE_DEFAULT = 60.0
HA_INFORM_RATE_MIN = 2.0
HA_INFORM_RATE_MAX = 600.0

# Breaker REST poll interval (seconds) — v1 firmware panels only, for the
# energyConsumption/energyImport counters the WebSocket never sends. Each poll
# is a bandwidth toggle (three PATCHes) and a GET per panel. It used to follow
# the HA inform rate, so lowering that to its 2 s minimum meant four requests
# to Leviton every two seconds per panel. 60 s is the inform rate's default,
# so installs on the defaults poll as often as before, and the counters keep
# their one-minute resolution. A longer inform rate stretches it: results only
# reach Home Assistant at the next push anyway.
BREAKER_POLL_INTERVAL = 60.0

# A full status refresh (at setup, and when something asks for a refresh while
# the WebSocket is down, as every Decora command does) first waits up to
# STATUS_LOCK_WAIT seconds for a running REST poll to finish (the CT poll alone
# waits 15 s after its bandwidth toggle), then has STATUS_TIME_BUDGET seconds
# for all its requests and waits. The coordinator waits for it STATUS_TIMEOUT
# seconds: both of those plus a margin for the login rate limit, which can
# hold a login back up to 10 s. A refresh therefore always ends before the
# coordinator stops waiting for it, instead of running on in its executor
# thread after a timeout.
STATUS_LOCK_WAIT = 60.0
STATUS_TIME_BUDGET = 120.0
STATUS_TIMEOUT = STATUS_LOCK_WAIT + STATUS_TIME_BUDGET + 15.0

# When Leviton refuses the stored token after setup (it expired, or a password
# change revoked it), the coordinator logs in again with the stored
# credentials. Further refusals wait AUTH_RENEWAL_BACKOFF seconds before the
# next login, doubling up to AUTH_RENEWAL_BACKOFF_MAX while logins keep failing,
# so a login service outage is not met with a login every minute from every
# poll loop.
AUTH_RENEWAL_BACKOFF = 300.0
AUTH_RENEWAL_BACKOFF_MAX = 3600.0

# CT REST poll interval (seconds) — v1 firmware panels only.
# On v2+ firmware, CT energy counters are period counters (not lifetime totals)
# and CT REST polling is disabled entirely; CT power arrives via WS IotCt events.
# On v1 panels, a bandwidth toggle (1→0→1) is needed to force the panel to
# refresh its hardware energy counters before the REST fetch.
CT_POLL_INTERVAL = 300.0

# Panel status REST poll interval (seconds). An offline panel sends no WebSocket
# data, so its "connected" flag is re-read from the panel listing. LDATA panel-level
# fields (voltage, frequency, alarms, RSSI, firmware) have no WebSocket
# update path, so they are re-read from the same listing.
#
# Kept below LEVITON_KEEPALIVE_IDLE_TIMEOUT so the session's pooled connection
# is reused between polls instead of being closed by the server. At exactly the
# idle timeout, each poll raced the server's close and about 1 in 20 failed with
# RemoteDisconnected / ConnectionResetError.
PANEL_STATUS_POLL_INTERVAL = 110.0

# my.leviton.com closes a keep-alive connection after this many seconds idle.
LEVITON_KEEPALIVE_IDLE_TIMEOUT = 120.0

# Consecutive failed panel status polls before a WARNING is logged. A single
# failure only delays the refresh by one interval, so it is logged at debug.
PANEL_STATUS_POLL_FAILURE_WARN_THRESHOLD = 3

# Settle delay (seconds) after a bandwidth toggle before fetching CT/breaker data.
# After bandwidth:0 the panel briefly disconnects; waiting before the REST fetch
# avoids 502 responses caused by the panel not yet having reconnected.
CT_BANDWIDTH_SETTLE_SECS = 15

# Retry delays (seconds) for CT/breaker fetch after a 502 / None response.
# Each entry is a wait before the next attempt, in order.
# Total extra time if all retries fail: sum(CT_FETCH_RETRY_DELAYS) seconds.
CT_FETCH_RETRY_DELAYS = [15, 25]  # 2 retries → up to 40s extra per cycle

# Gap handling for breaker daily energy sensors (power×time fallback).
# When no data arrives for longer than the threshold, power×time integration
# can produce phantom spikes (power outage) or inaccurate readings (network loss).
# Only used when hardware energy counters are unavailable (older firmware).
GAP_HANDLING = "gap_handling"
GAP_HANDLING_SKIP = "skip"           # Don't accumulate energy during the gap
GAP_HANDLING_EXTRAPOLATE = "extrapolate"  # Use last known power across the gap
GAP_HANDLING_AVERAGE = "average"     # Average last known + recovery power across the gap
GAP_HANDLING_DEFAULT = GAP_HANDLING_SKIP
GAP_HANDLING_LABELS = {
    GAP_HANDLING_SKIP: "Skip — Don't accumulate energy during gaps",
    GAP_HANDLING_EXTRAPOLATE: "Extrapolate — Assume last known power continued",
    GAP_HANDLING_AVERAGE: "Average — Use mean of last and recovery power",
}

# How breaker consumption energy is tracked on LDATA (ResidentialBreakerPanel)
# panels. Some hubs (seen on a DAU) report the kWh of the last hour in
# energyConsumption, others a lifetime counter. Auto starts every panel on
# the lifetime-counter path and moves a panel to the hourly ledger (see
# ldata_energy.py) only once its values behave like hourly deltas.
ENERGY_TRACKING_MODE = "energy_tracking_mode"
ENERGY_TRACKING_AUTO = "auto"
ENERGY_TRACKING_HOURLY = "hourly"
ENERGY_TRACKING_COUNTER = "counter"
ENERGY_TRACKING_DEFAULT = ENERGY_TRACKING_AUTO
ENERGY_TRACKING_LABELS = {
    ENERGY_TRACKING_AUTO: "Auto — detect per panel",
    ENERGY_TRACKING_HOURLY: "Hourly deltas — energy ledger",
    ENERGY_TRACKING_COUNTER: "Lifetime counter",
}
ENERGY_TRACKING_OPTIONS = list(ENERGY_TRACKING_LABELS)

GAP_THRESHOLD = "gap_threshold"      # Gap threshold in minutes
GAP_THRESHOLD_DEFAULT = 5.0          # 5 minutes — well above normal update intervals
GAP_THRESHOLD_MIN = 1.0
GAP_THRESHOLD_MAX = 30.0

# Transient None tolerance: how many consecutive None readings before
# switching away from hardware counter mode.  A single None from a
# reconnect / parse_panels glitch should NOT trigger a permanent mode switch.
HW_COUNTER_NONE_TOLERANCE = 3

# Sanity cap for daily energy (kWh).  No single residential breaker can
# realistically consume more than this in one day.  A 200A panel at 240V
# running 24h = 1152 kWh, so 500 kWh per breaker is extremely generous.
MAX_DAILY_ENERGY_KWH = 500.0

# Hardware energy counters are only trusted while they behave like lifetime
# counters. On a v1 panel, ldata_service.parse_panels() starts in hardware
# mode when any breaker reports a non-zero energyConsumption, but some hubs
# (seen on a DAU) report period-like values, or occasionally a value far above
# anything the breaker could have drawn. Each reading that decreases, or rises
# faster than the breaker's rating allows, counts as evidence; after
# HW_COUNTER_DEMOTE_EVIDENCE of them the panel is switched to power×time.
HW_COUNTER_DEMOTE_EVIDENCE = 3
# Evidence is counted at most once per this many seconds, so one poll that
# returns odd values for several breakers counts once, not several times.
HW_COUNTER_EVIDENCE_SPACING_S = 30.0
# A drop smaller than this is rounding, not evidence (matches the lifetime
# sensors' ROUNDING_TOLERANCE).
HW_COUNTER_DECREASE_TOLERANCE_KWH = 0.05
# Readings below this are the transient zeros a bandwidth toggle produces and
# are ignored, as the lifetime sensors do.
HW_COUNTER_TRANSIENT_KWH = 1.0
# Plausible-increase limit: rating × nominal voltage × elapsed × this margin
# (voltage swell, rating tolerance), plus a floor for timing/rounding slack.
HW_COUNTER_POWER_MARGIN = 1.5
HW_COUNTER_MIN_PLAUSIBLE_KWH = 1.0
# Used when a breaker reports no rating: the largest common residential feed.
HW_COUNTER_DEFAULT_RATING_A = 125.0

# otaStatus of an IotWhem (LWHEM) hub and of its Bluetooth chip (otaStatusBLE),
# as the My Leviton app reads them. The app lists a hub under "Devices
# Downloading Update" while a status is 3, and treats 5 and 6 as an update
# being applied.
OTA_STATUS_NAMES = {
    0: "none",
    1: "checking",
    2: "not_available",
    3: "downloading",
    4: "downloaded",
    5: "applying",
    6: "forcing",
}
OTA_STATUS_BUSY = frozenset({3, 5, 6})

# The My Leviton app asks LcsApps/getFirmware for the cloud's current LWHEM
# firmware with this model code, and hides updates for a hub while that
# firmware is flagged "recalled". Read at most this often, and again after
# this long when the request failed.
LWHEM_FIRMWARE_MODEL = "AZ"
FIRMWARE_RECALL_REFRESH_INTERVAL = 6 * 3600.0
FIRMWARE_RECALL_RETRY_INTERVAL = 1800.0

# Model of Leviton's Metering Accessory: it meters a standard breaker and has
# nothing to switch. Its currentRating is the accessory's own, not the rating of
# the breaker it meters (which Leviton does not store), so it is not reported
# as the breaker's rating.
METERING_ACCESSORY_MODEL = "LSBMA"

_LEG1_POSITIONS = [ 1, 2, 5, 6,  9, 10, 13, 14, 17, 18, 21, 22, 25, 26, 29, 30, 33, 34, 37, 38, 41, 42, 45, 46, 49, 50, 53, 54, 57, 58, 61, 62, 65, 66 ]

# ── Decora Smart Wi-Fi Device Constants ──────────────────────────────────
# A separate Leviton product line (switches/dimmers/fans/outlets/GFCIs/
# bridges) from the LDATA/WHEM breaker panels above — different API
# (iotSwitches/iotBridges), different device family, gated behind
# ENABLE_DECORA since most LDATA users won't have any of these.

POWER_ON = "ON"
POWER_OFF = "OFF"

# Device type classification
DEVICE_TYPE_BRIDGE = "bridge"
DEVICE_TYPE_CONTROLLER = "controller"
DEVICE_TYPE_FAN = "fan"
DEVICE_TYPE_GFCI = "gfci"
DEVICE_TYPE_LIGHT = "light"
DEVICE_TYPE_OUTLET = "outlet"
DEVICE_TYPE_SWITCH = "switch"

# Supported Decora Smart Wi-Fi device models
# Each entry: (model, [device_types], generation)
# Generation: 1 = DW (1st gen Wi-Fi), 2 = D2 (2nd gen Wi-Fi), 3 = DN/MLWSB (No-Neutral via bridge)
SUPPORTED_DECORA_DEVICES = [
    ("D215O", [DEVICE_TYPE_OUTLET], 2),
    ("D215P", [DEVICE_TYPE_OUTLET], 2),
    ("D215R", [DEVICE_TYPE_OUTLET], 2),
    ("D215S", [DEVICE_TYPE_SWITCH], 2),
    ("D23LP", [DEVICE_TYPE_LIGHT], 2),
    ("D24SF", [DEVICE_TYPE_FAN], 2),
    ("D26HD", [DEVICE_TYPE_LIGHT], 2),
    ("D2ELV", [DEVICE_TYPE_LIGHT], 2),
    ("D2GF1", [DEVICE_TYPE_GFCI], 2),
    ("D2GF2", [DEVICE_TYPE_GFCI], 2),
    ("D2MSD", [DEVICE_TYPE_LIGHT], 2),
    ("D2SCS", [DEVICE_TYPE_CONTROLLER, DEVICE_TYPE_SWITCH], 2),
    ("DN15S", [DEVICE_TYPE_SWITCH], 3),
    ("DN6HD", [DEVICE_TYPE_LIGHT], 3),
    ("DW15A", [DEVICE_TYPE_OUTLET], 1),
    ("DW15P", [DEVICE_TYPE_OUTLET], 1),
    ("DW15R", [DEVICE_TYPE_OUTLET], 1),
    ("DW15S", [DEVICE_TYPE_SWITCH], 1),
    ("DW1KD", [DEVICE_TYPE_LIGHT], 1),
    ("DW3HL", [DEVICE_TYPE_LIGHT], 1),
    ("DW4BC", [DEVICE_TYPE_CONTROLLER], 1),
    ("DW4SF", [DEVICE_TYPE_FAN], 1),
    ("DW6HD", [DEVICE_TYPE_LIGHT], 1),
    ("DWVAA", [DEVICE_TYPE_LIGHT], 1),
    ("MLWSB", [DEVICE_TYPE_BRIDGE], 3),
]

DECORA_MODELS_ALL = [d[0] for d in SUPPORTED_DECORA_DEVICES]
DECORA_MODELS_LIGHT = [d[0] for d in SUPPORTED_DECORA_DEVICES if DEVICE_TYPE_LIGHT in d[1]]
DECORA_MODELS_FAN = [d[0] for d in SUPPORTED_DECORA_DEVICES if DEVICE_TYPE_FAN in d[1]]
DECORA_MODELS_SWITCH = [d[0] for d in SUPPORTED_DECORA_DEVICES if DEVICE_TYPE_SWITCH in d[1]]
DECORA_MODELS_OUTLET = [d[0] for d in SUPPORTED_DECORA_DEVICES if DEVICE_TYPE_OUTLET in d[1]]
DECORA_MODELS_GFCI = [d[0] for d in SUPPORTED_DECORA_DEVICES if DEVICE_TYPE_GFCI in d[1]]
DECORA_MODELS_CONTROLLER = [d[0] for d in SUPPORTED_DECORA_DEVICES if DEVICE_TYPE_CONTROLLER in d[1]]
DECORA_MODELS_BRIDGE = [d[0] for d in SUPPORTED_DECORA_DEVICES if DEVICE_TYPE_BRIDGE in d[1]]


def is_decora_bridge(device: dict) -> bool:
    """Return whether a normalized Decora record represents an iotBridge."""
    return (
        device.get("device_type") == DEVICE_TYPE_BRIDGE
        or device.get("model") in DECORA_MODELS_BRIDGE
    )

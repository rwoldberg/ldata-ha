"""The LDATAService object."""

import contextlib
import logging
import typing
import time
import socket
import re
import os
import json
import threading
import requests
import asyncio
import aiohttp
import datetime
import math

from homeassistant.util import dt as dt_util

from .const import (
    _LEG1_POSITIONS, CONF_RESIDENCE_ID, DECORA_MODELS_ALL, ENABLE_DECORA,
    ENABLE_DECORA_DEFAULT, LOGGER_NAME, THREE_PHASE, THREE_PHASE_DEFAULT,
    CT_BANDWIDTH_SETTLE_SECS, CT_FETCH_RETRY_DELAYS,
    FIRMWARE_RECALL_REFRESH_INTERVAL, FIRMWARE_RECALL_RETRY_INTERVAL,
    LWHEM_FIRMWARE_MODEL,
    PANEL_STATUS_POLL_FAILURE_WARN_THRESHOLD,
    STATUS_LOCK_WAIT, STATUS_TIME_BUDGET,
    HW_COUNTER_DECREASE_TOLERANCE_KWH, HW_COUNTER_DEFAULT_RATING_A,
    HW_COUNTER_DEMOTE_EVIDENCE, HW_COUNTER_EVIDENCE_SPACING_S,
    HW_COUNTER_MIN_PLAUSIBLE_KWH,
    HW_COUNTER_POWER_MARGIN, HW_COUNTER_TRANSIENT_KWH, METERING_ACCESSORY_MODEL,
    DEVICE_TYPE_BRIDGE, is_decora_bridge,
    ENERGY_TRACKING_AUTO, ENERGY_TRACKING_COUNTER, ENERGY_TRACKING_HOURLY,
    ENERGY_TRACKING_MODE, ENERGY_TRACKING_OPTIONS,
)
from .ldata_energy import (
    DELTA_EVIDENCE_HOURS,
    HOUR_SECS,
    PANEL_RECONNECT_SETTLE_SECS,
    REST_SETTLE_SECS,
    HourlyDeltaDetector,
    LDATAEnergyLedger,
    delta_hour,
    hour_start,
    local_date,
)
from .solar import load_watts

# How far back missed LDATA hours are read from the energy history (today
# and, after midnight, yesterday).
LDATA_HISTORY_LOOKBACK_SECS = 36 * 3600


def _history_hour(entry, tz) -> int | None:
    """Return the epoch hour of an energy history entry ("2026-10-17 21:00:00" local), or None.

    None also for a local time that is ambiguous or does not exist (the
    daylight saving changes), which cannot be placed in one epoch hour.
    """
    if not isinstance(entry, dict) or not isinstance(entry.get("timestamp"), str):
        return None
    try:
        naive = datetime.datetime.strptime(entry["timestamp"][:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    first, second = naive.replace(tzinfo=tz), naive.replace(tzinfo=tz, fold=1)
    if first.utcoffset() != second.utcoffset():
        return None
    epoch = first.timestamp()
    if datetime.datetime.fromtimestamp(epoch, tz).replace(tzinfo=None) != naive or epoch % HOUR_SECS:
        return None
    return int(epoch)


def _history_kwh(entry) -> float | None:
    value = entry.get("energyConsumption") if isinstance(entry, dict) else None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return float(value)


try:
    # Read manifest.json dynamically to get the version
    with open(os.path.join(os.path.dirname(__file__), 'manifest.json')) as f:
        manifest_data = json.load(f)
        VERSION = manifest_data.get('version', 'Unknown')
except Exception:
    VERSION = "Unknown"

defaultHeaders = {
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.5",
    "Accept-Encoding": "gzip, deflate, br, zstd",
    "Content-Type": "application/json",
    "cache-control": "no-cache",
    "pragma": "no-cache",
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:147.0) Gecko/20100101 Firefox/147.0",
    "host": "my.leviton.com",
    "Origin": "https://myapp.leviton.com",
    "Referer": "https://myapp.leviton.com/",
    "Connection": "keep-alive",
    "DNT": "1",
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-site",
    "Sec-GPC": "1",
    "Priority": "u=0",
}

_LOGGER = logging.getLogger(LOGGER_NAME)

# The two panel types and where Leviton's API keeps them: an LDATA hub is a
# ResidentialBreakerPanel, an LWHEM hub an IotWhem.
_API = "https://my.leviton.com/api"
_PANEL_TYPES = ("LDATA", "WHEMS")


def _panel_url(panel_id: str, panel_type: str) -> str:
    """Return the REST URL of one panel."""
    collection = "ResidentialBreakerPanels" if panel_type == "LDATA" else "IotWhems"
    return f"{_API}/{collection}/{panel_id}"


def _panel_listing_url(residence_id, panel_type: str) -> str:
    """Return the REST URL listing a residence's panels of one type."""
    listing = "residentialBreakerPanels" if panel_type == "LDATA" else "iotWhems"
    return f"{_API}/Residences/{residence_id}/{listing}"


class _DeadlineSession(requests.Session):
    """A requests.Session whose requests can share one deadline per thread.

    status() makes many requests in one executor job. Each has its own
    timeout, but together they could outlast the time the coordinator waits
    for the job, and an executor job that times out keeps running in its
    thread. Inside deadline() every request's timeout is cut to the time
    left, and once it has passed requests fail at once, so status() ends
    within its budget. The deadline is per thread: the REST polls running
    in other threads share this session and are not affected.
    """

    def __init__(self) -> None:
        super().__init__()
        self._local = threading.local()

    @contextlib.contextmanager
    def deadline(self, seconds: float):
        """Give the requests this thread makes inside the block `seconds` in all."""
        self._local.at = time.monotonic() + seconds
        try:
            yield
        finally:
            self._local.at = None

    def time_left(self) -> float | None:
        """Return the seconds left before this thread's deadline, or None without one."""
        at = getattr(self._local, "at", None)
        return None if at is None else at - time.monotonic()

    def request(self, method, url, *args, **kwargs):
        left = self.time_left()
        if left is not None:
            if left <= 0:
                raise requests.exceptions.Timeout("Out of time for this status refresh")
            timeout = kwargs.get("timeout")
            if timeout is None or timeout > left:
                kwargs["timeout"] = left
        return super().request(method, url, *args, **kwargs)
# Debug logs end up pasted into public GitHub issues, so nothing logged here
# may carry a response body, the account's email, or a user, account or
# residence id. Leviton's URLs carry those ids in their paths
# (/api/Person/<user id>/..., /api/Residences/<residence id>/...), and
# requests and urllib3 put the URL into their error text.
_RE_URL = re.compile(r"https?://\S+|\burl: \S+")
# The error code in a Leviton (LoopBack) error body, e.g. LOGIN_FAILED or
# MODEL_NOT_FOUND. A fixed token, unlike the free-text message beside it.
_RE_ERROR_CODE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")


def _safe_error(ex: BaseException) -> str:
    """Describe an exception for the log, with any URL in its text cut out."""
    return f"{type(ex).__name__}: {_RE_URL.sub('<url>', str(ex))}"


def _endpoint(url: str) -> str:
    """Name a Leviton API endpoint for the log, e.g. Residences/<id>/iotWhems.

    Leviton paths alternate collection names and ids, so every second
    segment is an id and is left out.
    """
    path = url.split("/api/", 1)[-1].split("?", 1)[0]
    return "/".join(
        part if i % 2 == 0 else "<id>" for i, part in enumerate(path.split("/"))
    )


def _response_summary(result) -> str:
    """Describe an HTTP response for the log by status, reason and error code.

    Never the body: an error body can echo what was sent (a failed login
    names the email), and a listing holds residences and device ids.
    """
    summary = f"HTTP {result.status_code}"
    reason = getattr(result, "reason", None)
    if isinstance(reason, str) and reason:
        summary += f" {reason}"
    try:
        code = (result.json().get("error") or {}).get("code")
    except Exception:  # pylint: disable=broad-except - not a JSON error object
        code = None
    if isinstance(code, str) and _RE_ERROR_CODE.match(code):
        summary += f" ({code})"
    return summary


_RE_VERSION = re.compile(r"^\s*v?(\d+(?:\.\d+)*)")


def _version_tuple(version: typing.Any) -> tuple[int, ...] | None:
    """Return a dotted version as a tuple of numbers, or None if it is not one."""
    match = _RE_VERSION.match(str(version or ""))
    return tuple(int(part) for part in match.group(1).split(".")) if match else None


# IotWhem (LWHEM) update state: the hub's own image and its Bluetooth chip.
# The My Leviton app reads otaStatus (3 = downloading, 5/6 = applying) to show a
# hub as downloading or updating, and writes apply_ota 1 to check for an
# update and 2 to install it.
_PANEL_OTA_FIELDS = (
    ("otaStatus", "ota_status"),
    ("otaStatusBLE", "ota_status_ble"),
    ("apply_ota", "apply_ota"),
    ("apply_ota_BLE", "apply_ota_ble"),
    ("versionBLE", "firmware_ble"),
    ("downloadedBLE", "available_firmware_ble"),
)


def _is_newer_version(candidate: typing.Any, installed: typing.Any) -> bool:
    """Return True unless ``candidate`` is known not to be newer than ``installed``.

    The My Leviton app offers an IotWhem's ``downloaded`` image only when it
    is newer than ``version``. A version that is not a dotted number is not
    compared (it counts as different, as before).
    """
    new, old = _version_tuple(candidate), _version_tuple(installed)
    if new is None or old is None:
        return str(candidate) != str(installed)
    width = max(len(new), len(old))
    return new + (0,) * (width - len(new)) > old + (0,) * (width - len(old))


def _panel_firmware_versions(panel: dict) -> tuple[str, str | None]:
    """Return running and available firmware across both panel schemas.

    IotWhem uses ``version`` for the running image and ``downloaded`` for a
    staged candidate, offered only while it is newer than ``version`` (a
    ``downloaded`` left behind at an older or the same version is not an
    update). ResidentialBreakerPanel instead uses ``packageVer`` and
    only treats ``updateVersion`` as a candidate when updateAvailability says
    an update exists.
    """
    installed = panel.get("version") or panel.get("packageVer") or "unknown"
    available = panel.get("downloaded")
    if available and panel.get("version") and not _is_newer_version(available, installed):
        available = None
    if (
        not available
        and panel.get("updateAvailability")
        and panel.get("updateAvailability") != "UP_TO_DATE"
    ):
        available = panel.get("updateVersion")
    return installed, available or None


def _breaker_rating(model: typing.Any, rating: typing.Any) -> typing.Any:
    """Return the rating of a breaker, or None where Leviton has none to give.

    A Metering Accessory reports its own currentRating (125 A), not the rating
    of the standard breaker it meters, so drawing it as the breaker's rating
    would be wrong; the breaker's real size is not stored anywhere.
    """
    if str(model or "").upper() == METERING_ACCESSORY_MODEL:
        return None
    return rating


# The firmware a breaker runs as separate images, each with the version
# installed and the one Leviton has downloaded to the panel for it. Names and
# order (most important first) are the ones the My Leviton app uses.
_BREAKER_FIRMWARE_IMAGES = (
    ("BLE", "firmwareVersionBLE", "downloadedBLE"),
    ("GFCI", "firmwareVersionGFCI", "downloadedGFCI"),
    ("AFCI", "firmwareVersionAFCI", "downloadedAFCI"),
    ("SiLabs", "firmwareVersionSiLabs", "downloadedSiLabs"),
    ("TreeTable", "firmwareVersionTreeTable", "downloadedTreeTable"),
)
# Every breaker field the firmware check reads; kept as received so a partial
# WebSocket frame can be merged into what is already known.
BREAKER_FIRMWARE_FIELDS = (
    "updateAvailability",
    "updateVersion",
    *(key for _name, installed, downloaded in _BREAKER_FIRMWARE_IMAGES for key in (installed, downloaded)),
)
# "FWC2422000100": the app compares the last three digits, the build.
_BREAKER_FIRMWARE_BUILD = re.compile(r"^D?T?FW[A-Z]\d+(\d{3})$")


def _breaker_firmware_build(version: typing.Any) -> int | None:
    match = _BREAKER_FIRMWARE_BUILD.match(str(version or ""))
    return int(match.group(1)) if match else None


def _breaker_firmware_versions(
    fields: dict, *, ldata: bool, firmware: str | None
) -> tuple[str | None, str | None, str | None]:
    """Return a breaker's installed and available firmware, and what changes.

    Installed is always the breaker's main (meter) firmware, the version its
    device page shows, so it doesn't change with what is waiting. Available is
    the new version Leviton has for it, found with the My Leviton app's rules:
    a breaker on an LDATA hub has an update when updateAvailability says
    UPDATE_AVAILABLE, to updateVersion. A breaker on an LWHEM has one when the
    panel has downloaded a newer build of any of its firmware images than the
    breaker runs (updateAvailability stays UP_TO_DATE there); the first in the
    app's order gives the version, and the third value names each image that
    would change, old and new.
    """
    if ldata:
        running = fields.get("firmwareVersionSiLabs") or None
        installed = firmware or running
        available = fields.get("updateVersion") or None
        if fields.get("updateAvailability") != "UPDATE_AVAILABLE" or available in (running, installed):
            available = None
        return installed, available, None

    pending = []
    for name, installed_key, downloaded_key in _BREAKER_FIRMWARE_IMAGES:
        running = _breaker_firmware_build(fields.get(installed_key))
        staged = _breaker_firmware_build(fields.get(downloaded_key))
        if running is not None and staged is not None and running < staged:
            pending.append((name, fields[installed_key], fields[downloaded_key]))
    if not pending:
        return firmware or None, None, None
    _name, running, available = pending[0]
    summary = ", ".join(f"{name} {old} → {new}" for name, old, new in pending)
    return firmware or running, available, summary


def _apply_breaker_firmware(breaker: dict, raw: dict) -> None:
    """Merge a raw record's firmware fields into a breaker and re-check it."""
    fields = dict(breaker.get("firmware_fields") or {})
    fields.update({key: raw[key] for key in BREAKER_FIRMWARE_FIELDS if key in raw})
    breaker["firmware_fields"] = fields
    (
        breaker["installed_firmware"],
        breaker["available_firmware"],
        breaker["firmware_update_summary"],
    ) = _breaker_firmware_versions(
        fields, ldata=breaker.get("panel_type") == "LDATA", firmware=breaker.get("firmware")
    )


class TwoFactorRequired(Exception):
    """Raised when 2FA code is required."""

class LDATAAuthError(Exception):
    """Raised for authentication failures that require re-auth."""


class LDATAConnectionError(Exception):
    """Raised for retryable login service or transport failures."""


class LDATAService:
    """The LDATAService object."""
    _last_login_attempt_time = 0.0
    # Guards the read-then-sleep-then-write below. _last_login_attempt_time is a
    # class attribute shared across every LDATAService instance (one per config
    # entry); without a lock, two overlapping login attempts (e.g. two panels
    # reloading at once) can both read the old timestamp before either writes
    # back, defeating the rate limit.
    _login_rate_limit_lock = threading.Lock()

    # status() lists, under INCOMPLETE_FETCHES, every source whose fetch hit
    # an error (HTTP failure, exception, invalid JSON, skipped panel). The
    # fetch helpers log and continue on these errors, so the returned data
    # may be missing devices that still exist; consumers that infer
    # "Leviton no longer reports this device" from absence (e.g. manual
    # device removal) must check this first.
    INCOMPLETE_FETCHES = "incomplete_fetches"
    FETCH_PANELS = "panels"
    FETCH_DECORA = "decora"
    # Models parse_decora_devices()/parse_bridge_devices() can report. A
    # device registered with any other model can't be a live Decora device.
    DECORA_MODELS = frozenset(DECORA_MODELS_ALL)

    def __init__(self, username, password, entry) -> None:
        """Init LDATAService."""
        self.username = username
        self.password = password
        self.entry = entry
        self.version = VERSION
        self.auth_token = ""
        self.refresh_token = entry.data.get("refresh_token", "") if entry else ""
        self.userid = entry.data.get("userid", "") if entry else ""
        self.account_id = ""
        self.residence_id_list = []  # type: list[str]
        self.session = _DeadlineSession()
        self.session.headers.update(defaultHeaders)
        
        # Lock to serialize REST poll operations. The breaker poll and CT poll
        # both use self.session and interact with the bandwidth setting.
        # Without serialization the CT toggle (bandwidth:0) can corrupt a
        # concurrent breaker GET, causing the cloud to return stale zeros.
        self._rest_poll_lock = threading.Lock()
        # Consecutive failed panel status polls, and whether the WARNING for
        # the current failure streak has been logged (see refresh_panel_status).
        self._panel_status_poll_failures = 0
        self._panel_status_poll_warned = False
        # When each LWHEM's cloud firmware record is next read (monotonic),
        # see _fetch_firmware_recall. Only touched under _rest_poll_lock.
        self._firmware_recall_due: dict[str, float] = {}
        # The last record read per hub: a full refresh parses the panels anew.
        self._cloud_firmware: dict[str, dict] = {}
        # Cache for the latest status data to support WebSocket updates
        self.status_data = None
        # time.monotonic() at which a WebSocket notification last set each
        # raw field of a breaker, CT or panel, keyed by ("breaker" | "ct" |
        # "panel", id). The REST poll merges skip the fields the WebSocket
        # set after their request went out (see _rest_fields_not_superseded).
        self._ws_field_times: dict[tuple[str, str], dict[str, float]] = {}
        # Sources whose fetch failed during the current status() call.
        self._incomplete_fetches: set[str] = set()
        # True when the residence_id_list in use came from a legacy discovery
        # (no CONF_RESIDENCE_ID) in which a lookup failed, so the list may be
        # missing residences. Every status() call that uses that list then
        # marks both sources incomplete: devices of a missing residence are
        # absent from the data without any fetch error.
        self._residence_discovery_incomplete = False
        # Set by _residence_api_get: True unless the last call got a 200
        # response with a JSON body (an empty body counts as success).
        self._residence_api_last_failed = False
        # Three-phase voltage calculation mode — cached from options so all
        # update paths (REST, WS direct, WS embedded) use the same formula.
        self._three_phase = THREE_PHASE_DEFAULT
        if entry:
            self._three_phase = entry.options.get(
                THREE_PHASE, entry.data.get(THREE_PHASE, THREE_PHASE_DEFAULT)
            )
        # Storage for full auth response to support WebSocket handshake
        self.full_auth_response = None
        # Flag for graceful shutdown
        self._shutdown_requested = False
        
        # Per-panel CT polling flag.
        # CT energy counters require bandwidth toggle + REST poll to update.
        # Key: panel_id, Value: True if panel has CTs requiring polling
        self._panel_needs_rest_poll: dict[str, bool] = {}
        # Per-panel breaker energy polling flag.
        # energyConsumption/energyImport fields NEVER appear in WebSocket traffic
        # (confirmed by HAR analysis) — they only arrive via REST GET /residentialBreakers.
        # All panels with real breakers need periodic bandwidth toggle + breaker REST fetch.
        # This is INDEPENDENT of CT polling (_panel_needs_rest_poll).
        self._panel_needs_breaker_poll: dict[str, bool] = {}
        # Track whether panels have hardware energy counters (energyConsumption).
        # Set True when we see non-None consumption data from a breaker.
        # When False, breaker daily sensors fall back to power×time integration.
        self._panel_has_hw_counters: dict[str, bool] = {}
        # Last raw lifetime-counter reading per (breaker id, "consumption"/"import")
        # as (value, time.time()), and the count of readings per panel that did
        # not behave like a lifetime counter. See _note_hw_counter_reading().
        self._hw_counter_seen: dict[tuple[str, str], tuple[float, float]] = {}
        self._hw_counter_evidence: dict[str, int] = {}
        self._hw_counter_evidence_at: dict[str, float] = {}
        # Ids of LDATA (ResidentialBreakerPanel) panels. Their breaker
        # energyConsumption values are booked in energy_ledger; the sensors
        # follow it for the panels in hourly mode (panel_uses_hourly_energy).
        self._ldata_panel_ids: set[str] = set()
        # Lifetime/daily energy for LDATA breakers. Loaded and saved by the
        # coordinator.
        self.energy_ledger = LDATAEnergyLedger()
        # Evidence that a panel's values are hourly deltas (auto mode).
        self._delta_detector = HourlyDeltaDetector()
        # Hour (delta_hour) for which the listing was last read to recover
        # missed hourly bursts — at most one read per hour.
        self._energy_recovery_hour: int | None = None
        # Per LDATA panel: the cached connected state last seen by
        # _ldata_panel_connected, and when it was seen to change to connected.
        self._ldata_panel_seen_connected: dict[str, bool] = {}
        self._ldata_panel_online_since: dict[str, float] = {}
        # Hour (delta_hour) for which the energy history was last read.
        self._energy_history_hour: int | None = None
        # Per LDATA breaker (stable id): each leg's power x time per hour
        # (Wh), to split an hour of the energy history over the legs and an
        # hour claimed by a lifetime counter at the counter.
        self._ldata_leg_energy: dict[str, dict] = {}

        # ── Unified zero-transition protection ────────────────────────
        # On V2 firmware the cloud sporadically sends zero power *and/or*
        # zero rmsCurrent for breakers that actually carry a stable load.
        # This happens on both the WS and REST paths.
        #
        # We protect BOTH power and current together:
        #   • A breaker is considered "loaded" when EITHER power > 0 OR
        #     current > 0.  (A tiny motor can show current with ~0 real W.)
        #   • Once loaded, ALL electrical fields (power, current, voltage,
        #     frequency) are frozen until the breaker reports zero for BOTH
        #     power AND current for N consecutive updates.
        #   • Any single non-zero reading on either metric resets the counter.
        #
        # The counter is intentionally shared across REST and WS updates so
        # a single stale zero from one transport does not reset the sequence
        # established by the other.
        self._breaker_zero_count: dict[str, int] = {}
        _ZERO_CONFIRM_THRESHOLD = 3
        self._ZERO_CONFIRM_THRESHOLD = _ZERO_CONFIRM_THRESHOLD
        # Track the timestamp of the last zero-counter increment per breaker.
        # If too much wall-clock time passes between increments (e.g. because
        # a non-zero reading arrived in between), the counter resets.
        self._breaker_zero_last_time: dict[str, float] = {}
        # Maximum seconds between consecutive zero readings before the counter
        # resets.  This prevents slow accumulation across bandwidth toggle
        # cycles from eventually tripping the threshold.
        self._ZERO_DECAY_SECONDS = 180.0
        # Panels currently undergoing a bandwidth toggle.  While a panel is
        # in this set, zero-counter increments for its breakers are suppressed
        # so that the transient zeros caused by bandwidth:0 don't accumulate.
        self._panels_in_bandwidth_toggle: set[str] = set()
        # Last observed Leviton cloud API version string (e.g. "1.57.1").
        # Populated on the first apiversion heartbeat; a WARNING is logged
        # the first time a genuinely new version string is observed.
        # _seen_api_versions accumulates every distinct string ever returned
        # so that load-balancer traffic splits (e.g. 1.57.1 ↔ 1.58.0 during
        # a rolling deployment) do not produce repeated spurious warnings.
        self._leviton_api_version: str | None = None
        self._seen_api_versions: set[str] = set()

    def _check_rate_limit(self) -> None:
        """Enforces a 10-second wait between login attempts."""
        with LDATAService._login_rate_limit_lock:
            # Monotonic: a wall clock set back would otherwise make this
            # wait as long as the clock moved, with the lock held.
            current_time = time.monotonic()

            time_since_last_attempt = current_time - LDATAService._last_login_attempt_time

            if time_since_last_attempt < 10.0:
                wait_time = 10.0 - time_since_last_attempt
                _LOGGER.warning(f"[v{self.version}] Rate limiting login. Waiting for {wait_time:.1f} seconds.")
                # This is running in an executor job, so time.sleep is OK.
                time.sleep(wait_time)

            LDATAService._last_login_attempt_time = time.monotonic()

    def _pause(self, seconds: float) -> None:
        """time.sleep(), cut short at this thread's status() deadline if it has one."""
        left = (
            self.session.time_left() if isinstance(self.session, _DeadlineSession) else None
        )
        time.sleep(seconds if left is None else max(0.0, min(seconds, left)))

    def _test_internet_connectivity(self) -> str:
        """Return 'ACTIVE' if google.com is resolvable, 'DOWN' otherwise.

        Blocking DNS lookup — must be run via run_in_executor from async contexts.
        Used to distinguish 'no internet' from 'Leviton cloud unreachable' in
        the WebSocket reconnect loop.
        """
        try:
            socket.gethostbyname("google.com")
            return "ACTIVE"
        except socket.error:
            return "DOWN"

    def clear_tokens(self) -> None:
        """Clear the tokens to force a re-login."""
        self.auth_token = ""
        self.refresh_token = ""
        self.userid = ""
        self.account_id = ""
        self.residence_id_list = []
        self.full_auth_response = None

    def auth_with_credentials(self) -> bool:
        """Authenticate to the server using username and password."""
        self._check_rate_limit()
        
        headers = {**defaultHeaders}
        data = {"email": self.username, "password": self.password}

        try:
            result = self.session.post(
                "https://my.leviton.com/api/Person/login?include=user",
                headers=headers,
                json=data,
                timeout=15,
            )
        except requests.exceptions.RequestException as ex:
            raise LDATAConnectionError(
                "Unable to reach the Leviton login service"
            ) from ex

        if result.status_code == 200:
            json_data = result.json()
            self.auth_token = json_data["id"]
            self.userid = json_data["userId"]
            self.refresh_token = json_data["id"] # Store the auth token
            self.full_auth_response = json_data # Store full response for WebSocket
            _LOGGER.debug(f"[v{self.version}] Login successful (HTTP 200).")
            return True

        # Treat both 401 and 406 as potential auth failures
        if result.status_code == 401 or result.status_code == 406:
            if "InsufficientData:Personusestwofactorauthentication.Requirescode." in result.text:
                # NOT a failure — this is Leviton's normal signal that the
                # account has 2FA enabled and a code is needed next, on the
                # way to a routine, expected 2FA prompt. Previously this
                # logged as a WARNING under the same "Authentication
                # failed" wording as a genuine bad-password case, which
                # made a completely normal 2FA login look like something
                # had gone wrong.
                _LOGGER.debug(
                    f"[v{self.version}] Account requires 2FA — prompting for code."
                )
                raise TwoFactorRequired
            else:
                _LOGGER.warning(
                    f"[v{self.version}] Authentication failed ({_response_summary(result)})"
                )
                raise LDATAAuthError(f"[v{self.version}] Invalid username or password")

        # Rate limits and server errors are retryable setup failures, not proof
        # that the user's stored credentials are invalid.
        raise LDATAConnectionError(
            f"Leviton login service returned HTTP {result.status_code}"
        )


    def complete_2fa(self, code: str) -> bool:
        """Complete the 2FA authentication step."""
        self._check_rate_limit()

        _LOGGER.debug(f"[v{self.version}] Attempting 2FA completion with code.")
        
        headers = {**defaultHeaders}
        data = {
            "email": self.username,
            "password": self.password,
            "code": code
        }
        
        result = self.session.post(
            "https://my.leviton.com/api/Person/login?include=user",
            headers=headers,
            json=data,
            timeout=15,
        )

        if result.status_code == 200:
            json_data = result.json()
            self.auth_token = json_data["id"]
            self.userid = json_data["userId"]
            self.refresh_token = json_data["id"] # Store the auth token
            self.full_auth_response = json_data # Store full response for WebSocket
            _LOGGER.debug(f"[v{self.version}] 2FA login successful (HTTP 200).")
            return True
        
        # Failed 2FA
        _LOGGER.warning(f"[v{self.version}] 2FA completion failed ({_response_summary(result)})")
        raise LDATAAuthError(f"[v{self.version}] Invalid 2FA code")

    def refresh_auth(self) -> bool:
        """Validate the stored auth token with retries."""
        if not self.refresh_token:
            _LOGGER.debug(f"[v{self.version}] No stored token available.")
            return False # This will trigger credential login

        # We need the userId to check. If we don't have it, we must fail.
        if not self.userid:
             _LOGGER.warning(f"[v{self.version}] No userId found, cannot validate token. Forcing re-auth.")
             self.clear_tokens()
             return False # Force re-login
             
        _LOGGER.debug(f"[v{self.version}] Validating stored auth token.")
        self.auth_token = self.refresh_token
        
        headers = self._auth_headers()
        url = f"https://my.leviton.com/api/Person/{self.userid}/residentialPermissions"
        
        # --- RETRY LOGIC START ---
        attempts = 0
        max_attempts = 3
        
        while attempts < max_attempts:
            attempts += 1
            try:
                result = self.session.get(url, headers=headers, timeout=15)
                
                if result.status_code == 200:
                    _LOGGER.debug(f"[v{self.version}] Stored token is still valid.")
                    if not self.account_id:
                        json_data = result.json()
                        if len(json_data) > 0:
                            for item in json_data:
                                if "residentialAccountId" in item:
                                    self.account_id = item["residentialAccountId"]
                                    break
                    return True # Success!
                
                # Handle Auth Errors (401, 403, 406)
                if result.status_code in (401, 403, 406):
                    _LOGGER.warning(
                        f"[v{self.version}] Token check failed (Attempt {attempts}/{max_attempts}) with status {result.status_code}. Waiting..."
                    )
                    if attempts < max_attempts:
                        self._pause(5) # Wait 5 seconds before retrying
                        continue # Try again
                    else:
                        # STRIKE 3: The token is truly dead.
                        _LOGGER.error(f"[v{self.version}] Token invalid after {max_attempts} attempts. Forcing re-auth.")
                        self.clear_tokens()
                        raise LDATAAuthError(f"[v{self.version}] Token expired or invalid")
                
                # Handle Server Errors (500, 502, 503, etc)
                else:
                    _LOGGER.warning(
                        f"[v{self.version}] Server error during token check (Attempt {attempts}/{max_attempts}): {_response_summary(result)}. Waiting..."
                    )
                    if attempts < max_attempts:
                        self._pause(5)
                        continue
                    else:
                        raise requests.exceptions.RequestException(f"Server error: {result.status_code} {result.reason}")

            except requests.exceptions.RequestException as ex:
                # Handle Network Errors (DNS, Timeout, etc)
                if getattr(ex, "response", None) is not None:
                    msg = _response_summary(ex.response)
                else:
                    msg = _safe_error(ex)

                _LOGGER.warning(
                    f"[v{self.version}] Network error during token check (Attempt {attempts}/{max_attempts}): {msg}. Waiting..."
                )
                if attempts < max_attempts:
                    self._pause(5)
                    continue
                else:
                    raise
            except Exception as ex:
                _LOGGER.error(f"[v{self.version}] Unexpected error during token check: {_safe_error(ex)}")
                self.clear_tokens()
                raise LDATAAuthError(f"[v{self.version}] Token validation error: {_safe_error(ex)}") from ex
        
        return False

    def _auth_headers(self, **extra) -> dict:
        """Build request headers carrying the current auth token, plus any extras."""
        headers = {**defaultHeaders, "authorization": self.auth_token}
        headers.update(extra)
        return headers

    def _get_retry_dropped_connection(self, url: str, **kwargs):
        """GET ``url`` on the shared session, retrying once if the connection was dropped.

        The session keeps its connection to my.leviton.com alive between
        requests, and the server closes a keep-alive connection after 120 s
        idle. When that close races with the next request, the request fails
        before any response with ConnectionError ("Connection aborted.",
        RemoteDisconnected or ConnectionResetError). urllib3 discards the
        broken connection, so the retry opens a new one. Only GETs go through
        here, so sending the request twice is safe.

        Timeouts are not retried: a ConnectTimeout or ReadTimeout means the
        server is slow or unreachable, not that a pooled connection went
        stale, and a retry would hold _rest_poll_lock for another timeout.
        """
        try:
            return self.session.get(url, **kwargs)
        except requests.exceptions.ConnectionError as ex:
            if isinstance(ex, requests.exceptions.Timeout):
                raise
            _LOGGER.debug(f"[v{self.version}] REST GET failed on a dropped connection ({_safe_error(ex)}); retrying on a new connection")
            return self.session.get(url, **kwargs)

    def _residence_api_get(self, url: str, context_str: str, clear_tokens_on_failure: bool = False):
        """GET a residence/account API endpoint with the shared status/auth-error handling.

        Returns the parsed JSON body on a 200 response with a non-empty
        payload, or None on any other outcome (logged accordingly). Raises
        LDATAAuthError on 401/403/406 so callers can trigger re-auth.
        """
        headers = self._auth_headers()
        self._residence_api_last_failed = True
        try:
            result = self.session.get(url, headers=headers, timeout=15)
            _LOGGER.debug(f"[v{self.version}] Get {context_str}: HTTP {result.status_code}")

            if result.status_code in (401, 403, 406):
                raise LDATAAuthError(
                    f"[v{self.version}] Auth token invalid during API call get_{context_str}. "
                    f"Status code: {result.status_code}"
                )

            result_json = result.json()
            if result.status_code == 200 and len(result_json) > 0:
                self._residence_api_last_failed = False
                return result_json
            if result.status_code == 200:
                # Valid but empty listing: the lookup worked and found nothing.
                self._residence_api_last_failed = False

            _LOGGER.error(f"[v{self.version}] Unable to get {context_str}!")
            if clear_tokens_on_failure:
                self.clear_tokens()
        except Exception as e:  # pylint: disable=broad-except
            if isinstance(e, LDATAAuthError):
                raise
            _LOGGER.error(f"[v{self.version}] Exception while getting {context_str}: {_safe_error(e)}")
            if clear_tokens_on_failure:
                self.clear_tokens()

        return None

    def get_residential_account(self) -> bool:
        """Get the Residential Account for the user."""
        if self.account_id:
            _LOGGER.debug(f"[v{self.version}] Account ID already known.")
            return True

        url = f"https://my.leviton.com/api/Person/{self.userid}/residentialPermissions"
        result_json = self._residence_api_get(url, "Residential Account", clear_tokens_on_failure=True)
        if result_json is None:
            return False

        # Search for the residential account id
        for item in result_json:
            if "residentialAccountId" in item:
                self.account_id = item["residentialAccountId"]
                if self.account_id:
                    break
        # account_id starts out "", so "is not None" took a list that names
        # no account as having one.
        if self.account_id:
            # Save the userId if we just got it
            if "userId" in result_json[0]:
                self.userid = result_json[0]["userId"]
            return True

        _LOGGER.error(f"[v{self.version}] Unable to get Residential Account!")
        self.clear_tokens()
        return False

    def get_residencePermissions(self) -> bool:
        """Get the additional residences for the user."""
        url = f"https://my.leviton.com/api/Person/{self.userid}/residentialPermissions"
        result_json = self._residence_api_get(url, "Residence Permissions")
        if result_json is None:
            return False

        for account in result_json:
            if account["residenceId"] is not None:
                if account["residenceId"] not in self.residence_id_list:
                    self.residence_id_list.append(account["residenceId"])
        return True

    def get_residences(self) -> bool:
        """Get the Residential Account for the user."""
        url = f"https://my.leviton.com/api/ResidentialAccounts/{self.account_id}/residences"
        result_json = self._residence_api_get(url, "Residences")
        if result_json is None:
            return False

        self.residence_id_list.append(result_json[0]["id"])
        return True

    def get_residence(self) -> bool:
        """Get the Residential Account for the user."""
        url = f"https://my.leviton.com/api/ResidentialAccounts/{self.account_id}"
        result_json = self._residence_api_get(url, "Residence", clear_tokens_on_failure=True)
        if result_json is None:
            return False

        self.residence_id_list.append(result_json["primaryResidenceId"])
        return True

    def discover_residences(self) -> list[dict[str, str]]:
        """Discover every residence this account has access to.

        Used by the config flow, after login but before committing to a
        config entry, so the user can pick which residence(s) to set up as
        separate entries (see const.py's CONF_RESIDENCE_ID). Doesn't mutate
        residence_id_list — that's populated separately by status() at
        runtime, scoped to whichever single residence the entry ended up
        configured for.

        Returns [{"id": ..., "name": ...}, ...]. The API's residence-name
        field isn't documented/confirmed, so "name" defensively falls back
        to the residence id itself if no label field is present — still
        functional, just less pretty in the picker UI.
        """
        if not self.account_id:
            self.get_residential_account()
        if not self.account_id:
            return []

        residences: dict[str, str] = {}

        url = f"https://my.leviton.com/api/ResidentialAccounts/{self.account_id}/residences"
        result_json = self._residence_api_get(url, "Residences")
        if result_json:
            for item in result_json:
                rid = item.get("id")
                if rid:
                    # Leviton's API returns this as a JSON number for some
                    # accounts, not a string — coerce it, since the config
                    # flow's residence picker (SelectOptionDict) requires a
                    # str value and every other id in this integration
                    # (panel_id, breaker id, etc.) is a string too.
                    rid = str(rid)
                    residences[rid] = item.get("name") or item.get("address") or rid

        url = f"https://my.leviton.com/api/Person/{self.userid}/residentialPermissions"
        result_json = self._residence_api_get(url, "Residence Permissions")
        if result_json:
            for account in result_json:
                rid = account.get("residenceId")
                if rid:
                    rid = str(rid)
                    if rid not in residences:
                        name = account.get("residenceName") or account.get("name")
                        if not name:
                            # Invited (non-owned) residences don't carry a
                            # usable name in the permissions list itself —
                            # confirmed via HAR: Leviton's own app makes a
                            # follow-up call per permission, keyed by the
                            # permission's own id (not the residence id), to
                            # resolve the actual residence name.
                            permission_id = account.get("id")
                            if permission_id:
                                residence_url = (
                                    f"https://my.leviton.com/api/ResidentialPermissions/"
                                    f"{permission_id}/residence"
                                )
                                residence_json = self._residence_api_get(
                                    residence_url, "Residence (via permission)"
                                )
                                if residence_json:
                                    name = residence_json.get("name")
                        # Observed with trailing whitespace in the wild
                        # ("TimBer landing ") — trim before it ends up as
                        # the picker's display label.
                        residences[rid] = (name or "").strip() or rid

        if not residences:
            # No multi-residence data at all — fall back to the single
            # primary-residence lookup (matches get_residence()). No
            # clear_tokens_on_failure here (unlike get_residence()) — this
            # runs mid-config-flow before the entry is finalized, and a
            # failed lookup shouldn't wipe out otherwise-valid auth tokens
            # the flow still needs a moment later to save the entry.
            url = f"https://my.leviton.com/api/ResidentialAccounts/{self.account_id}"
            result_json = self._residence_api_get(url, "Residence")
            if result_json and result_json.get("primaryResidenceId"):
                rid = str(result_json["primaryResidenceId"])
                residences[rid] = result_json.get("name") or rid

        return [{"id": rid, "name": name} for rid, name in residences.items()]

    # ── Decora Smart Wi-Fi Devices ──────────────────────────────────────
    # A separate Leviton product line from the LDATA/WHEM panels above —
    # different API (iotSwitches/iotBridges), gated behind ENABLE_DECORA.

    def get_iot_switches(self) -> list | None:
        """Get the Decora Smart Wi-Fi devices (iotSwitches) for all residences."""
        all_switches = []
        for residenceId in self.residence_id_list:
            headers = self._auth_headers(filter=json.dumps({"include": ["iotButtons"]}))
            url = f"https://my.leviton.com/api/Residences/{residenceId}/iotSwitches"
            try:
                result = self.session.get(url, headers=headers, timeout=15)

                if result.status_code in (401, 403, 406):
                    raise LDATAAuthError(
                        f"[v{self.version}] Auth token invalid ({result.status_code}) during get_iot_switches."
                    )

                if result.status_code == 200:
                    switches = result.json()
                    for sw in switches:
                        sw["_residenceId"] = residenceId
                    all_switches.extend(switches)
                else:
                    _LOGGER.warning(
                        f"[v{self.version}] Failed to get iotSwitches for a residence "
                        f"({_response_summary(result)})"
                    )
                    self._incomplete_fetches.add(self.FETCH_DECORA)
            except Exception as e:
                if isinstance(e, LDATAAuthError):
                    raise
                _LOGGER.warning(
                    f"[v{self.version}] Exception getting iotSwitches for a residence: {_safe_error(e)}"
                )
                self._incomplete_fetches.add(self.FETCH_DECORA)
        return all_switches if all_switches else None

    def get_iot_bridges(self) -> list:
        """Get all iotBridges (MLWSB) for all residences."""
        all_bridges = []
        for residenceId in self.residence_id_list:
            headers = self._auth_headers()
            url = f"https://my.leviton.com/api/Residences/{residenceId}/iotBridges"
            try:
                result = self.session.get(url, headers=headers, timeout=15)
                if result.status_code == 200:
                    bridges = result.json()
                    for b in bridges:
                        b["_residenceId"] = residenceId
                    all_bridges.extend(bridges)
                elif result.status_code in (401, 403, 406):
                    raise LDATAAuthError(
                        f"[v{self.version}] Auth token invalid ({result.status_code}) during get_iot_bridges."
                    )
                else:
                    _LOGGER.debug(
                        f"[v{self.version}] Could not fetch iotBridges for a residence "
                        f"(HTTP {result.status_code})"
                    )
                    self._incomplete_fetches.add(self.FETCH_DECORA)
            except Exception as e:
                if isinstance(e, LDATAAuthError):
                    raise
                _LOGGER.debug(
                    f"[v{self.version}] Could not fetch iotBridges for a residence: {_safe_error(e)}"
                )
                self._incomplete_fetches.add(self.FETCH_DECORA)
        return all_bridges

    def get_residential_rooms(self) -> dict:
        """Get the residential rooms for all residences, keyed by room id."""
        rooms = {}
        for residenceId in self.residence_id_list:
            headers = self._auth_headers()
            url = f"https://my.leviton.com/api/Residences/{residenceId}/residentialRooms"
            try:
                result = self.session.get(url, headers=headers, timeout=15)
                if result.status_code == 200:
                    for room in result.json():
                        rooms[room["id"]] = room.get("name", f"Room {room['id']}")
                elif result.status_code in (401, 403, 406):
                    raise LDATAAuthError(
                        f"[v{self.version}] Auth token invalid ({result.status_code}) during get_residential_rooms."
                    )
            except Exception as e:
                if isinstance(e, LDATAAuthError):
                    raise
                _LOGGER.debug(
                    f"[v{self.version}] Could not fetch rooms for a residence: {_safe_error(e)}"
                )
        return rooms

    def set_iot_switch(self, residence_id, switch_id: int, data: dict) -> bool:
        """Send a PUT to update a Decora Smart Wi-Fi switch."""
        url = f"https://my.leviton.com/api/Residences/{residence_id}/iotSwitches/{switch_id}"
        result = self._put_request(url, data, f"set_iot_switch({switch_id})")
        return result is not None

    def parse_decora_devices(self, switches_json) -> dict:
        """Parse iotSwitches JSON into a normalized dict keyed by device id."""
        devices = {}
        if not switches_json:
            return devices
        for sw in switches_json:
            model = sw.get("model")
            if model not in DECORA_MODELS_ALL:
                _LOGGER.debug(
                    f"[v{self.version}] Skipping unsupported Decora model: {model} ({sw.get('name')})"
                )
                continue
            dev_id = sw["id"]
            devices[dev_id] = {
                "id": dev_id,
                "name": sw.get("name") or f"Decora {dev_id}",
                "model": model,
                "manufacturer": sw.get("manufacturer", "Leviton"),
                "serial": sw.get("serial"),
                "mac": sw.get("mac"),
                "version": sw.get("version"),
                "available_firmware": sw.get("downloaded"),
                "power": sw.get("power", "OFF"),
                "brightness": sw.get("brightness", 0),
                "connected": sw.get("connected", False),
                "canSetLevel": sw.get("canSetLevel", False),
                "minLevel": sw.get("minLevel", 0),
                "maxLevel": sw.get("maxLevel", 100),
                "rssi": sw.get("rssi"),
                "localIP": sw.get("localIP"),
                "residenceId": sw.get("_residenceId") or sw.get("residenceId"),
                # Config fields for select entities
                "autoOffTime": sw.get("autoOffTime"),
                "statusLED": sw.get("statusLED"),
                "loadType": sw.get("loadType"),
                "fadeOnTime": sw.get("fadeOnTime"),
                "fadeOffTime": sw.get("fadeOffTime"),
                "triacOff": sw.get("triacOff"),
                "reversePhase": sw.get("reversePhase"),
                "dimLED": sw.get("dimLED"),
                "presetLevel": sw.get("presetLevel"),
                # Motion sensor fields
                "motionMode": sw.get("motionMode"),
                "motionNightMode": sw.get("motionNightMode"),
                "motionDisableTime": sw.get("motionDisableTime"),
                "motionTimeout": sw.get("motionTimeout"),
                "motionOccupied": sw.get("motionOccupied"),
                "motionSensitivity": sw.get("motionSensitivity"),
                # GFCI fields
                "fault": sw.get("fault"),
                "enableBuzzer": sw.get("enableBuzzer"),
                # Room assignment
                "residentialRoomId": sw.get("residentialRoomId"),
            }
        return devices

    def parse_bridge_devices(self, bridges_json) -> dict:
        """Parse iotBridges JSON (MLWSB) into normalized device dicts."""
        devices = {}
        if not bridges_json:
            return devices
        for b in bridges_json:
            dev_id = b.get("id") or b.get("serial")
            if not dev_id:
                continue
            devices[f"bridge_{dev_id}"] = {
                "id": f"bridge_{dev_id}",
                "device_type": DEVICE_TYPE_BRIDGE,
                "name": b.get("name") or f"Wi-Fi Bridge {dev_id}",
                "model": "MLWSB",
                "manufacturer": "Leviton",
                "serial": b.get("serial"),
                "mac": b.get("mac"),
                "version": b.get("version"),
                "power": "ON",  # Bridge is always on when connected
                "brightness": 0,
                "connected": b.get("connected", False),
                "canSetLevel": False,
                "minLevel": 0,
                "maxLevel": 0,
                "rssi": b.get("rssi"),
                "localIP": b.get("localIP"),
                "residenceId": b.get("_residenceId") or b.get("residenceId"),
                "autoOffTime": None,
                "statusLED": None,
                "loadType": None,
                "fadeOnTime": None,
                "fadeOffTime": None,
                "triacOff": None,
                "reversePhase": None,
                "dimLED": None,
                "presetLevel": None,
                "motionMode": None,
                "motionNightMode": None,
                "motionDisableTime": None,
                "motionTimeout": None,
                "motionOccupied": None,
                "motionSensitivity": None,
                "fault": None,
                "enableBuzzer": None,
                "residentialRoomId": None,
            }
        return devices

    def _get_whems_resource(self, panel_id: str, endpoint: str, label: str) -> list[dict] | None:
        """GET a per-panel WHEMS sub-resource (breakers or CTs) with shared error handling."""
        headers = self._auth_headers(filter="{}")
        url = f"https://my.leviton.com/api/IotWhems/{panel_id}/{endpoint}"
        try:
            result = self.session.get(
                url,
                headers=headers,
                timeout=15,
            )
            _LOGGER.debug(f"[v{self.version}] Get WHEMS {label}: HTTP {result.status_code}")
            if result.status_code in (401, 403, 406):
                raise LDATAAuthError(f"[v{self.version}] Auth token invalid during API call get_Whems_{label}. Status code: {result.status_code}")

            if result.status_code == 200:
                return result.json()

            if result.status_code >= 500:
                _LOGGER.warning(f"[v{self.version}] Leviton cloud returned {_response_summary(result)} for {label} — will retry next cycle")
            else:
                _LOGGER.error(f"[v{self.version}] Unable to get WHEMS {label}! {_response_summary(result)}")
        except Exception as e:  # pylint: disable=broad-except
            if isinstance(e, LDATAAuthError):
                raise
            _LOGGER.error(f"[v{self.version}] Exception while getting WHEMS {label}: {_safe_error(e)}")
        self._incomplete_fetches.add(self.FETCH_PANELS)
        return None

    def get_Whems_breakers(self, panel_id: str) -> list[dict] | None:
        """Get the whemns modules for the residence."""
        return self._get_whems_resource(panel_id, "residentialBreakers", "breakers")

    def get_Whems_CT(self, panel_id: str) -> list[dict] | None:
        """Get the whemns CTs for the panel module."""
        return self._get_whems_resource(panel_id, "iotCts", "CTs")

    def _fetch_panels(self, panel_type: str, toggle_bandwidth: bool = True) -> object:
        """Helper to fetch panels of a specific type (LDATA or WHEMS).

        toggle_bandwidth: force each connected panel to push fresh values
        first (see status()).
        """
        allPanels = None
        for residenceId in self.residence_id_list:
            headers = self._auth_headers()

            # Determine filter based on panel type
            if panel_type == "LDATA":
                headers["filter"] = '{"include":["residentialBreakers"]}'
            else:
                headers["filter"] = "{}"

            url = _panel_listing_url(residenceId, panel_type)
            
            try:
                result = self.session.get(
                    url,
                    headers=headers,
                    timeout=15,
                )
                
                if result.status_code == 401:
                    raise LDATAAuthError(f"[v{self.version}] Auth token invalid (401) during API call get_{panel_type}_panels.")
                
                if result.status_code in (403, 406):
                     _LOGGER.warning(
                        f"[v{self.version}] Access forbidden or not acceptable (HTTP {result.status_code}) when getting {panel_type} panels for a residence. "
                        "This may be a permission issue. Skipping."
                    )
                     self._incomplete_fetches.add(self.FETCH_PANELS)
                     continue 

                if result.status_code == 200:
                    try:
                        returnPanels = result.json()
                    except json.JSONDecodeError:
                        _LOGGER.warning(
                            f"[v{self.version}] API returned invalid JSON for {panel_type} panels despite 200 OK."
                        )
                        self._incomplete_fetches.add(self.FETCH_PANELS)
                        continue # Skip this residence/attempt and try the next one
                    _LOGGER.debug(
                        f"[v{self.version}] Get {panel_type} panels: HTTP 200, {len(returnPanels)} panel(s)"
                    )

                    for panel in returnPanels:
                        panel["ModuleType"] = panel_type

                        if panel_type == "WHEMS" and panel["id"].startswith("LDATA-"):
                            # This panel came back from the WHEMS listing
                            # endpoint but is actually an old-style LDATA
                            # panel under the hood (a Leviton backend
                            # inconsistency) — every WHEMS-specific per-panel
                            # call below (bandwidth toggle, breaker/CT
                            # sub-resource fetch) 404s with MODEL_NOT_FOUND
                            # for this id format. get_ldata_panels() already
                            # returns this same panel correctly (breakers
                            # included inline via the request filter), so
                            # skip it entirely here instead of wasting calls
                            # on it and duplicating it with broken data.
                            _LOGGER.debug(
                                f"[v{self.version}] Skipping WHEMS-listed panel "
                                f"'{panel.get('name', panel['id'])}' — its id is "
                                f"LDATA-formatted, so it's already handled via "
                                f"get_ldata_panels()."
                            )
                            continue

                        # Determine connection status BEFORE sending commands
                        is_connected = self._is_panel_connected(panel)

                        # Only force an update if the panel is actually online.
                        # This avoids wasting API calls on offline devices, saving cost/load.
                        if is_connected and toggle_bandwidth:
                            try:
                                # Full 1→0→1 bandwidth toggle forces the panel to push
                                # fresh data to the cloud.  A single bandwidth:1 PUT is
                                # often too fast — the cloud returns stale cached values.
                                self._bandwidth_toggle(panel["id"], panel.get("ModuleType", "WHEMS"))
                            except requests.exceptions.RequestException as e:
                               _LOGGER.warning(f"[v{self.version}] Failed to request update from panel {panel.get('name', panel['id'])}: {_safe_error(e)}")
                            except LDATAAuthError as e:
                                _LOGGER.warning(f"[v{self.version}] Auth failed during panel update for {panel.get('name', panel['id'])}: {e}")
                                raise
                        else:
                             _LOGGER.debug(f"[v{self.version}] Skipping force update for offline panel {panel.get('name', panel['id'])}")
                        
                        # Apply WHEMS specific mapping
                        if panel_type == "WHEMS":
                            # A disconnected panel can be listed without its
                            # voltages and firmware version. It is kept, with
                            # those unknown, rather than skipped: nothing
                            # lists panels again after setup, so a panel left
                            # out here stayed missing until a reload. Once it
                            # connects, its WebSocket notifications fill them in.
                            if "rmsVoltageA" not in panel or "rmsVoltageB" not in panel or "version" not in panel:
                                _LOGGER.warning(
                                    f"[v{self.version}] Panel '{panel.get('name', panel.get('id', '?'))}' "
                                    f"WHEMS response is missing rmsVoltageA/rmsVoltageB/version "
                                    f"(e.g. a disconnected panel) — adding it with those unknown."
                                )
                            panel["rmsVoltage"] = panel.get("rmsVoltageA")
                            panel["rmsVoltage2"] = panel.get("rmsVoltageB")
                            panel["updateVersion"] = panel.get("version")
                            # Brief delay after toggle to let the cloud receive
                            # fresh values from the panel hardware before we fetch.
                            if is_connected and toggle_bandwidth:
                                self._pause(2)
                            panel["residentialBreakers"] = self.get_Whems_breakers(panel["id"])
                            panel["CTs"] = self.get_Whems_CT(panel["id"])

                        if allPanels is None:
                            allPanels = []
                        allPanels.append(panel)
                
                else:
                    _LOGGER.warning(f"[v{self.version}] Failed to get {panel_type} panels ({_response_summary(result)})")
                    self._incomplete_fetches.add(self.FETCH_PANELS)

            except Exception as e:
                if isinstance(e, LDATAAuthError):
                    raise

                # STOP! Do not clear tokens for generic errors.
                _LOGGER.error(f"[v{self.version}] Exception while getting {panel_type} panels, ignoring: {_safe_error(e)}")
                self._incomplete_fetches.add(self.FETCH_PANELS)
        
        return allPanels

    def _inventory_get(self, url: str, expect: type = list, **headers) -> typing.Any:
        """GET a listing for fetch_device_inventory; None on any failure.

        Unlike the status() fetch helpers this never raises, never clears
        tokens and never marks _incomplete_fetches: it only reports whether
        the listing could be read. A payload that is not an `expect`
        instance counts as a failure.
        """
        try:
            result = self.session.get(url, headers=self._auth_headers(**headers), timeout=15)
            if result.status_code != 200:
                _LOGGER.debug(f"[v{self.version}] Device inventory: {_endpoint(url)} returned HTTP {result.status_code}")
                return None
            payload = result.json()
        except (requests.exceptions.RequestException, ValueError) as e:
            # ValueError covers invalid JSON (json and requests both raise
            # a ValueError subclass).
            _LOGGER.debug(f"[v{self.version}] Device inventory: {_endpoint(url)} failed: {_safe_error(e)}")
            return None
        if not isinstance(payload, expect):
            _LOGGER.debug(f"[v{self.version}] Device inventory: {_endpoint(url)} did not return a {expect.__name__}")
            return None
        return payload

    def _inventory_residence_ids(self) -> list[str] | None:
        """Re-discover every residence for fetch_device_inventory.

        Used when the residence discovery behind residence_id_list failed
        partway (_residence_discovery_incomplete): re-reading the listings
        of that short list would miss the same residences again. Reads the
        same lookups as status() (account residences, the primary residence
        when the account lists none, and the person's residence
        permissions), keeps every residence they return, and adds the ones
        already in residence_id_list. Never raises, clears tokens or changes
        residence_id_list. Returns None if any lookup could not be read.
        """
        if not self.account_id or not self.userid:
            return None
        base = "https://my.leviton.com/api"
        residences = self._inventory_get(f"{base}/ResidentialAccounts/{self.account_id}/residences")
        permissions = self._inventory_get(f"{base}/Person/{self.userid}/residentialPermissions")
        if residences is None or permissions is None:
            return None
        ids = [r.get("id") for r in residences if isinstance(r, dict)]
        if not ids:
            account = self._inventory_get(f"{base}/ResidentialAccounts/{self.account_id}", expect=dict)
            if account is None or not account.get("primaryResidenceId"):
                return None
            ids.append(account["primaryResidenceId"])
        ids.extend(p.get("residenceId") for p in permissions if isinstance(p, dict))
        ids.extend(self.residence_id_list)
        return list(dict.fromkeys(i for i in ids if i))

    def _inventory_panels(self, inventory: dict, residence_ids: list[str]) -> bool:
        """Add every panel, breaker and CT Leviton reports to inventory.

        Reads the same listings as get_ldata_panels()/get_iotWhemsPanels(),
        but without the bandwidth toggle (which knocks the panel off the
        cloud for 10-20 s): a panel the listing returns exists, whatever its
        live readings. Breakers and CTs are filtered as in parse_panels().
        Returns False if any listing could not be read.
        """
        base = "https://my.leviton.com/api"
        for residence_id in residence_ids:
            ldata = self._inventory_get(
                _panel_listing_url(residence_id, "LDATA"),
                filter='{"include":["residentialBreakers"]}',
            )
            whems = self._inventory_get(_panel_listing_url(residence_id, "WHEMS"), filter="{}")
            if ldata is None or whems is None:
                return False
            panels = [(panel, panel.get("residentialBreakers"), None) for panel in ldata]
            for panel in whems:
                panel_id = panel.get("id")
                if not panel_id or panel_id.startswith("LDATA-"):
                    # Listed by residentialBreakerPanels; see _fetch_panels().
                    continue
                breakers = self._inventory_get(f"{base}/IotWhems/{panel_id}/residentialBreakers", filter="{}")
                cts = self._inventory_get(f"{base}/IotWhems/{panel_id}/iotCts", filter="{}")
                if breakers is None or cts is None:
                    return False
                panels.append((panel, breakers, cts))

            for panel, breakers, cts in panels:
                panel_id = panel.get("id")
                if not panel_id:
                    continue
                inventory["panels"].append({"id": panel_id})
                for breaker in breakers or []:
                    if not breaker.get("id") or breaker.get("model") in (None, "NONE-1", "NONE-2"):
                        continue
                    inventory["breakers"][breaker["id"]] = {
                        "id": breaker["id"],
                        "stable_id": self._stable_breaker_id(breaker["id"], panel_id),
                        "panel_id": panel_id,
                    }
                for ct in cts or []:
                    if ct.get("id") is None or ct.get("usageType") == "NOT_USED":
                        continue
                    inventory["cts"][f"{panel_id}/{ct['id']}"] = {"id": str(ct["id"]), "panel_id": panel_id}
        return True

    def _inventory_decora(self, inventory: dict, residence_ids: list[str]) -> bool:
        """Add every Decora device and bridge Leviton reports to inventory.

        Reads the iotSwitches/iotBridges listings that status() reads and
        parses them with the same parse_decora_devices()/
        parse_bridge_devices(). Returns False if any listing could not be read.
        """
        for residence_id in residence_ids:
            switches = self._inventory_get(
                f"https://my.leviton.com/api/Residences/{residence_id}/iotSwitches",
                filter=json.dumps({"include": ["iotButtons"]}),
            )
            bridges = self._inventory_get(f"https://my.leviton.com/api/Residences/{residence_id}/iotBridges")
            if switches is None or bridges is None:
                return False
            inventory["decora_devices"].update(self.parse_decora_devices(switches))
            inventory["decora_devices"].update(self.parse_bridge_devices(bridges))
        return True

    def fetch_device_inventory(self, sources) -> tuple[dict, set[str]]:
        """Re-read which devices Leviton reports for the given fetch sources.

        Used by manual device removal when the last status() call left a
        source in INCOMPLETE_FETCHES. status() only runs at setup and while
        the WebSocket is down, and no periodic poll re-lists panels,
        breakers or Decora devices, so without this a single failed fetch
        at startup would block removal until the entry is reloaded.

        Read-only: no bandwidth toggle, and status_data and
        _incomplete_fetches are left untouched (status_data still lacks
        whatever the failed fetch missed, so the flag stays accurate).

        If the residence discovery behind residence_id_list failed partway,
        the residences are re-discovered first (_inventory_residence_ids);
        if that fails too, every source fails rather than re-reading the
        same short list.

        Returns (inventory, failed). inventory has the "panels", "breakers",
        "cts" and "decora_devices" shape of status_data, holding only the
        fields that decide device identifiers. failed is the subset of
        sources whose listings could not all be read.
        """
        inventory: dict[str, typing.Any] = {"panels": [], "breakers": {}, "cts": {}, "decora_devices": {}}
        sources = set(sources)
        if not self.auth_token or not self.residence_id_list:
            return inventory, sources
        residence_ids = list(self.residence_id_list)
        if self._residence_discovery_incomplete:
            residence_ids = self._inventory_residence_ids()
            if residence_ids is None:
                _LOGGER.debug(f"[v{self.version}] Device inventory: residence re-discovery failed")
                return inventory, sources
        failed: set[str] = set()
        if self.FETCH_PANELS in sources and not self._inventory_panels(inventory, residence_ids):
            failed.add(self.FETCH_PANELS)
        if self.FETCH_DECORA in sources and not self._inventory_decora(inventory, residence_ids):
            failed.add(self.FETCH_DECORA)
        return inventory, failed

    def get_iotWhemsPanels(self, toggle_bandwidth: bool = True) -> object:
        """Get the whemns modules for all the residences the user has access to."""
        return self._fetch_panels("WHEMS", toggle_bandwidth)

    def get_ldata_panels(self, toggle_bandwidth: bool = True) -> object:
        """Get the ldata modules for all the residences the user has access to."""
        return self._fetch_panels("LDATA", toggle_bandwidth)

    def _put_request(self, url: str, json_data: dict, context_str: str, referer: str = None, method: str = "PUT") -> object:
        """Helper to handle PUT/PATCH requests with standardized error handling."""
        headers = self._auth_headers(**({"referer": referer} if referer else {}))

        try:
            result = self.session.request(
                method,
                url,
                headers=headers,
                json=json_data,
                timeout=15,
            )
            
            if result.status_code == 200:
                return result

            if result.status_code in (401, 403, 406):
                raise LDATAAuthError(f"[v{self.version}] Auth token invalid (HTTP {result.status_code}) during {context_str}")

            if result.status_code >= 500:
                _LOGGER.warning(f"[v{self.version}] Leviton cloud returned {_response_summary(result)} during {context_str} — will retry")
            else:
                _LOGGER.error(f"[v{self.version}] Failed to execute {context_str}! {_response_summary(result)}")

        except Exception as e:
            if isinstance(e, LDATAAuthError):
                raise
            _LOGGER.error(f"[v{self.version}] Exception during {context_str}: {_safe_error(e)}")
        
        return None

    def remote_off(self, breaker_id):
        """Turn off a breaker."""
        url = f"https://my.leviton.com/api/ResidentialBreakers/{breaker_id}"
        referer = f"https://my.leviton.com/home/residential-breakers/{breaker_id}/settings"
        
        # Call the new helper
        return self._put_request(url, {"remoteTrip": True}, "remote_off", referer=referer)

    def remote_on(self, breaker_id):
        """Turn on a breaker."""
        url = f"https://my.leviton.com/api/ResidentialBreakers/{breaker_id}"
        referer = f"https://my.leviton.com/home/residential-breakers/{breaker_id}/settings"

        # Call the new helper
        return self._put_request(url, {"remoteOn": True}, "remote_on", referer=referer)

    def set_blink_led(self, breaker_id: str, enabled: bool) -> bool:
        """Enable or disable the blink-LED indicator on a breaker."""
        url = f"https://my.leviton.com/api/ResidentialBreakers/{breaker_id}"
        referer = f"https://my.leviton.com/home/residential-breakers/{breaker_id}/settings"
        return self._put_request(url, {"blinkLED": enabled}, "set_blink_led", referer=referer)

    def _is_panel_connected(self, panel: dict) -> bool:
        """Return whether a panel should be treated as connected.

        DAU models report status="READY" instead of connected=True. A hub that
        is "SYNCHRONIZING" is online too; Leviton's app only shows NOT_READY
        as disconnected.
        """
        if panel.get("model") == "DAU" and panel.get("status") in ("READY", "SYNCHRONIZING"):
            return True
        return bool(panel.get("connected", False))

    _SQRT3_OVER_2 = 0.866025403784439

    def _combine_leg_voltage(self, v1: float, v2: float, *, three_phase: bool, average: bool) -> float:
        """Combine two leg voltage readings into one total.

        three_phase=True uses the wye-phase formula ((v1+v2) * sqrt(3)/2);
        otherwise the two legs are simply summed, then averaged if `average`
        is set (used for whole-panel totals; per-breaker totals are not).
        Callers resolve any pole-count-specific gating before calling this —
        e.g. a 1-pole breaker always uses the plain-sum path regardless of
        the three_phase setting.
        """
        if three_phase:
            return (v1 + v2) * self._SQRT3_OVER_2
        total = v1 + v2
        return total / 2.0 if average else total

    def none_to_zero(self, data_dict, key) -> float:
        """Convert a value to a float and replace None (or a missing/invalid value) with 0.0."""
        return self._none_or_float(data_dict, key) or 0.0

    def _none_or_float(self, data_dict, key) -> float | None:
        """Convert a value to float, returning None if the key is missing or the value is None.

        Unlike none_to_zero, this preserves the distinction between "API
        returned None / missing" and "API returned 0.0".  Used during
        parse_panels so that breakers whose power/current was not present in
        the REST response are not falsely initialised to 0.
        """
        try:
            value = data_dict[key]
        except (KeyError, TypeError, AttributeError):
            return None
        if value is None:
            return None
        try:
            return float(value)
        except (ValueError, TypeError):
            return None

    def _stable_breaker_id(self, raw_id: str, panel_id: str) -> str:
        """Return a breaker id stable across Leviton's own id-format changes.

        Firmware 2.2.0 started reporting breaker ids with the panel's own
        serial suffix appended (e.g. "4C45565275C6" -> "4C45565275C6_A65E"),
        confirmed via a real user's device registry: every breaker split into
        two HA devices overnight, the old bare-id one and a new suffixed-id
        one, both fully populated with entities (so the existing orphan
        purge — which only removes devices with zero entities — couldn't
        touch either).

        `raw_id` (the exact string Leviton's REST/WS API currently uses) must
        stay untouched everywhere else — it's the dict key the whole
        breakers cache, WS subscriptions, and every entity's own coordinator
        lookup are keyed by, and Leviton's WS server already expects the
        suffixed form back for subscriptions to route correctly. This
        stripped-down form exists solely for device_info/unique_id, so a
        future id-format change from Leviton doesn't fork every breaker's HA
        device identity again the way this one did.
        """
        if "_" not in panel_id:
            return raw_id
        panel_suffix = "_" + panel_id.rsplit("_", 1)[-1]
        if raw_id.endswith(panel_suffix) and len(raw_id) > len(panel_suffix):
            return raw_id[: -len(panel_suffix)]
        return raw_id

    def _check_zero_transition(
        self,
        breaker_id: str,
        new_power: float,
        new_current: float,
        old_power: float,
        old_current: float,
        source: str = "?",
        power_from_msg: bool = True,
        current_from_msg: bool = True,
        panel_id: str | None = None,
    ) -> bool:
        """Unified zero-transition guard for breaker power AND current.

        Returns True if the new values should be ACCEPTED, or False if they
        should be HELD at their previous non-zero values.

        The key insight: WS often sends power and current INDEPENDENTLY.
        A message with just {"power": 0} should NOT be accepted immediately
        just because the cached current is still non-zero.

        Logic:
          • A breaker is "loaded" when old_power > 0 OR old_current > 0.
          • If loaded and ANY arriving field is zero while NONE of the arriving
            fields are non-zero, count toward zero confirmation.
          • If ANY arriving field is non-zero, reset the counter — real load.
          • Accept the zero transition only after _ZERO_CONFIRM_THRESHOLD
            consecutive zero-indicating updates.
          • The counter decays if too much time passes between zero readings,
            preventing slow accumulation across bandwidth toggle cycles.
          • Zero-counter increments are suppressed while the breaker's panel
            is in a bandwidth toggle (the cloud sends transient zeros).

        power_from_msg / current_from_msg: indicates whether that value was
        actually present in the WS/REST message (True) or is a cached
        carry-forward from the breaker dict (False).
        """
        was_loaded = abs(old_power) > 0 or abs(old_current) > 0.01

        if not was_loaded:
            # Already at zero — nothing to protect
            self._breaker_zero_count[breaker_id] = 0
            return True

        # Determine what the arriving fields tell us.
        # Only look at fields that actually came in the message.
        arriving_values = []
        if power_from_msg:
            arriving_values.append(abs(new_power))
        if current_from_msg:
            arriving_values.append(abs(new_current))

        if not arriving_values:
            # No electrical fields arrived — nothing to check
            return True

        any_arriving_nonzero = any(v > 0.01 for v in arriving_values)
        all_arriving_zero = all(v < 0.01 for v in arriving_values)

        if any_arriving_nonzero:
            # Real load confirmed — reset counter, accept
            self._breaker_zero_count[breaker_id] = 0
            return True

        if all_arriving_zero:
            # ── Bandwidth-toggle suppression ──
            # If this breaker's panel is currently in a bandwidth toggle,
            # the cloud is likely sending transient zeros.  Reject without
            # incrementing the counter so these don't accumulate.
            if panel_id and panel_id in self._panels_in_bandwidth_toggle:
                _LOGGER.debug(
                    f"[v{self.version}] {source}: Suppressing zero for breaker "
                    f"{breaker_id} during bandwidth toggle (panel {panel_id})"
                )
                return False  # REJECT — hold old values, don't count

            # ── WebSocket source: accept immediately ──
            # WS events are change-driven — the Leviton cloud only fires a
            # ResidentialBreaker notification when power genuinely changes.
            # A single zero event from WS therefore means the device is truly
            # off; no multi-read confirmation is needed (and none is possible,
            # since the cloud won't send another event until power changes again).
            #
            # The bandwidth-toggle guard above already handles the only known
            # source of spurious WS zeros, so anything reaching here is real.
            #
            # REST polling still uses the multi-count path below because a
            # single REST read can catch a transient (e.g., a firmware glitch
            # mid-cycle), so confirmation there remains appropriate.
            if source in ("WS", "WS-bulk"):
                _LOGGER.debug(
                    f"[v{self.version}] {source}: Accepting zero for breaker "
                    f"{breaker_id} (WS is event-driven — single zero is sufficient)"
                )
                self._breaker_zero_count[breaker_id] = 0
                return True  # ACCEPT — device genuinely off

            # ── Time-based decay ──
            # If the last zero was too long ago, reset the counter.
            # This prevents slow accumulation across unrelated events.
            now = time.time()
            last_zero_time = self._breaker_zero_last_time.get(breaker_id, 0)
            if last_zero_time > 0 and (now - last_zero_time) > self._ZERO_DECAY_SECONDS:
                _LOGGER.debug(
                    f"[v{self.version}] {source}: Zero counter for breaker "
                    f"{breaker_id} decayed ({now - last_zero_time:.1f}s since last zero)"
                )
                self._breaker_zero_count[breaker_id] = 0

            # Every field that arrived is zero — count toward confirmation
            count = self._breaker_zero_count.get(breaker_id, 0) + 1
            self._breaker_zero_count[breaker_id] = count
            self._breaker_zero_last_time[breaker_id] = now
            if count < self._ZERO_CONFIRM_THRESHOLD:
                _LOGGER.debug(
                    f"[v{self.version}] {source}: Holding breaker {breaker_id} "
                    f"at {old_power}W/{old_current}A "
                    f"(zero {count}/{self._ZERO_CONFIRM_THRESHOLD})"
                )
                return False  # REJECT — hold old values
            else:
                _LOGGER.debug(
                    f"[v{self.version}] {source}: Accepting zero for breaker "
                    f"{breaker_id} after {self._ZERO_CONFIRM_THRESHOLD} consecutive updates"
                )
                self._breaker_zero_count[breaker_id] = 0
                return True  # ACCEPT — genuinely off

        # Shouldn't reach here, but accept if we do
        return True

    def _apply_breaker_update(
        self,
        breaker_id: str,
        existing: dict,
        raw: dict,
        source: str = "?",
        three_phase: bool | None = None,
    ) -> bool:
        """Apply a breaker update from any source (REST, WS direct, WS embedded).
        
        Handles leg-swap mapping, partial update caching, unified zero-transition
        protection, and field updates. Mutates `existing` in place.
        
        Args:
            breaker_id: The breaker ID (for zero-transition tracking).
            existing: The current breaker dict (will be mutated).
            raw: The new data dict (from REST API response or WS payload).
            source: Label for logging ("REST", "WS", "WS-bulk").
            three_phase: Whether the panel uses three-phase voltage calculation.
                         Defaults to self._three_phase if not specified.
            
        Returns:
            True if power was updated (for totalPower recalculation).
        """
        if three_phase is None:
            three_phase = self._three_phase

        def _field(key, cached):
            """Extract float from raw if present and non-None, else return cached."""
            if key in raw and raw[key] is not None:
                return float(raw[key])
            return cached

        # Cached values for partial update handling
        # Coerce None → 0 so arithmetic below never fails; initial parse_panels
        # may store None when the API omits power/current fields.
        cached_p1 = existing.get("power1") or 0
        cached_p2 = existing.get("power2") or 0
        leg = existing.get("leg", 1)
        
        # --- Power fields with leg swap ---
        if leg == 1:
            p1 = _field("power", cached_p1)
            p2 = _field("power2", cached_p2)
        else:
            # Leg 2: power -> power2, power2 -> power1 (swapped)
            p2 = _field("power", cached_p2)
            p1 = _field("power2", cached_p1)
        
        # --- Current fields with leg swap ---
        cached_c1 = existing.get("current1") or 0
        cached_c2 = existing.get("current2") or 0
        if leg == 1:
            c1 = _field("rmsCurrent", cached_c1)
            c2 = _field("rmsCurrent2", cached_c2)
        else:
            c2 = _field("rmsCurrent", cached_c2)
            c1 = _field("rmsCurrent2", cached_c1)
        
        # --- Detect which fields arrived ---
        has_power_field = "power" in raw or "power2" in raw
        has_current_field = "rmsCurrent" in raw or "rmsCurrent2" in raw
        has_voltage_field = "rmsVoltage" in raw or "rmsVoltage2" in raw
        has_frequency_field = "lineFrequency" in raw or "lineFrequency2" in raw
        has_any_electrical = has_power_field or has_current_field
        
        # --- Candidate values ---
        cand_power = (p1 + p2) if has_power_field else (existing.get("power") or 0)
        poles = existing.get("poles", 1)
        cand_current = ((c1 + c2) / 2 if poles == 2 else c1 + c2) if has_current_field else (existing.get("current") or 0)
        
        # --- Unified zero-transition protection ---
        if has_any_electrical:
            accept_update = self._check_zero_transition(
                breaker_id, cand_power, cand_current,
                existing.get("power") or 0, existing.get("current") or 0,
                source=source,
                power_from_msg=has_power_field,
                current_from_msg=has_current_field,
                panel_id=existing.get("panel_id"),
            )
        else:
            accept_update = True
        
        power_changed = False
        if accept_update:
            if has_power_field:
                existing["power"] = cand_power
                existing["power1"] = p1
                existing["power2"] = p2
                power_changed = True
            if has_current_field:
                existing["current"] = cand_current
                existing["current1"] = c1
                existing["current2"] = c2
            
            # Voltage (same leg swap)
            if has_voltage_field:
                cached_v1 = existing.get("voltage1", 0)
                cached_v2 = existing.get("voltage2", 0)
                if leg == 1:
                    v1 = _field("rmsVoltage", cached_v1)
                    v2 = _field("rmsVoltage2", cached_v2)
                else:
                    v2 = _field("rmsVoltage", cached_v2)
                    v1 = _field("rmsVoltage2", cached_v1)
                existing["voltage1"] = v1
                existing["voltage2"] = v2
                existing["voltage"] = self._combine_leg_voltage(
                    v1, v2, three_phase=three_phase and poles != 1, average=False
                )
            
            # Frequency (same leg swap)
            if has_frequency_field:
                cached_f1 = existing.get("frequency1", 0)
                cached_f2 = existing.get("frequency2", 0)
                if leg == 1:
                    f1 = _field("lineFrequency", cached_f1)
                    f2 = _field("lineFrequency2", cached_f2)
                else:
                    f2 = _field("lineFrequency", cached_f2)
                    f1 = _field("lineFrequency2", cached_f1)
                existing["frequency1"] = f1
                existing["frequency2"] = f2
                if poles == 2:
                    existing["frequency"] = (f1 + f2) / 2
                else:
                    existing["frequency"] = f1
        else:
            # REJECTED — revert cached power values
            if has_power_field:
                existing["power1"] = cached_p1
                existing["power2"] = cached_p2
        
        # Always update non-electrical state fields
        if raw.get("currentState"):
            existing["state"] = raw["currentState"]
        if raw.get("connected") is not None:
            existing["connected"] = raw["connected"]
        if raw.get("remoteState") is not None:
            existing["remoteState"] = raw["remoteState"]
            if existing["remoteState"] == "":
                existing["remoteState"] = "RemoteON"

        diagnostic_fields = {
            "currentState2": "state2",
            "currentStatePrev": "previous_state",
            "currentStatePrev2": "previous_state2",
            "chgReason": "change_reason",
            "meterChipOk": "meter_chip_ok",
            "locked": "locked",
            "critical": "critical",
            "critical2": "critical2",
        }
        for raw_key, cached_key in diagnostic_fields.items():
            if raw_key in raw:
                existing[cached_key] = raw[raw_key]
        if "branchType" in raw:
            existing["branch_type"] = raw["branchType"] or ""
        
        # blinkLED state (set via REST, may also arrive via WS)
        if "blinkLED" in raw:
            existing["blinkLED"] = raw["blinkLED"]

        # Diagnostic/alarm fields (arrive via WS status-only messages)
        if "operationalState" in raw:
            existing["operationalState"] = raw["operationalState"]
        if "operationalState2" in raw:
            existing["operationalState2"] = raw["operationalState2"]
        if "overCurrent" in raw:
            existing["overCurrent"] = raw["overCurrent"]
        if "overVoltage" in raw:
            existing["overVoltage"] = raw["overVoltage"]
        if "underVoltage" in raw:
            existing["underVoltage"] = raw["underVoltage"]
        if "bleRSSI" in raw and raw["bleRSSI"] is not None:
            try:
                val = float(raw["bleRSSI"])
                # 0 dBm is not a real BLE signal — 2-pole breakers report 0
                if val < 0:
                    existing["bleRSSI"] = val
            except (ValueError, TypeError):
                pass

        # Device metadata (same raw keys parse_panels() reads at setup). Only
        # overwrite when the payload carries a value, so partial WS payloads
        # keep the last known metadata.
        metadata_fields = {
            "firmwareVersionMeter": "firmware",
            "hwVersion": "hardware",
            "currentRating": "rating",
            "model": "model",
            "serialNumber": "serialNumber",
            "canRemoteOn": "canRemoteOn",
        }
        for raw_key, cached_key in metadata_fields.items():
            if raw.get(raw_key) is not None:
                existing[cached_key] = raw[raw_key]
        if "currentRating" in raw or "model" in raw:
            existing["rating"] = _breaker_rating(existing.get("model"), existing.get("rating"))
        if "firmwareVersionMeter" in raw or any(key in raw for key in BREAKER_FIRMWARE_FIELDS):
            _apply_breaker_firmware(existing, raw)

        # Capture energy counters (hardware-measured, not yet exposed as sensors)
        if "energyConsumption" in raw or "energyConsumption2" in raw:
            cached_ec1 = existing.get("consumption1", 0)
            cached_ec2 = existing.get("consumption2", 0)
            if "energyConsumption" in raw:
                existing["consumption1"] = float(raw["energyConsumption"]) if raw["energyConsumption"] is not None else cached_ec1
            if "energyConsumption2" in raw:
                existing["consumption2"] = float(raw["energyConsumption2"]) if raw["energyConsumption2"] is not None else cached_ec2
            existing["consumption"] = existing["consumption1"] + existing["consumption2"]

            if existing.get("panel_id") in self._ldata_panel_ids:
                self._apply_ldata_energy(existing, raw, source)

            # NOTE: Do NOT use energyConsumption > 0 to promote a panel to
            # hw-counter mode.  In firmware 2.1.0, energyConsumption is a
            # PERIOD counter that resets with every bandwidth toggle (1→0→1).
            # Non-zero values are expected every poll cycle and do not indicate
            # that a lifetime hardware counter is available.
            # _panel_has_hw_counters is set once at startup in parse_panels()
            # and is never promoted to True afterwards. It can be demoted to
            # False: see _note_hw_counter_reading().
            self._note_hw_counter_reading(breaker_id, existing, "consumption")

        if ("power" in raw or "power2" in raw) and existing.get("panel_id") in self._ldata_panel_ids:
            self._track_ldata_leg_power(existing, raw)

        if "energyImport" in raw or "energyImport2" in raw:
            cached_ei1 = existing.get("import1", 0)
            cached_ei2 = existing.get("import2", 0)
            if "energyImport" in raw:
                existing["import1"] = float(raw["energyImport"]) if raw["energyImport"] is not None else cached_ei1
            if "energyImport2" in raw:
                existing["import2"] = float(raw["energyImport2"]) if raw["energyImport2"] is not None else cached_ei2
            existing["import"] = existing["import1"] + existing["import2"]
            self._note_hw_counter_reading(breaker_id, existing, "import")

        return power_changed

    def _apply_ldata_energy(
        self,
        breaker: dict,
        raw: dict,
        source: str,
        received: float | None = None,
        connected: bool | None = None,
    ) -> bool:
        """Book an LDATA breaker's energyConsumption values in the energy ledger.

        On LDATA panels these are the kWh used in the hour that just ended
        (WebSocket burst at the start of the hour, REST listing), or
        occasionally the lifetime counter; the ledger tells them apart. While
        the panel is offline (``connected``; by default the cached panel
        state, see _ldata_panel_connected) only lifetime counters are
        applied: the listing then shows the last delta again. Returns True if
        the ledger changed.
        """
        if self._energy_tracking_option() == ENERGY_TRACKING_COUNTER:
            return False
        values = {}
        if "energyConsumption" in raw:
            values["1"] = raw["energyConsumption"]
        if "energyConsumption2" in raw:
            values["2"] = raw["energyConsumption2"]
        if not values:
            return False
        # Bound the value by the payload's own currentRating when it carries
        # one: the listing recovery path books from a raw listing entry without
        # refreshing the cached breaker metadata first.
        rating = raw.get("currentRating")
        if rating is None:
            rating = breaker.get("rating")
        if connected is None:
            connected = self._ldata_panel_connected(breaker.get("panel_id"), received)
        key = breaker.get("stable_id") or breaker["id"]
        received = time.time() if received is None else received
        if connected:
            self._detect_hourly_deltas(breaker.get("panel_id"), key, values, source, received)
        return self.energy_ledger.apply(
            key,
            rating,
            values,
            received,
            source,
            name=breaker.get("name"),
            connected=connected,
            hour_wh=lambda hour: self._ldata_leg_hour_wh(key, hour, received),
        )

    def _energy_tracking_option(self) -> str:
        """Return the energy tracking mode option (auto unless set to hourly or counter)."""
        options = getattr(self.entry, "options", None) or {}
        try:
            mode = options.get(ENERGY_TRACKING_MODE, ENERGY_TRACKING_AUTO)
        except AttributeError:
            return ENERGY_TRACKING_AUTO
        return mode if mode in ENERGY_TRACKING_OPTIONS else ENERGY_TRACKING_AUTO

    def _detect_hourly_deltas(self, panel_id, key: str, values: dict, source: str, received: float) -> None:
        """Feed a panel's energy values to the delta detector (auto mode, undecided panels only).

        The panel switches to the ledger once its values have behaved like
        hourly deltas (see HourlyDeltaDetector). Values of a panel that is
        offline or just back online are not used: the hub then uploads
        older values.
        """
        if (
            not panel_id
            or self._energy_tracking_option() != ENERGY_TRACKING_AUTO
            or self.energy_ledger.panel_mode(panel_id) is not None
        ):
            return
        if self._delta_detector.observe(panel_id, key, values, source, received):
            self._switch_panel_to_hourly(
                panel_id,
                f"its energyConsumption values dropped repeatedly in {DELTA_EVIDENCE_HOURS} different "
                f"hours, which a lifetime counter never does",
            )

    def _switch_panel_to_hourly(self, panel_id: str, reason: str) -> None:
        """Move an LDATA panel's consumption energy to the hourly ledger, persistently.

        The sensors follow the ledger from their next update on, continuing
        from their current state (see the sensors' _update_hourly).
        Hardware-counter mode is off for the panel, as when it is parsed in
        hourly mode.
        """
        if not self.energy_ledger.set_panel_mode(panel_id, ENERGY_TRACKING_HOURLY):
            return
        self._panel_has_hw_counters[panel_id] = False
        _LOGGER.info(
            f"[v{self.version}] LDATA panel {panel_id}: {reason} — consumption energy now "
            f"comes from the hourly-delta ledger (Energy tracking mode: auto)"
        )

    def _adopt_premode_ledger(self, panel_id: str, breakers: dict) -> None:
        """Keep a panel on the ledger if a version before panel modes already tracked it there."""
        if (
            self._energy_tracking_option() != ENERGY_TRACKING_AUTO
            or self.energy_ledger.panel_mode(panel_id) is not None
        ):
            return
        if any(
            self.energy_ledger.booked_before_modes(b.get("stable_id") or b_id)
            for b_id, b in breakers.items()
            if b.get("panel_id") == panel_id
        ):
            self._switch_panel_to_hourly(panel_id, "its breakers are in the stored energy ledger")

    def energy_tracking_modes(self) -> dict[str, str]:
        """Return the energy tracking mode in use per LDATA panel (for diagnostics)."""
        return {
            panel_id: ENERGY_TRACKING_HOURLY if self.panel_uses_hourly_energy(panel_id) else ENERGY_TRACKING_COUNTER
            for panel_id in sorted(self._ldata_panel_ids)
        }

    def _ldata_panel_connected(self, panel_id: str | None, now: float | None = None) -> bool:
        """Return whether hourly deltas of a panel can be booked (True if unknown).

        False while the cached panel state is offline, and until
        PANEL_RECONNECT_SETTLE_SECS after the panel is first seen connected
        again: a few minutes after a hub outage the hub uploads the hourly
        values it missed, as several energyConsumption messages per breaker
        that do not say which hour they cover. Meanwhile no hourly delta is
        booked from the panel (lifetime counters still are), and the energy
        of the outage is left to the next lifetime counter. The state is
        tracked on every booking and on every coordinator push
        (observe_ldata_panels), so the change is seen within one push
        interval.
        """
        connected = None
        for panel in (self.status_data or {}).get("panels") or []:
            if panel.get("id") == panel_id:
                connected = bool(panel.get("connected", True))
                break
        if connected is None:
            return True
        now = time.time() if now is None else now
        was = self._ldata_panel_seen_connected.get(panel_id)
        self._ldata_panel_seen_connected[panel_id] = connected
        if not connected:
            self._ldata_panel_online_since.pop(panel_id, None)
            return False
        if was is False:
            self._ldata_panel_online_since[panel_id] = now
            _LOGGER.debug(
                f"[v{self.version}] LDATA panel {panel_id} is back online — not booking "
                f"its hourly deltas for {PANEL_RECONNECT_SETTLE_SECS} s (the hub uploads "
                f"the hours it missed without saying which)"
            )
        since = self._ldata_panel_online_since.get(panel_id)
        if since is None:
            return True
        if now - since < PANEL_RECONNECT_SETTLE_SECS:
            return False
        self._ldata_panel_online_since.pop(panel_id, None)
        return True

    def _track_ldata_leg_power(self, breaker: dict, raw: dict, now: float | None = None) -> None:
        """Integrate an LDATA breaker's per-leg power (raw power/power2) into Wh per hour."""
        now = time.time() if now is None else now
        tracker = self._ldata_leg_energy.setdefault(
            breaker.get("stable_id") or breaker["id"], {"t": None, "p": {}, "hours": {}, "since": now}
        )
        self._advance_leg_energy(tracker, now)
        for leg, field in (("1", "power"), ("2", "power2")):
            try:
                if raw.get(field) is not None:
                    tracker["p"][leg] = abs(float(raw[field]))
            except (TypeError, ValueError):
                pass

    @staticmethod
    def _advance_leg_energy(tracker: dict, now: float) -> None:
        start = tracker["t"]
        tracker["t"] = now if start is None else max(start, now)
        if start is None or now <= start:
            return
        while start < now:
            end = min(hour_start(start) + HOUR_SECS, now)
            hour = tracker["hours"].setdefault(hour_start(start), {})
            for leg, watts in tracker["p"].items():
                hour[leg] = hour.get(leg, 0.0) + watts * (end - start) / HOUR_SECS
            start = end
        for old in [h for h in tracker["hours"] if h < hour_start(now) - LDATA_HISTORY_LOOKBACK_SECS]:
            del tracker["hours"][old]

    def _ldata_leg_shares(self, key: str, hour: int, now: float) -> dict[str, float] | None:
        """Return each leg's power x time (Wh) in ``hour``, or None if not tracked."""
        tracker = self._ldata_leg_energy.get(key)
        if tracker is None:
            return None
        self._advance_leg_energy(tracker, now)
        return tracker["hours"].get(hour)

    def _ldata_leg_hour_wh(self, key: str, hour: int, now: float) -> dict[str, float] | None:
        """Return each leg's power x time (Wh) in ``hour`` up to ``now``, or None unless tracked over all of it.

        Splits an hour claimed by a lifetime counter at the counter (see
        LDATAEnergyLedger._claimed_rest), so a partly tracked hour (the
        tracker starts at the first power reading after startup) is not
        used: its share before the counter would be too small.
        """
        tracker = self._ldata_leg_energy.get(key)
        if tracker is None or tracker.get("since", hour + 1) > hour:
            return None
        self._advance_leg_energy(tracker, now)
        return tracker["hours"].get(hour)

    def observe_ldata_panels(self, now: float | None = None) -> None:
        """Track the connected state of every LDATA panel (see _ldata_panel_connected)."""
        for panel_id in self._ldata_panel_ids:
            self._ldata_panel_connected(panel_id, now)

    def _apply_ct_update(self, existing: dict, raw: dict) -> None:
        """Apply a CT update from any source (REST, WS direct, WS embedded).
        
        Handles partial update caching for all CT fields.
        Mutates `existing` in place.
        """
        # Power
        if "activePower" in raw or "activePower2" in raw:
            cached_p1, cached_p2 = existing.get("power1", 0), existing.get("power2", 0)
            if "activePower" in raw:
                existing["power1"] = float(raw["activePower"]) if raw["activePower"] is not None else cached_p1
            if "activePower2" in raw:
                existing["power2"] = float(raw["activePower2"]) if raw["activePower2"] is not None else cached_p2
            existing["power"] = existing["power1"] + existing["power2"]
        
        # Energy consumption
        if "energyConsumption" in raw or "energyConsumption2" in raw:
            cached_c1, cached_c2 = existing.get("consumption1", 0), existing.get("consumption2", 0)
            if "energyConsumption" in raw:
                existing["consumption1"] = float(raw["energyConsumption"]) if raw["energyConsumption"] is not None else cached_c1
            if "energyConsumption2" in raw:
                existing["consumption2"] = float(raw["energyConsumption2"]) if raw["energyConsumption2"] is not None else cached_c2
            existing["consumption"] = existing["consumption1"] + existing["consumption2"]
        
        # Energy import
        if "energyImport" in raw or "energyImport2" in raw:
            cached_i1, cached_i2 = existing.get("import1", 0), existing.get("import2", 0)
            if "energyImport" in raw:
                existing["import1"] = float(raw["energyImport"]) if raw["energyImport"] is not None else cached_i1
            if "energyImport2" in raw:
                existing["import2"] = float(raw["energyImport2"]) if raw["energyImport2"] is not None else cached_i2
            existing["import"] = existing["import1"] + existing["import2"]
        
        # Current
        if "rmsCurrent" in raw or "rmsCurrent2" in raw:
            cached_cur1, cached_cur2 = existing.get("current1", 0), existing.get("current2", 0)
            if "rmsCurrent" in raw:
                existing["current1"] = float(raw["rmsCurrent"]) if raw["rmsCurrent"] is not None else cached_cur1
            if "rmsCurrent2" in raw:
                if raw["rmsCurrent2"] is not None:
                    existing["current2"] = float(raw["rmsCurrent2"])
                    existing["dual_leg"] = True
                else:
                    existing["current2"] = cached_cur2
            # dual_leg is established once in parse_panels from the full REST
            # payload; only average across both legs if this CT actually has one.
            if existing.get("dual_leg"):
                existing["current"] = (existing["current1"] + existing["current2"]) / 2
            else:
                existing["current"] = existing["current1"]

    def _recalc_total_power(self, status_data: dict, panel_id: str) -> None:
        """Recalculate totalPower for a single panel from its breaker values."""
        breakers = status_data.get("breakers", {})
        total = 0.0
        for b_data in breakers.values():
            if b_data.get("panel_id") == panel_id:
                try:
                    p = load_watts(b_data)
                    if p is not None:
                        total += float(p)
                except (ValueError, TypeError):
                    pass
        status_data[panel_id + "totalPower"] = total

    def status(self, toggle_bandwidth: bool = True):
        """Get the breakers from the API.

        toggle_bandwidth: run each connected panel's bandwidth toggle before
        reading it, so it pushes fresh values (setup). A refresh while the
        WebSocket is down passes False: it only needs the current values,
        and the toggle knocks a panel off the cloud for 10-20 s on firmware
        2.1.

        Takes _rest_poll_lock, like the REST polls, so its requests and
        toggles can't land inside a poll's bandwidth toggle, and runs within
        STATUS_TIME_BUDGET once it has the lock (see _DeadlineSession), so it
        always ends before the coordinator's STATUS_TIMEOUT.
        """
        if not self._rest_poll_lock.acquire(timeout=STATUS_LOCK_WAIT):
            raise LDATAConnectionError("A REST poll is still running; status refresh skipped")
        try:
            deadline = (
                self.session.deadline(STATUS_TIME_BUDGET)
                if isinstance(self.session, _DeadlineSession)
                else contextlib.nullcontext()
            )
            with deadline:
                return self._status(toggle_bandwidth)
        finally:
            self._rest_poll_lock.release()

    def _status(self, toggle_bandwidth: bool):
        """Inner implementation of status(), called under _rest_poll_lock."""
        try:
            # First, try to validate our existing token
            if not self.refresh_auth():
                # If no token, or it's invalid, we MUST fail.
                _LOGGER.debug(f"[v{self.version}] Token validation failed. Forcing re-auth.")
                raise LDATAAuthError(f"[v{self.version}] Token validation failed. Please re-authenticate.")

        except LDATAAuthError as ex:
            # The stored token is dead — either missing, or confirmed invalid
            # after refresh_auth()'s own 3 retries (which clears it and raises
            # rather than returning False, unlike the no-token case). Fall
            # back to a fresh username/password login before giving up:
            # without this, ANY token expiry forces a UI reauth even though
            # the stored credentials are still perfectly valid. Previously
            # only the one-time 1.x->2.x migration in __init__.py had this
            # fallback — ongoing token expiry during normal operation never
            # did (confirmed regression report: worked in 2.0.5, broke once
            # this three-strike retry path started raising instead of
            # returning False).
            _LOGGER.warning(
                f"[v{self.version}] Stored token invalid ({ex}); retrying with stored credentials."
            )
            try:
                if not self.auth_with_credentials():
                    raise LDATAAuthError(
                        f"[v{self.version}] Credential login failed after token expiry."
                    )
            except (LDATAAuthError, TwoFactorRequired) as cred_ex:
                # Credentials themselves are no good, or the account now
                # requires 2FA — neither is resolvable from this background
                # path, so this is a genuine case for the UI reauth flow.
                _LOGGER.warning(
                    f"[v{self.version}] Credential fallback failed in status(): {cred_ex}"
                )
                raise LDATAAuthError(
                    f"[v{self.version}] Token expired and credential fallback failed: {cred_ex}"
                ) from cred_ex
            # LDATAConnectionError from the fallback attempt (network/server
            # error, not a credential rejection) is deliberately NOT caught
            # here — it propagates as-is so the coordinator treats it as a
            # retryable failure (UpdateFailed) rather than forcing a reauth.
            _LOGGER.info(
                f"[v{self.version}] Recovered from expired token using stored credentials."
            )
        except requests.exceptions.RequestException as ex:
             # This is a network/DNS error, raise it for UpdateFailed
            
            # Extract response details if the exception wraps a response
            if getattr(ex, "response", None) is not None:
                msg = _response_summary(ex.response)
            else:
                msg = _safe_error(ex)

            _LOGGER.warning(f"[v{self.version}] Network error in status(): {msg}")
            raise
        except Exception as ex:
            _LOGGER.error(f"[v{self.version}] Unknown error during auth: {_safe_error(ex)}")
            # Wrap unknown error
            raise Exception(f"Unknown error during auth: {_safe_error(ex)}") from ex

        if self.auth_token is None or self.auth_token == "":
            _LOGGER.error(f"[v{self.version}] Still no auth token after all attempts.")
            raise Exception("Authentication failed, no auth token.")
        
        # We now have a valid auth_token (either from refresh or new login)
        
        # Make sure we have a residential Account
        if self.account_id is None or self.account_id == "":
            _LOGGER.debug(f"[v{self.version}] Get Account ID!")
            if not self.get_residential_account():
                 _LOGGER.error(f"[v{self.version}] Could not get Account ID.")
                 raise Exception("Could not get LDATA Account ID.")
        
        # Lookup the residential id from the account.
        if self.residence_id_list is None or len(self.residence_id_list) == 0:
            configured_residence_id = self.entry.data.get(CONF_RESIDENCE_ID) if self.entry else None
            # INFO, not debug — a user reported getting panels from every
            # residence on the account instead of just the one their entry
            # is scoped to, and this is the single most important line for
            # diagnosing whether that's because configured_residence_id
            # isn't resolving (falls through to the "every residence"
            # fallback below) as opposed to a bug further downstream. Says
            # whether a residence is configured, not which one.
            _LOGGER.info(
                f"[v{self.version}] Residence scope resolution: entry_present="
                f"{self.entry is not None}, configured residence: "
                f"{'yes' if configured_residence_id else 'no (every residence on the account)'}"
            )
            if configured_residence_id:
                # This entry was set up via the residence picker (config
                # flow) and is scoped to exactly one residence — skip
                # discovering/using every residence the account can see.
                self.residence_id_list = [configured_residence_id]
                self._residence_discovery_incomplete = False
            else:
                # No residence_id configured — entry predates the residence
                # picker (or discovery found only one residence at setup
                # time), so fall back to the original behavior of using
                # every residence the account has access to.
                _LOGGER.debug(f"[v{self.version}] Get Residence ID!")
                # Each lookup that errors (as opposed to returning an empty
                # listing) may leave residences out of the list. Track that,
                # so status() and fetch_device_inventory() don't treat the
                # devices of a missing residence as no longer reported.
                discovery_failed = False
                if not self.get_residences() and self._residence_api_last_failed:
                    discovery_failed = True
                # User does not have multiple residences, lets try just the single residence
                if (
                    not self.residence_id_list
                    and not self.get_residence()
                    and self._residence_api_last_failed
                ):
                    discovery_failed = True
                if not self.get_residencePermissions() and self._residence_api_last_failed:
                    discovery_failed = True
                self._residence_discovery_incomplete = discovery_failed
                if discovery_failed:
                    _LOGGER.warning(
                        f"[v{self.version}] Residence discovery was incomplete; panel and "
                        "Decora data may be missing residences until the entry is reloaded."
                    )

        if self.residence_id_list:
            self.residence_id_list = [x for x in self.residence_id_list if x is not None]
            self.residence_id_list = list(set(self.residence_id_list))

        if self.residence_id_list is None or len(self.residence_id_list) == 0:
            _LOGGER.error(f"[v{self.version}] Could not get Residence ID.")
            raise Exception("Could not get LDATA Residence ID.")

        _LOGGER.info(f"[v{self.version}] Residences in this poll: {len(self.residence_id_list)}")
        
        self._incomplete_fetches = set()
        if self._residence_discovery_incomplete:
            # A residence may be missing from residence_id_list, so its
            # panels and Decora devices are absent without a fetch error.
            self._incomplete_fetches.update((self.FETCH_PANELS, self.FETCH_DECORA))

        # Get the breaker panels.
        panels_json = self.get_ldata_panels(toggle_bandwidth)
        whems_panels_json = self.get_iotWhemsPanels(toggle_bandwidth)
        if panels_json is None:
            panels_json = whems_panels_json
        elif whems_panels_json is not None:
            # De-dup by id — belt-and-suspenders alongside the LDATA-id skip
            # in _fetch_panels(). If some other (currently unknown) scenario
            # ever causes the same panel id to appear in both listings, we
            # want the LDATA-sourced entry to win rather than silently
            # processing the same panel twice with two different data
            # snapshots in one poll (panel-level sensors would flicker
            # between whichever entry gets processed last).
            existing_ids = {p["id"] for p in panels_json if p.get("id")}
            for panel in whems_panels_json:
                if panel.get("id") in existing_ids:
                    continue
                panels_json.append(panel)
        
        if panels_json is None:
            _LOGGER.warning(f"[v{self.version}] No panels found or API returned no panel data.")

        # Published only once complete, below: the WebSocket and the poll
        # merges replace status_data with updated copies, and a copy taken
        # before the Decora devices were added would lose them for good.
        result = self.parse_panels(panels_json, publish=False)

        # Fetch Decora Smart Wi-Fi devices (iotSwitches), if enabled — most
        # LDATA accounts have none, so this is opt-in rather than always-on.
        enable_decora = self.entry.options.get(
            ENABLE_DECORA, self.entry.data.get(ENABLE_DECORA, ENABLE_DECORA_DEFAULT)
        ) if self.entry else ENABLE_DECORA_DEFAULT

        if enable_decora:
            try:
                switches_json = self.get_iot_switches()
                result["decora_devices"] = self.parse_decora_devices(switches_json)

                # Fetch Wi-Fi Bridges (MLWSB) from iotBridges
                try:
                    bridges_json = self.get_iot_bridges()
                    bridge_devices = self.parse_bridge_devices(bridges_json)
                    result["decora_devices"].update(bridge_devices)
                except Exception as e:
                    _LOGGER.debug(f"[v{self.version}] Could not fetch bridges: {_safe_error(e)}")
                    self._incomplete_fetches.add(self.FETCH_DECORA)

                decora_count = len(result["decora_devices"])
                if decora_count > 0:
                    _LOGGER.debug(f"[v{self.version}] Found {decora_count} Decora Smart Wi-Fi devices.")
                    # Fetch rooms and attach room names to devices
                    try:
                        rooms = self.get_residential_rooms()
                        result["rooms"] = rooms
                        for dev in result["decora_devices"].values():
                            room_id = dev.get("residentialRoomId")
                            if room_id and room_id in rooms:
                                dev["roomName"] = rooms[room_id]
                    except Exception as e:
                        _LOGGER.debug(f"[v{self.version}] Could not enrich devices with room names: {_safe_error(e)}")
                        result["rooms"] = {}
            except LDATAAuthError:
                raise
            except Exception as e:
                _LOGGER.warning(f"[v{self.version}] Failed to fetch Decora devices: {_safe_error(e)}")
                self._incomplete_fetches.add(self.FETCH_DECORA)
                result["decora_devices"] = {}
                result["rooms"] = {}
        else:
            result["decora_devices"] = {}
            result["rooms"] = {}

        # Before publishing, so the update entity doesn't offer a recalled
        # image until the first panel status poll.
        self._add_firmware_recall(result["panels"])

        result[self.INCOMPLETE_FETCHES] = sorted(self._incomplete_fetches)
        self.status_data = result
        return result

    @staticmethod
    def _breaker_leg_frequencies(breaker: dict) -> tuple[float, float]:
        """Return a raw breaker's (leg 1, leg 2) line frequency, 0.0 when absent.

        Breakers on leg 2 report the panel's leg 2 frequency in lineFrequency,
        so the pair is swapped for them (same mapping parse_panels() applies
        to breaker frequency1/frequency2).
        """
        def _freq(key):
            try:
                return float(breaker.get(key) or 0.0)
            except (TypeError, ValueError):
                return 0.0

        f, f2 = _freq("lineFrequency"), _freq("lineFrequency2")
        if breaker.get("position") in _LEG1_POSITIONS:
            return f, f2
        return f2, f

    def _extract_panel_fields(
        self, panel: dict, panel_type: str, breaker_frequencies=()
    ) -> dict:
        """Extract the refreshable panel-level fields from a panel listing entry.

        Shared by parse_panels() (setup) and refresh_panel_status() (poll) so
        both read the listing the same way. A field is only returned when its
        source key is present and not None (LDATA rssi: whenever the key is
        present), so callers can tell "missing" from a real value (including
        0.0). ``breaker_frequencies`` is an iterable of
        (leg 1, leg 2) breaker frequencies used when the panel itself reports
        no frequencyA (LDATA panels).
        """
        fields: dict[str, typing.Any] = {}

        installed, available = _panel_firmware_versions(panel)
        if panel.get("version") or panel.get("packageVer"):
            fields["installed_firmware"] = installed
            fields["firmware"] = installed
        if panel.get("downloaded") is not None or panel.get("updateAvailability") is not None:
            # None here is a real value: no update available.
            fields["available_firmware"] = available
        for key, field in _PANEL_OTA_FIELDS:
            if panel.get(key) is not None:
                fields[field] = panel[key]

        for key in ("overVoltage", "underVoltage", "overVoltageThreshold", "underVoltageThreshold"):
            if panel.get(key) is not None:
                fields[key] = panel[key]

        # LDATA rssi is the exception to the "None means missing" rule: an
        # LDATA hub on Ethernet reports rssi: null, so a present null is stored
        # as None and only an absent key keeps the cached value. WHEMS panels
        # get rssi over the WebSocket, so a null in their listing is treated
        # as missing.
        rssi = self._none_or_float(panel, "rssi")
        if rssi is not None or (panel_type == "LDATA" and "rssi" in panel):
            fields["rssi"] = rssi

        v1 = self._none_or_float(panel, "rmsVoltage")
        v2 = self._none_or_float(panel, "rmsVoltage2")
        if v1 is not None:
            fields["voltage1"] = v1
        if v2 is not None:
            fields["voltage2"] = v2
        if v1 is not None and v2 is not None:
            fields["voltage"] = self._combine_leg_voltage(
                v1, v2, three_phase=self._three_phase, average=True
            )

        # A frequencyA of 0 (or below) means the panel reports no frequency
        # (LDATA panels), so fall back to the breakers' line frequency. The
        # fields are only returned when a frequency above 0 was found, so a
        # refresh never overwrites a breaker-derived frequency with 0.
        f1 = self._none_or_float(panel, "frequencyA") or 0.0
        f2 = self._none_or_float(panel, "frequencyB") or 0.0
        if f1 <= 0:
            f1 = f2 = 0
            for bf1, bf2 in breaker_frequencies:
                if bf1 > 0:
                    f1 = bf1
                if bf2 > 0:
                    f2 = bf2
                if f1 != 0 and f2 != 0:
                    break
        if f1 > 0 or f2 > 0:
            if f2 <= 0:
                f2 = f1
            fields["frequency1"] = f1
            fields["frequency2"] = f2
            fields["frequency"] = (float(f1) + float(f2)) / 2

        return fields

    def parse_panels(self, panels_json, publish: bool = True) -> object:
        """Parse the panel json data, and publish it as status_data unless told not to."""
        status_data: dict[str, typing.Any] = {}
        breakers: dict[str, typing.Any] = {}
        cts: dict[str, typing.Any] = {}
        panels: list[typing.Any] = []
        status_data["breakers"] = breakers
        status_data["cts"] = cts
        status_data["panels"] = panels
        if panels_json is None:
            return status_data
        
        # Safely get options, as self.entry might be None during config flow
        # Refresh the cached three-phase setting from options (may have changed)
        if self.entry:
            self._three_phase = self.entry.options.get(
                THREE_PHASE, self.entry.data.get(THREE_PHASE, THREE_PHASE_DEFAULT)
            )
        three_phase = self._three_phase

        for panel in panels_json:
            panel_data = {}
            # firmware mirrors installed_firmware (both device_info/sw_version
            # and the dedicated firmware-availability diagnostic read from the
            # same schema-aware source now — see _panel_firmware_versions).
            # updateVersion does not exist on WHEMS panels at all — confirmed
            # against a real WHEMS payload — so reading it directly here (the
            # old approach) silently returned "unknown" for every WHEMS
            # panel's installed firmware.
            raw_breakers = panel.get("residentialBreakers") or []
            fields = self._extract_panel_fields(
                panel,
                panel.get("ModuleType", "WHEMS"),
                (
                    self._breaker_leg_frequencies(breaker)
                    for breaker in raw_breakers
                ),
            )
            panel_data["installed_firmware"] = fields.get("installed_firmware", "unknown")
            panel_data["available_firmware"] = fields.get("available_firmware")
            panel_data["firmware"] = panel_data["installed_firmware"]
            for _key, field in _PANEL_OTA_FIELDS:
                if field in fields:
                    panel_data[field] = fields[field]
            panel_data["model"] = panel.get("model", "unknown")
            panel_data["id"] = panel.get("id")
            panel_data["name"] = panel.get("name") or "Unknown Panel"
            panel_data["serialNumber"] = panel.get("id")
            
            if not panel_data["id"]:
                _LOGGER.warning(f"[v{self.version}] Skipping a panel listed without an id")
                continue
            panel_data["panel_type"] = panel.get("ModuleType", "WHEMS")
            panel_data["connected"] = self._is_panel_connected(panel)
            if panel_data["panel_type"] == "LDATA":
                self._ldata_panel_ids.add(panel_data["id"])

            # Physical mounting orientation (0, or 180 with the main breaker at
            # the bottom) and total breaker slot count, as set in the My
            # Leviton app. Its code reads and writes both on LDATA
            # (ResidentialBreakerPanels) and WHEMS (IotWhems) panels alike.
            panel_data["orientation"] = panel.get("orientation", 0)
            panel_data["panel_size"] = panel.get("panelSize")

            # Panel-level diagnostic/alarm fields
            panel_data["overVoltage"] = panel.get("overVoltage", False)
            panel_data["underVoltage"] = panel.get("underVoltage", False)
            panel_data["overVoltageThreshold"] = fields.get("overVoltageThreshold")
            panel_data["underVoltageThreshold"] = fields.get("underVoltageThreshold")
            panel_data["rssi"] = fields.get("rssi")
            
            # Detect if this panel needs REST polling for breaker/CT data.
            # LWHEM firmware >= 2.0 no longer sends breaker data via WebSocket.
            # We use firmware version as an initial hint, then confirm via WS detection.
            fw_str = str(panel.get("updateVersion") or "0")
            try:
                fw_major = int(fw_str.split(".")[0])
            except (ValueError, IndexError):
                fw_major = 0
            if panel.get("ModuleType") == "WHEMS" and not panel.get("version"):
                # A WHEMS panel listed without its firmware (disconnected at
                # setup, see _fetch_panels) is treated as current firmware:
                # no REST polling, power×time energy. Guessing v1 instead
                # would toggle its bandwidth every poll once it connects. A
                # reload re-checks it.
                fw_major = 2
            
            # _panel_needs_rest_poll tracks CT panels only.
            # CT energy counters need a bandwidth toggle to refresh (hardware requirement).
            # Breaker energy (energyConsumption/energyImport) is tracked separately via
            # _panel_needs_breaker_poll and is always REST-polled — WebSocket does not
            # deliver these fields (confirmed by HAR traffic analysis).
            if panel["id"] not in self._panel_needs_rest_poll:
                self._panel_needs_rest_poll[panel["id"]] = False
            _LOGGER.info(
                f"[v{self.version}] Panel '{panel.get('name', panel['id'])}' "
                f"({panel_data['panel_type']}) firmware {fw_str} "
                f"— WebSocket for breaker data"
                + (", CT REST polling disabled (v2: energy counters unused, power via WS)" if fw_major >= 2 else ", CT REST polling enabled if CTs present")
            )
            # A missing (or null) leg voltage is unknown, not 0 V: a 0 V
            # reading would look like a dead leg.
            _panel_v1 = self._none_or_float(panel, "rmsVoltage")
            _panel_v2 = self._none_or_float(panel, "rmsVoltage2")
            if _panel_v1 is None or _panel_v2 is None:
                _LOGGER.warning(
                    f"[v{self.version}] Panel '{panel.get('name', panel['id'])}' response is "
                    f"missing rmsVoltage/rmsVoltage2 — reporting unknown voltage until "
                    f"the panel provides it."
                )
                panel_data["voltage"] = None
            else:
                panel_data["voltage"] = self._combine_leg_voltage(
                    _panel_v1, _panel_v2, three_phase=three_phase, average=True
                )
            panel_data["voltage1"] = _panel_v1
            panel_data["voltage2"] = _panel_v2
            panel_data["frequency1"] = fields.get("frequency1", 0)
            panel_data["frequency2"] = fields.get("frequency2", 0)
            panel_data["frequency"] = fields.get("frequency", 0.0)
            panels.append(panel_data)
            # Setup the CT list.
            if "CTs" in panel and panel["CTs"]: # Add check if CTs exist and is not None
                _LOGGER.debug(f"[v{self.version}] Panel {panel.get('name', panel['id'])}: Found {len(panel['CTs'])} CTs in API response")
                # CT REST polling (bandwidth toggle + GET /iotCts) is only needed on
                # v1 firmware where energyConsumption/energyImport are working lifetime
                # counters that require the toggle to refresh.
                # On v2+ firmware the energy counters are broken period counters, CT daily
                # sensors use power×time from WS instead, and the bandwidth toggle causes
                # a 10-20s cloud disconnect — so REST polling is disabled entirely for v2.
                if fw_major < 2:
                    self._panel_needs_rest_poll[panel["id"]] = True
                for ct in panel["CTs"]:
                    if ct.get("id") is None:
                        continue
                    if ct.get("usageType") != "NOT_USED":
                        # Create the CT data
                        ct_data = {}
                        # Entity names are built from this; a null must not
                        # stop the platforms from loading.
                        ct_data["name"] = ct.get("usageType") or f"CT {ct.get('channel', ct['id'])}"
                        ct_data["usage_type"] = ct.get("usageType")
                        ct_data["id"] = str(ct["id"])
                        ct_data["panel_id"] = panel["id"]
                        ct_data["channel"] = str(ct.get("channel"))
                        # Store individual power values for WebSocket partial update caching
                        ct_data["power1"] = self.none_to_zero(ct, "activePower")
                        ct_data["power2"] = self.none_to_zero(ct, "activePower2")
                        ct_data["power"] = ct_data["power1"] + ct_data["power2"]
                        # Store individual consumption values for WebSocket partial update caching
                        ct_data["consumption1"] = self.none_to_zero(ct, "energyConsumption")
                        ct_data["consumption2"] = self.none_to_zero(ct, "energyConsumption2")
                        ct_data["consumption"] = ct_data["consumption1"] + ct_data["consumption2"]
                        # Store individual import values for WebSocket partial update caching
                        ct_data["import1"] = self.none_to_zero(ct, "energyImport")
                        ct_data["import2"] = self.none_to_zero(ct, "energyImport2")
                        ct_data["import"] = ct_data["import1"] + ct_data["import2"]
                        _cur1_raw = self._none_or_float(ct, "rmsCurrent")
                        _cur2_raw = self._none_or_float(ct, "rmsCurrent2")
                        # Only average across two legs if this CT genuinely reports a
                        # second channel. A None second leg means single-leg hardware,
                        # not "0 load" — averaging against it would silently halve the
                        # real reading (unlike a two-pole breaker, where both legs
                        # always carry the same physical current).
                        ct_data["dual_leg"] = _cur2_raw is not None
                        if ct_data["dual_leg"]:
                            ct_data["current"] = ((_cur1_raw or 0.0) + _cur2_raw) / 2.0
                        else:
                            ct_data["current"] = _cur1_raw or 0.0
                        ct_data["current1"] = _cur1_raw or 0.0
                        ct_data["current2"] = _cur2_raw or 0.0
                        # Add the CT to the list.
                        cts[ct_data["id"]] = ct_data
                    else:
                        # Detect if the unconfigured port is physically empty.
                        # Empty ports report 0W / 0A. We only warn if we see actual electrical activity.
                        pwr = abs(self.none_to_zero(ct, "activePower")) + abs(self.none_to_zero(ct, "activePower2"))
                        cur = abs(self.none_to_zero(ct, "rmsCurrent")) + abs(self.none_to_zero(ct, "rmsCurrent2"))
                        
                        # Use a tiny noise floor (1W / 0.05A) to prevent ghost readings from triggering it
                        if pwr > 1.0 or cur > 0.05:
                            _LOGGER.warning(
                                f"[v{self.version}] Active CT clamp detected on panel '{panel.get('name', panel['id'])}' "
                                f"(Channel {ct.get('channel', '?')}) measuring {round(pwr, 1)}W / {round(cur, 2)}A, "
                                f"but no 'Usage Type' is configured in the Leviton app! "
                                f"This CT will be ignored until you assign it a type (like 'Grid' or 'Solar')."
                            )   
            else:
                _LOGGER.debug(f"[v{self.version}] Panel {panel.get('name', panel['id'])} ({panel.get('ModuleType', 'unknown')}): No CTs key or empty CTs (CTs key present: {'CTs' in panel}, value: {type(panel.get('CTs')).__name__})")
            totalPower = 0.0
            if "residentialBreakers" in panel and panel["residentialBreakers"]: # Add check
                dumb_breakers = []
                metered_breakers = []
                for breaker in panel["residentialBreakers"]:
                    if (
                        breaker.get("model") is not None
                        and breaker["model"] != "NONE-2"
                        and breaker["model"] != "NONE-1"
                    ):
                        if not breaker.get("id"):
                            # Nothing could key, subscribe to or name it.
                            continue
                        breaker_data = {}
                        breaker_data["panel_id"] = panel["id"]
                        breaker_data["rating"] = _breaker_rating(breaker.get("model"), breaker.get("currentRating"))
                        breaker_data["position"] = breaker.get("position")
                        # Entity names are built from the name and each
                        # entity's leg from the pole count, so a null in
                        # either (e.g. a breaker not yet set up in the
                        # Leviton app) stopped every platform from loading.
                        # Defaults as for the standard breakers below.
                        breaker_data["name"] = breaker.get("name") or (
                            f"Breaker {breaker_data['position']}"
                            if breaker_data["position"] is not None
                            else "Breaker"
                        )
                        breaker_data["state"] = breaker.get("currentState")
                        breaker_data["id"] = breaker["id"]
                        breaker_data["stable_id"] = self._stable_breaker_id(breaker["id"], panel["id"])
                        breaker_data["model"] = breaker["model"]
                        breaker_data["poles"] = breaker.get("poles") or 1
                        breaker_data["serialNumber"] = breaker.get("serialNumber")
                        breaker_data["hardware"] = breaker.get("hwVersion")
                        breaker_data["firmware"] = breaker.get("firmwareVersionMeter")
                        breaker_data["panel_type"] = panel_data["panel_type"]
                        _apply_breaker_firmware(breaker_data, breaker)
                        if breaker.get("canRemoteOn") is not None:
                            breaker_data["canRemoteOn"] = breaker["canRemoteOn"]
                        else:
                            breaker_data["canRemoteOn"] = False
                        if breaker.get("remoteState") is not None:
                            breaker_data["remoteState"] = breaker["remoteState"]
                            if breaker_data["remoteState"] == "":
                                breaker_data["remoteState"] = "RemoteON"
                        else:
                            breaker_data["remoteState"] = "RemoteON"
                        # Diagnostic/alarm fields
                        breaker_data["operationalState"] = breaker.get("operationalState", "Normal")
                        # The second pole of a 2-pole breaker reports its own health.
                        breaker_data["operationalState2"] = breaker.get("operationalState2")
                        breaker_data["overCurrent"] = breaker.get("overCurrent", False)
                        breaker_data["overVoltage"] = breaker.get("overVoltage", False)
                        breaker_data["underVoltage"] = breaker.get("underVoltage", False)
                        breaker_data["state2"] = breaker.get("currentState2")
                        breaker_data["previous_state"] = breaker.get("currentStatePrev")
                        breaker_data["previous_state2"] = breaker.get("currentStatePrev2")
                        breaker_data["change_reason"] = breaker.get("chgReason")
                        breaker_data["meter_chip_ok"] = breaker.get("meterChipOk")
                        breaker_data["locked"] = breaker.get("locked")
                        breaker_data["critical"] = breaker.get("critical")
                        breaker_data["critical2"] = breaker.get("critical2")
                        _ble_rssi = self._none_or_float(breaker, "bleRSSI")
                        # 0 dBm is not a real BLE signal — 2-pole breakers report 0
                        breaker_data["bleRSSI"] = _ble_rssi if _ble_rssi is not None and _ble_rssi < 0 else None
                        breaker_data["blinkLED"] = breaker.get("blinkLED", False)
                        _p1_raw = self._none_or_float(breaker, "power")
                        _p2_raw = self._none_or_float(breaker, "power2")
                        if _p1_raw is None and _p2_raw is None:
                            breaker_data["power"] = None
                        else:
                            breaker_data["power"] = (_p1_raw or 0.0) + (_p2_raw or 0.0)
                        # Voltage/frequency are read once here and reused below for
                        # both the combined total and the per-leg assignment.
                        _v1 = self.none_to_zero(breaker, "rmsVoltage")
                        _v2 = self.none_to_zero(breaker, "rmsVoltage2")
                        _f1 = self.none_to_zero(breaker, "lineFrequency")
                        _f2 = self.none_to_zero(breaker, "lineFrequency2")

                        breaker_data["voltage"] = self._combine_leg_voltage(
                            _v1, _v2, three_phase=three_phase and breaker_data["poles"] != 1, average=False
                        )

                        if breaker_data["poles"] == 2:
                            breaker_data["frequency"] = (_f1 + _f2) / 2.0
                            _c1_raw = self._none_or_float(breaker, "rmsCurrent")
                            _c2_raw = self._none_or_float(breaker, "rmsCurrent2")
                            if _c1_raw is None and _c2_raw is None:
                                breaker_data["current"] = None
                            else:
                                breaker_data["current"] = (
                                    (_c1_raw or 0.0) + (_c2_raw or 0.0)
                                ) / 2
                        else:
                            breaker_data["frequency"] = _f1
                            _c1_raw = self._none_or_float(breaker, "rmsCurrent")
                            _c2_raw = self._none_or_float(breaker, "rmsCurrent2")
                            if _c1_raw is None and _c2_raw is None:
                                breaker_data["current"] = None
                            else:
                                breaker_data["current"] = (_c1_raw or 0.0) + (_c2_raw or 0.0)
                        if breaker_data["position"] in _LEG1_POSITIONS:
                            breaker_data["leg"] = 1
                            breaker_data["power1"] = self._none_or_float(breaker, "power")
                            breaker_data["power2"] = self._none_or_float(breaker, "power2")
                            breaker_data["voltage1"] = _v1
                            breaker_data["voltage2"] = _v2
                            breaker_data["current1"] = self._none_or_float(
                                breaker, "rmsCurrent"
                            )
                            breaker_data["current2"] = self._none_or_float(
                                breaker, "rmsCurrent2"
                            )
                            breaker_data["frequency1"] = _f1
                            breaker_data["frequency2"] = _f2
                        else:
                            breaker_data["leg"] = 2
                            breaker_data["power1"] = self._none_or_float(breaker, "power2")
                            breaker_data["power2"] = self._none_or_float(breaker, "power")
                            breaker_data["voltage1"] = _v2
                            breaker_data["voltage2"] = _v1
                            breaker_data["current1"] = self._none_or_float(
                                breaker, "rmsCurrent2"
                            )
                            breaker_data["current2"] = self._none_or_float(
                                breaker, "rmsCurrent"
                            )
                            breaker_data["frequency1"] = _f2
                            breaker_data["frequency2"] = _f1
                        # Capture energy counters (if present on this breaker).
                        # These are hardware-measured cumulative values — more
                        # accurate than power×time integration. Stored for data
                        # capture/logging; not yet exposed as sensor entities.
                        breaker_data["consumption1"] = self.none_to_zero(breaker, "energyConsumption")
                        breaker_data["consumption2"] = self.none_to_zero(breaker, "energyConsumption2")
                        breaker_data["consumption"] = breaker_data["consumption1"] + breaker_data["consumption2"]
                        breaker_data["import1"] = self.none_to_zero(breaker, "energyImport")
                        breaker_data["import2"] = self.none_to_zero(breaker, "energyImport2")
                        breaker_data["import"] = breaker_data["import1"] + breaker_data["import2"]
                        # Circuit classification set by the user in the Leviton app.
                        # Known values include: 'Solar', 'Oven', 'Dryer', 'Microwave',
                        # 'Air Conditioner', 'Heating', 'Refrigerator', 'Dishwasher',
                        # 'Washing Machine', 'Lights', 'Outlets', 'Mixed Use', 'None'.
                        # 'Solar' is the authoritative indicator that this breaker is a
                        # generation source — used in sensor.py to gate import entities.
                        breaker_data["branch_type"] = breaker.get("branchType") or ""

                        # Warn when a v2+ breaker has electrical activity but no
                        # Circuit Type assigned in the Leviton app.  On v2+ firmware
                        # branchType is the authoritative source for solar detection;
                        # an unset type means solar breakers won't be classified
                        # correctly and energy direction will be wrong.
                        if fw_major >= 2 and not breaker_data["branch_type"]:
                            _b_pwr = abs(breaker_data.get("power") or 0)
                            if _b_pwr > 1.0:
                                _LOGGER.warning(
                                    f"[v{self.version}] Breaker '{breaker_data['name']}' on panel "
                                    f"'{panel.get('name', panel['id'])}' has no Circuit Type set "
                                    f"(currently drawing {round(_b_pwr, 1)}W). Solar detection "
                                    f"relies on 'Circuit Type' being configured in the Leviton app "
                                    f"— open the app, select this breaker, and assign its type "
                                    f"(e.g. 'Solar', 'Oven', 'Lights')."
                                )

                        if panel_data["panel_type"] == "LDATA":
                            self._apply_ldata_energy(
                                breaker_data, breaker, "REST", connected=panel_data["connected"]
                            )

                        # Add the breaker to the list.
                        breakers[breaker["id"]] = breaker_data
                        try:
                            breaker_power = load_watts(breaker_data)
                            if breaker_power is not None:
                                totalPower += float(breaker_power)
                        except (ValueError, TypeError):
                            totalPower += 0
                    elif breaker.get("lsbmaId") or breaker.get("lsbmaId2"):
                        # A standard breaker metered by Metering Accessories
                        # (model LSBMA). Leviton keeps it as a NONE-2 record
                        # that names its two accessories; the accessories are
                        # in this list as breakers of their own, and they are
                        # what is metered, so this record adds no entities. It
                        # is not unmonitored either, and it is what the panel
                        # card draws, as one breaker, in place of the
                        # accessories: it is the one that has the name, the
                        # position and the poles.
                        accessories = [
                            accessory
                            for accessory in (breaker.get("lsbmaId"), breaker.get("lsbmaId2"))
                            if accessory
                        ]
                        if accessories and breaker.get("id") and breaker.get("position") is not None:
                            metered_breakers.append(
                                {
                                    "id": breaker["id"],
                                    "name": breaker.get("name") or "Metered Breaker",
                                    "position": breaker["position"],
                                    "poles": breaker.get("poles") or 2,
                                    "accessories": accessories,
                                }
                            )
                        continue
                    else:
                        # Physically present but non-smart ("dumb") breaker —
                        # model NONE-1/NONE-2 with no monitoring/control data
                        # at all. Not turned into an HA entity, but captured
                        # so the panel card can render an accurate placeholder
                        # slot instead of a false gap.
                        dumb_breakers.append(
                            {
                                "id": breaker.get("id"),
                                "name": breaker.get("name") or "Unmonitored Breaker",
                                "position": breaker.get("position"),
                                "poles": breaker.get("poles") or 1,
                            }
                        )
                panel_data["dumb_breakers"] = dumb_breakers
                panel_data["metered_breakers"] = metered_breakers
            status_data[panel["id"] + "totalPower"] = totalPower
            
            # Detect hardware energy counters for this panel.
            #
            # Firmware 2.x changed energyConsumption from a lifetime counter to a
            # PERIOD counter that resets with every bandwidth toggle (1→0→1).
            # energyImport is similarly unreliable as a daily tracking source on v2
            # (short period readings, not lifetime totals for load breakers).
            #
            # For v2+ panels we always use power×time integration for daily energy.
            # For v1 panels we check whether any breaker already has a non-zero
            # energyConsumption at startup (pre-toggle null → 0 means no counters).
            if panel_data["panel_type"] == "LDATA":
                self._adopt_premode_ledger(panel["id"], breakers)
            if self.panel_uses_hourly_energy(panel["id"]):
                # energyConsumption is the kWh used in the last hour (now and
                # then the lifetime counter), so whether it is > 0 at startup
                # says nothing about hardware counters. Consumption energy
                # comes from energy_ledger; import uses power×time.
                has_hw = False
                _LOGGER.info(
                    f"[v{self.version}] Panel '{panel.get('name', panel['id'])}': "
                    f"LDATA panel — consumption energy from hourly breaker deltas"
                )
            elif fw_major >= 2:
                has_hw = False
                _LOGGER.info(
                    f"[v{self.version}] Panel '{panel.get('name', panel['id'])}' "
                    f"firmware {fw_str}: v2+ panel — energyConsumption is a period "
                    f"counter, using power×time integration for all daily energy sensors"
                )
            else:
                has_hw = False
                for b_id, b_data in breakers.items():
                    if b_data.get("panel_id") == panel["id"]:
                        if b_data.get("consumption", 0) > 0 or b_data.get("consumption1", 0) > 0:
                            has_hw = True
                            break
                if has_hw:
                    _LOGGER.info(
                        f"[v{self.version}] Panel '{panel.get('name', panel['id'])}': "
                        f"hardware energy counters detected — using for daily energy"
                    )
                else:
                    _LOGGER.info(
                        f"[v{self.version}] Panel '{panel.get('name', panel['id'])}': "
                        f"no hardware energy counters — using power×time fallback for daily energy"
                    )
            self._panel_has_hw_counters[panel["id"]] = has_hw

            # A fresh parse re-decides the mode, so restart the trust check
            # (see _note_hw_counter_reading) from these readings.
            self._hw_counter_evidence[panel["id"]] = 0
            self._hw_counter_evidence_at.pop(panel["id"], None)
            seeded_at = time.time()
            for b_id, b_data in breakers.items():
                if b_data.get("panel_id") == panel["id"]:
                    for key in ("consumption", "import"):
                        if b_data.get(key) is not None:
                            self._hw_counter_seen[(b_id, key)] = (float(b_data[key]), seeded_at)

            # Breaker REST polling (energyConsumption/energyImport via GET /residentialBreakers).
            # On v2+ panels these counters are not used for daily energy (period counters),
            # so skip the REST poll entirely — saves bandwidth-toggle disruptions.
            # On v1 panels, WebSocket does not deliver energyConsumption, so REST poll is needed.
            # LDATA panels: the hourly energy arrives over the WebSocket (missed
            # hours are read from the listing by fetch_ldata_energy), and the
            # breaker poll has no LDATA endpoint (see _refresh_breaker_data_locked).
            if fw_major >= 2 or self.panel_uses_hourly_energy(panel["id"]):
                self._panel_needs_breaker_poll[panel["id"]] = False
            else:
                panel_breaker_count = sum(
                    1 for b in breakers.values() if b.get("panel_id") == panel["id"]
                )
                self._panel_needs_breaker_poll[panel["id"]] = panel_breaker_count > 0
        
        # Save cache for WS
        if publish:
            self.status_data = status_data
        status_data["breakers"] = breakers
        status_data["cts"] = cts
        status_data["panels"] = panels

        _LOGGER.debug(f"[v{self.version}] parse_panels complete: {len(panels)} panels, {len(breakers)} breakers, {len(cts)} CTs")

        return status_data

    def _construct_auth_payload(self):
        """Construct the correct auth payload for WebSocket handshake."""
        from datetime import datetime, timezone
        
        # Case 1: We have the full response from a fresh login
        if self.full_auth_response:
            # full_auth_response is the login response which IS the token object
            return {"token": self.full_auth_response}
        
        # Case 2: We only have the stored auth_token and userid (e.g. from refresh)
        return {
            "token": {
                "id": self.auth_token,
                "userId": self.userid,
                "ttl": 5184000, 
                "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "scopes": None
            }
        }

    def _bandwidth_toggle(self, panel_id: str, panel_type: str = "WHEMS"):
        """Toggle bandwidth 1→0→1 to force the panel to refresh its energy counters.

        The Leviton web app does this exact sequence when (re-)entering the panel
        view. Just sending bandwidth:1 repeatedly doesn't trigger a new reading —
        the panel needs to see the 0→1 transition to push fresh
        energyConsumption/energyImport values to the cloud.

        v1.66.0 HAR confirms the app now sends all three steps as PATCH rather
        than PUT (same {"bandwidth": ...} bodies).

        While the toggle is in progress, the zero-transition guard suppresses
        zero-counter increments for breakers on this panel, because the
        bandwidth:0 step causes the cloud to send transient zeros.
        """
        # Mark this panel as "in toggle" so the zero guard suppresses
        # zero-counter increments for its breakers during the brief
        # bandwidth:0 window.
        self._panels_in_bandwidth_toggle.add(panel_id)

        url = _panel_url(panel_id, panel_type)
        headers = self._auth_headers()

        try:
            # Step 1: bandwidth:1 (wake up)
            r1 = self.session.patch(url, headers=headers, json={"bandwidth": 1}, timeout=5)
            if r1.status_code in (401, 403, 406):
                raise LDATAAuthError(f"[v{self.version}] Auth expired during bandwidth toggle (step 1): {r1.status_code}")
            # Step 2: bandwidth:0 (turn off)
            r2 = self.session.patch(url, headers=headers, json={"bandwidth": 0}, timeout=5)
            if r2.status_code in (401, 403, 406):
                raise LDATAAuthError(f"[v{self.version}] Auth expired during bandwidth toggle (step 2): {r2.status_code}")
            # Step 3: bandwidth:1 (turn back on — this 0→1 transition triggers the refresh)
            r3 = self.session.patch(url, headers=headers, json={"bandwidth": 1}, timeout=5)
            if r3.status_code in (401, 403, 406):
                raise LDATAAuthError(f"[v{self.version}] Auth expired during bandwidth toggle (step 3): {r3.status_code}")
            _LOGGER.debug(f"[v{self.version}] Bandwidth toggle 1→0→1 for {panel_type} panel {panel_id}")
        except LDATAAuthError:
            raise
        except Exception as e:
            _LOGGER.debug(f"[v{self.version}] Bandwidth toggle for panel {panel_id}: {_safe_error(e)}")
        finally:
            # Clear the toggle flag.  Use discard() so it's safe even if
            # the flag was already removed (shouldn't happen, but defensive).
            self._panels_in_bandwidth_toggle.discard(panel_id)

    def fetch_breaker_poll(self) -> list[dict] | None:
        """Read fresh breaker (and CT) records from the REST API.

        Runs for ALL panels that have real breakers — energyConsumption/energyImport
        only arrive via GET /residentialBreakers (after a bandwidth toggle) and are
        never delivered by WebSocket.  CT data is also read here for panels that
        have CTs (_panel_needs_rest_poll), since the bandwidth toggle is already done.

        Runs in the executor and only reads: merge_rest_poll() applies the
        result on the event loop. Returns None when there was nothing to poll.
        """
        if not self.status_data or not self.status_data.get("panels"):
            return None

        if not self.auth_token:
            return None

        # Check if any panel has real breakers that need polling
        if not any(self._panel_needs_breaker_poll.values()):
            return None
        
        # Serialize with CT poll to prevent bandwidth:0 toggle from corrupting
        # breaker data mid-fetch.
        acquired = self._rest_poll_lock.acquire(timeout=30)
        if not acquired:
            _LOGGER.warning(f"[v{self.version}] Breaker poll timed out waiting for lock — skipping this cycle")
            return None
        try:
            return self._fetch_breaker_poll_locked()
        finally:
            self._rest_poll_lock.release()

    def _fetch_cts(self, panel_id: str, log_ctx: str = "") -> tuple[list | None, float]:
        """Settle-delay and fetch-with-retry the CT records of one panel.

        Firmware v2.1.0: bandwidth:0 causes the panel to disconnect from the
        cloud. Reconnection after bandwidth:1 takes 10-20s in v2.1.0 (vs.
        near-instant on earlier firmware). Waiting CT_BANDWIDTH_SETTLE_SECS
        before the first fetch avoids most 502 errors without burning a retry.

        Shared by the breaker poll (which fetches CTs opportunistically after
        its bandwidth toggle) and the dedicated CT-only poll. Returns the
        records (None if every attempt failed) and the time.monotonic() at
        which the request that returned them was sent.
        """
        time.sleep(CT_BANDWIDTH_SETTLE_SECS)

        requested_at = time.monotonic()
        raw_cts = self.get_Whems_CT(panel_id)
        for attempt, delay in enumerate(CT_FETCH_RETRY_DELAYS, start=1):
            if raw_cts is not None:
                break
            _LOGGER.debug(
                f"[v{self.version}] CT fetch{log_ctx} returned None for panel {panel_id} "
                f"(attempt {attempt}/{len(CT_FETCH_RETRY_DELAYS)}) "
                f"— waiting {delay}s before retry"
            )
            time.sleep(delay)
            requested_at = time.monotonic()
            raw_cts = self.get_Whems_CT(panel_id)
        return raw_cts, requested_at

    def _fetch_breaker_poll_locked(self) -> list[dict]:
        """Inner implementation of fetch_breaker_poll, called under _rest_poll_lock.

        Runs a bandwidth toggle + breaker REST fetch for every panel that has real
        breakers (_panel_needs_breaker_poll).  energyConsumption/energyImport are
        never delivered by WebSocket — REST is the only source.

        For panels that also have CTs (_panel_needs_rest_poll), CT data is fetched
        in the same cycle (the bandwidth toggle is already done, so no extra cost).
        The dedicated _ct_poll_loop runs more frequently for CT-only refreshes.
        """
        results: list[dict] = []
        for panel_data in list(self.status_data.get("panels", [])):
            panel_id = panel_data.get("id")
            panel_type = panel_data.get("panel_type", "WHEMS")

            # Skip panels with no real breakers
            if not panel_id or not self._panel_needs_breaker_poll.get(panel_id, False):
                continue

            if panel_type == "LDATA":
                # get_Whems_breakers()/get_Whems_CT() only exist for WHEMS
                # panels — there's no LDATA equivalent of this per-panel
                # sub-resource, so calling them for an LDATA panel 404s with
                # MODEL_NOT_FOUND every cycle. LDATA panels never populate
                # CTs in the first place (see parse_panels()), and daily
                # energy sensors already fall back to power×time integration
                # when hardware counters aren't refreshed, so just skip
                # rather than attempting an unsupported REST refresh.
                continue

            try:
                self._bandwidth_toggle(panel_id, panel_type)

                # Fetch fresh breaker data — energyConsumption/energyImport only
                # arrive here; WebSocket never carries these fields.
                result: dict[str, typing.Any] = {
                    "panel_id": panel_id,
                    "breakers_requested_at": time.monotonic(),
                }
                result["breakers"] = self.get_Whems_breakers(panel_id)

                # Fetch CT data only for panels that have CTs.
                # The bandwidth toggle is already done above; apply the same
                # settle delay and retry logic used in the dedicated CT poll
                # so that firmware v2.1.0 reconnection time is absorbed here too.
                if self._panel_needs_rest_poll.get(panel_id, False):
                    result["cts"], result["cts_requested_at"] = self._fetch_cts(
                        panel_id, log_ctx=" (breaker poll)"
                    )
                results.append(result)

            except LDATAAuthError:
                raise
            except Exception as e:
                _LOGGER.warning(f"[v{self.version}] Error refreshing data for panel {panel_id}: {_safe_error(e)}")

        return results

    def _note_ws_fields(self, kind: str, item_id, data: dict) -> None:
        """Remember when the WebSocket last set each field of a breaker, CT or panel."""
        now = time.monotonic()
        stamps = self._ws_field_times.setdefault((kind, str(item_id)), {})
        for key in data:
            stamps[key] = now

    def _rest_fields_not_superseded(self, kind: str, item_id, raw: dict, requested_at: float) -> dict:
        """Return the fields of a REST record the WebSocket has not set since it was requested.

        A poll's request goes out seconds (with the CT settle delay, up to a
        minute) before its result is merged, and the WebSocket keeps
        updating status_data meanwhile. A field the WebSocket set after the
        request is newer than the poll's copy of it, so the poll's copy is
        dropped; every other field, including the energy counters the
        WebSocket never sends, is applied.
        """
        stamps = self._ws_field_times.get((kind, str(item_id)))
        if not stamps:
            return raw
        return {
            key: value
            for key, value in raw.items()
            if stamps.get(key, float("-inf")) < requested_at
        }

    def _merge_rest_cts(self, cts: dict, raw_cts, requested_at) -> bool:
        """Merge one panel's REST CT records into cts (a copy); True if any was applied."""
        updated = False
        for ct in raw_cts or []:
            if ct.get("usageType") == "NOT_USED" or ct.get("id") is None:
                continue
            ct_id = str(ct["id"])
            if ct_id not in cts:
                continue
            raw = self._rest_fields_not_superseded("ct", ct_id, ct, requested_at)
            if not raw:
                continue
            existing_ct = cts[ct_id].copy()
            self._apply_ct_update(existing_ct, raw)
            cts[ct_id] = existing_ct
            updated = True
        return updated

    def merge_rest_poll(self, results) -> bool:
        """Merge breaker and CT poll results into the current status_data.

        Runs on the event loop, where the WebSocket updates are applied too,
        and works on the status_data as it is now: the polls used to copy it
        before fetching and write that copy back afterwards, undoing every
        WebSocket update that arrived in between (a breaker that tripped
        during a CT poll's settle delay showed as on again). See
        _rest_fields_not_superseded for the fields the WebSocket keeps.

        Returns True if anything was applied.
        """
        if not results or not self.status_data:
            return False

        new_status_data = self.status_data.copy()
        breakers = new_status_data.get("breakers", {}).copy()
        cts = new_status_data.get("cts", {}).copy()
        updated = False
        panels_with_power_change = set()

        for result in results:
            for breaker in result.get("breakers") or []:
                if breaker.get("model") in (None, "NONE-1", "NONE-2"):
                    continue
                b_id = breaker.get("id")
                if b_id not in breakers:
                    continue
                raw = self._rest_fields_not_superseded(
                    "breaker", b_id, breaker, result["breakers_requested_at"]
                )
                if not raw:
                    continue
                existing = breakers[b_id].copy()
                if self._apply_breaker_update(b_id, existing, raw, source="REST"):
                    panels_with_power_change.add(existing.get("panel_id"))
                breakers[b_id] = existing
                updated = True

            if result.get("cts") and self._merge_rest_cts(
                cts, result["cts"], result["cts_requested_at"]
            ):
                updated = True

        if updated:
            new_status_data["breakers"] = breakers
            new_status_data["cts"] = cts
            for pid in panels_with_power_change:
                if pid:
                    self._recalc_total_power(new_status_data, pid)
            self.status_data = new_status_data

        return updated

    @property
    def needs_rest_poll(self) -> bool:
        """Return True if any panel requires REST polling for CT data."""
        return any(self._panel_needs_rest_poll.values())

    @property
    def needs_breaker_poll(self) -> bool:
        """Return True if any panel requires REST polling for breaker energy data.

        energyConsumption/energyImport only arrive via GET /residentialBreakers —
        they are never delivered by WebSocket.  Any panel with real breakers needs
        this poll, regardless of whether it also has CTs.
        """
        return any(self._panel_needs_breaker_poll.values())

    def panel_has_hw_counters(self, panel_id: str) -> bool:
        """Return True if the given panel has hardware energy counters."""
        return self._panel_has_hw_counters.get(panel_id, False)

    def max_plausible_energy_kwh(self, breaker: dict, elapsed_s: float) -> float:
        """Return the most energy a breaker could physically have passed in elapsed_s.

        Rating × nominal voltage (120 V per pole) × time, with a margin for
        voltage swell and rating tolerance and a small floor for timing and
        rounding. A lifetime counter that rises by more than this between two
        readings is not a real counter reading, however consistent it is
        across polls. A breaker with no known rating is bounded by
        HW_COUNTER_DEFAULT_RATING_A.
        """
        try:
            rating = float(breaker.get("rating") or 0.0)
        except (TypeError, ValueError):
            rating = 0.0
        if rating <= 0:
            rating = HW_COUNTER_DEFAULT_RATING_A
        try:
            poles = int(breaker.get("poles") or 1)
        except (TypeError, ValueError):
            poles = 1
        volts = 120.0 * min(max(poles, 1), 2)
        kw = rating * volts / 1000.0
        return HW_COUNTER_MIN_PLAUSIBLE_KWH + kw * max(elapsed_s, 0.0) / 3600.0 * HW_COUNTER_POWER_MARGIN

    def _note_hw_counter_reading(self, breaker_id: str, breaker: dict, key: str) -> None:
        """Track a breaker's raw lifetime-counter reading and demote untrustworthy panels.

        Hardware-counter mode is chosen once at startup from whether any
        breaker already reports a non-zero energyConsumption. That is a
        snapshot, not proof: some hubs (seen on a DAU) report small
        period-like values and only occasionally something lifetime-sized, so
        the same panel can start in hardware mode on one restart and
        power×time on the next. A real lifetime counter never decreases and
        cannot rise faster than the breaker can carry, so each reading that
        does either is evidence against it. After HW_COUNTER_DEMOTE_EVIDENCE of
        them the whole panel is switched to power×time. Sensors read
        panel_has_hw_counters() on every update, so they follow at once.

        Only a hardware-mode panel is ever demoted, and a panel is never
        promoted. Readings under HW_COUNTER_TRANSIENT_KWH are ignored: a
        bandwidth toggle returns transient zeros even on a real counter.
        """
        value = breaker.get(key)
        panel_id = breaker.get("panel_id")
        if value is None or not panel_id:
            return
        value = float(value)
        now = time.time()
        previous = self._hw_counter_seen.get((breaker_id, key))
        self._hw_counter_seen[(breaker_id, key)] = (value, now)
        if previous is None or not self._panel_has_hw_counters.get(panel_id):
            return
        previous_value, previous_time = previous
        if value < HW_COUNTER_TRANSIENT_KWH or previous_value < HW_COUNTER_TRANSIENT_KWH:
            return
        if value < previous_value - HW_COUNTER_DECREASE_TOLERANCE_KWH:
            reason = "decreased"
        elif value - previous_value > self.max_plausible_energy_kwh(breaker, now - previous_time):
            reason = "rose faster than the breaker could carry"
        else:
            return

        self._add_hw_counter_evidence(
            panel_id,
            f"Breaker {breaker.get('name', breaker_id)} {key} counter {reason} "
            f"({previous_value} -> {value})",
        )

    def report_hw_counter_untrusted(self, panel_id: str, detail: str) -> None:
        """Count a lifetime sensor's rejected decrease as evidence against the panel's counters.

        A sensor knows something the raw-to-raw comparison in
        _note_hw_counter_reading cannot: what it already accepted. A hub that
        reports small period-like values (A/C at 1.3 kWh against an accepted
        314.1) never shows a decrease between two raw readings, but every one
        of those readings is a decrease against the lifetime total.
        """
        if panel_id and self._panel_has_hw_counters.get(panel_id):
            self._add_hw_counter_evidence(panel_id, detail)

    def _add_hw_counter_evidence(self, panel_id: str, detail: str) -> None:
        """Record one piece of evidence and demote the panel at the threshold.

        Counted at most once per HW_COUNTER_EVIDENCE_SPACING_S, so one poll
        that returns odd values for several breakers is one piece of evidence.
        """
        now = time.time()
        last = self._hw_counter_evidence_at.get(panel_id)
        if last is not None and now - last < HW_COUNTER_EVIDENCE_SPACING_S:
            return
        self._hw_counter_evidence_at[panel_id] = now
        count = self._hw_counter_evidence.get(panel_id, 0) + 1
        self._hw_counter_evidence[panel_id] = count
        _LOGGER.debug(
            f"[v{self.version}] {detail}; evidence {count}/{HW_COUNTER_DEMOTE_EVIDENCE} for panel {panel_id}"
        )
        if count >= HW_COUNTER_DEMOTE_EVIDENCE:
            self._panel_has_hw_counters[panel_id] = False
            _LOGGER.warning(
                f"[v{self.version}] Panel {panel_id}: energyConsumption/energyImport is not behaving "
                f"like a lifetime counter ({count} readings that decreased or rose faster than the "
                f"breaker could carry) - switching this panel's energy sensors to power×time. "
                f"Reloading the integration re-checks it."
            )

    def panel_ledger_pending(self, panel_id: str | None) -> bool:
        """Return True while auto detection may still move the panel to the ledger."""
        return (
            panel_id in self._ldata_panel_ids
            and self._energy_tracking_option() == ENERGY_TRACKING_AUTO
            and self.energy_ledger.panel_mode(panel_id) is None
        )

    def panel_uses_hourly_energy(self, panel_id: str) -> bool:
        """Return True if consumption energy for this panel comes from energy_ledger.

        Only LDATA panels, per the Energy tracking mode option: hourly
        always, counter never, auto (default) once the panel is stored as
        hourly (see _detect_hourly_deltas and _adopt_premode_ledger).
        """
        if panel_id not in self._ldata_panel_ids:
            return False
        option = self._energy_tracking_option()
        if option != ENERGY_TRACKING_AUTO:
            return option == ENERGY_TRACKING_HOURLY
        return self.energy_ledger.panel_mode(panel_id) == ENERGY_TRACKING_HOURLY

    def needs_ldata_energy_recovery(self, now: float | None = None) -> bool:
        """Return True if the listing or the energy history should be read for missed hours."""
        now = time.time() if now is None else now
        return self._needs_ldata_listing(now) or bool(self._ldata_history_needed(now))

    def _needs_ldata_listing(self, now: float) -> bool:
        """Return True if an LDATA breaker is missing the last hourly burst.

        Checked from REST_SETTLE_SECS into the hour (the burst arrives in
        the first minute), at most once per hour. A breaker on a panel that
        is offline (or just back online) is skipped: the listing has no new
        delta for it, and the check runs again once the panel is back.
        """
        if not self._ldata_panel_ids or not self.status_data:
            return False
        if now - hour_start(now) < REST_SETTLE_SECS:
            return False
        hour = delta_hour(now)
        if self._energy_recovery_hour == hour:
            return False
        return any(
            not self.energy_ledger.has_delta_for(b.get("stable_id") or b_id, hour)
            for b_id, b in self.status_data.get("breakers", {}).items()
            if self.panel_uses_hourly_energy(b.get("panel_id"))
            and self._ldata_panel_connected(b.get("panel_id"), now)
        )

    def fetch_ldata_energy(self) -> dict | None:
        """Read what is needed to book missed LDATA hourly energy.

        The panel listing carries each breaker's last hourly delta, so a
        burst lost to a WebSocket reconnect can still be booked within the
        hour: one GET per residence, no bandwidth toggle. When the cloud sent
        no burst at all, the listing shows the previous hour's delta again;
        the hours still missing after it are read from the energy history
        (see _fetch_ldata_history_locked). The listing is read first, the
        history from the next cycle on, once the listing's values are booked.

        Runs in the executor and only reads; merge_ldata_energy() books the
        result on the event loop, against the status_data the WebSocket kept
        current meanwhile. Returns None when nothing was read.
        """
        if not self.auth_token:
            return None
        now = time.time()
        listing = self._needs_ldata_listing(now)
        needed = {} if listing else self._ldata_history_needed(now)
        if not listing and not needed:
            return None
        if not self._rest_poll_lock.acquire(timeout=5):
            _LOGGER.debug(f"[v{self.version}] LDATA energy recovery skipped — another REST poll is running")
            return None
        try:
            if listing:
                return {"listing": self._fetch_ldata_listing_locked(), "now": now}
            # At most once per hour, also when the reads fail.
            self._energy_history_hour = delta_hour(now)
            tz = dt_util.get_default_time_zone()
            days = sorted({local_date(hour) for hours in needed.values() for hour in hours})
            return {
                "history": self._fetch_ldata_history_locked(days, tz),
                "days": days,
                "needed": needed,
                "tz": tz,
                "now": now,
            }
        finally:
            self._rest_poll_lock.release()

    def merge_ldata_energy(self, fetched: dict | None) -> bool:
        """Book what fetch_ldata_energy() read. Returns True if the ledger changed."""
        if not fetched:
            return False
        if "listing" in fetched:
            return self._merge_ldata_listing(fetched["listing"], fetched["now"])
        needed, tz, now = fetched["needed"], fetched["tz"], fetched["now"]
        by_position = {}
        for b_id, b in self.status_data.get("breakers", {}).items():
            key = b.get("stable_id") or b_id
            if key in needed and b.get("position") is not None:
                by_position[(b.get("panel_id"), str(b.get("position")))] = (key, b)
        changed = False
        for data in fetched["history"]:
            changed = self._apply_ldata_history(data, needed, by_position, tz, now) or changed
        _LOGGER.debug(
            f"[v{self.version}] LDATA energy history for "
            f"{', '.join(d.isoformat() for d in fetched['days'])}: "
            f"ledger {'updated' if changed else 'unchanged'}"
        )
        return changed

    def _ldata_history_needed(self, now: float) -> dict[str, list[int]]:
        """Return, per LDATA breaker, the hours of the last LDATA_HISTORY_LOOKBACK_SECS it is missing.

        Only from REST_SETTLE_SECS into the hour, once the listing recovery
        of the hour has run (or was not needed), and at most once per hour.
        Breakers of a panel that is offline or just back online are skipped.
        """
        if not self._ldata_panel_ids or not self.status_data:
            return {}
        if now - hour_start(now) < REST_SETTLE_SECS:
            return {}
        until = delta_hour(now)
        if self._energy_history_hour == until or self._needs_ldata_listing(now):
            return {}
        since = hour_start(now - LDATA_HISTORY_LOOKBACK_SECS)
        needed = {}
        for b_id, b in self.status_data.get("breakers", {}).items():
            if not self.panel_uses_hourly_energy(b.get("panel_id")):
                continue
            if not self._ldata_panel_connected(b.get("panel_id"), now):
                continue
            key = b.get("stable_id") or b_id
            hours = self.energy_ledger.history_hours_needed(key, since, until)
            if hours:
                needed[key] = hours
        return needed

    def _fetch_ldata_history_locked(self, days, tz) -> list:
        """Read the cloud's energy history (kWh per breaker and hour) for these local days.

        ``Residences/getAllEnergyConsumptionForDay`` (the Leviton app's
        energy view) returns, per panel and breaker position, the kWh of
        every hour of a local day at 0.01 kWh, also for hours the cloud sent
        no burst for (2026-10-17 21-22h: 2.96 kWh, while the listing showed
        the 20-21h deltas again). One GET per residence and local day with a
        missing hour. merge_ldata_energy() books an hour only when the
        panel's total for it is above 0: the cloud reports hours it has not
        computed yet (e.g. while the hub is offline) as 0. The ledger books
        an hour only for legs that have nothing for it (see
        LDATAEnergyLedger.apply_history), split by each leg's power x time.
        """
        responses = []
        for residence_id in self.residence_id_list:
            for day in days:
                try:
                    result = self._get_retry_dropped_connection(
                        "https://my.leviton.com/api/Residences/getAllEnergyConsumptionForDay",
                        headers=self._auth_headers(),
                        params={"id": str(residence_id), "startDay": day.isoformat(), "timezone": str(tz)},
                        timeout=30,
                    )
                except requests.exceptions.RequestException as ex:
                    _LOGGER.debug(f"[v{self.version}] LDATA energy history for {day} failed: {_safe_error(ex)}")
                    continue
                if result.status_code == 401:
                    raise LDATAAuthError(f"[v{self.version}] Auth token invalid (401) during LDATA energy history.")
                if result.status_code != 200:
                    _LOGGER.debug(f"[v{self.version}] LDATA energy history for {day} returned HTTP {result.status_code}")
                    continue
                try:
                    responses.append(result.json())
                except ValueError:
                    _LOGGER.debug(f"[v{self.version}] LDATA energy history for {day}: no JSON")
        return responses

    def _apply_ldata_history(self, data, needed, by_position, tz, now) -> bool:
        """Book the needed hours found in one getAllEnergyConsumptionForDay response."""
        changed = False
        if not isinstance(data, dict):
            return False
        for panel_id, panel in data.items():
            if not self.panel_uses_hourly_energy(panel_id) or not isinstance(panel, dict):
                continue
            computed = {
                hour
                for entry in panel.get("totals") or []
                if (hour := _history_hour(entry, tz)) is not None
                and (_history_kwh(entry) or 0) > 0
            }
            breakers = panel.get("residentialBreakers")
            for position, entries in (breakers.items() if isinstance(breakers, dict) else ()):
                key, breaker = by_position.get((panel_id, str(position)), (None, None))
                if key is None or not isinstance(entries, list):
                    continue
                for entry in entries:
                    hour = _history_hour(entry, tz)
                    kwh = _history_kwh(entry)
                    if hour is None or kwh is None or hour not in computed or hour not in needed[key]:
                        continue
                    if self.energy_ledger.apply_history(
                        key, hour, kwh, self._ldata_leg_shares(key, hour, now), name=breaker.get("name"),
                        hour_wh=self._ldata_leg_hour_wh(key, hour, now),
                    ):
                        changed = True
        return changed

    def _fetch_ldata_listing_locked(self) -> list | None:
        """Read the panel listing with its breakers; None if no residence's listing could be read."""
        panels = None
        for residence_id in self.residence_id_list:
            result = self._get_retry_dropped_connection(
                f"https://my.leviton.com/api/Residences/{residence_id}/residentialBreakerPanels",
                headers=self._auth_headers(filter='{"include":["residentialBreakers"]}'),
                timeout=15,
            )
            if result.status_code == 401:
                raise LDATAAuthError(f"[v{self.version}] Auth token invalid (401) during LDATA energy recovery.")
            if result.status_code != 200:
                _LOGGER.debug(f"[v{self.version}] LDATA energy recovery returned HTTP {result.status_code}")
                continue
            try:
                listed = result.json()
            except ValueError:
                _LOGGER.debug(f"[v{self.version}] LDATA energy recovery: listing is not JSON")
                continue
            panels = (panels or []) + (listed if isinstance(listed, list) else [])
        return panels

    def _merge_ldata_listing(self, panels: list | None, now: float) -> bool:
        """Book the hourly deltas of a panel listing read at ``now``."""
        if panels is None:
            return False
        breakers = self.status_data.get("breakers", {})
        changed = False
        all_connected = True
        for panel in panels:
            if not self.panel_uses_hourly_energy(panel.get("id")):
                continue
            # An offline panel's listing shows the last delta again (no
            # burst reached the cloud), so only lifetime counters are
            # taken from it, and the hour is checked again later.
            connected = self._is_panel_connected(panel)
            if not connected:
                all_connected = False
                _LOGGER.debug(
                    f"[v{self.version}] LDATA energy recovery: panel {panel.get('id')} is "
                    f"offline — not booking its listing values"
                )
            elif not self._ldata_panel_connected(panel.get("id"), now):
                # Back online a moment ago: the listing may show an
                # hour the hub uploaded late, not the last one.
                connected = False
                all_connected = False
                _LOGGER.debug(
                    f"[v{self.version}] LDATA energy recovery: panel {panel.get('id')} came "
                    f"back online less than {PANEL_RECONNECT_SETTLE_SECS} s ago — not booking "
                    f"its listing values yet"
                )
            for raw in panel.get("residentialBreakers") or []:
                breaker = breakers.get(raw.get("id"))
                if breaker and self._apply_ldata_energy(
                    breaker, raw, "REST", received=now, connected=connected
                ):
                    changed = True
        if all_connected:
            self._energy_recovery_hour = delta_hour(now)
            _LOGGER.debug(f"[v{self.version}] LDATA energy recovery from listing: ledger {'updated' if changed else 'unchanged'}")
        return changed

    def fetch_ct_poll(self) -> list[dict] | None:
        """Read fresh CT records from the REST API.
        
        Only runs for panels whose CT energy counters need a REST poll
        (_panel_needs_rest_poll, v1 firmware with CTs).
        
        Lightweight alternative to the breaker poll that only polls the
        /iotCts endpoint. Uses bandwidth toggle (1→0→1) to force the panel
        to push fresh energy counter values to the cloud.
        
        Runs in the executor and only reads: merge_rest_poll() applies the
        result on the event loop. Returns None when there was nothing to poll.
        """
        if not self.status_data or not self.status_data.get("panels"):
            return None
        
        if not self.auth_token:
            return None
        
        # Serialize with breaker poll so bandwidth:0 toggle doesn't corrupt
        # a concurrent breaker GET.
        acquired = self._rest_poll_lock.acquire(timeout=30)
        if not acquired:
            _LOGGER.warning(f"[v{self.version}] CT poll timed out waiting for lock — skipping this cycle")
            return None
        try:
            results: list[dict] = []
            for panel_data in list(self.status_data.get("panels", [])):
                panel_id = panel_data.get("id")

                if not panel_id or not self._panel_needs_rest_poll.get(panel_id, False):
                    continue

                try:
                    self._bandwidth_toggle(panel_id, panel_data.get("panel_type", "WHEMS"))
                    raw_cts, requested_at = self._fetch_cts(panel_id)
                    results.append(
                        {"panel_id": panel_id, "cts": raw_cts, "cts_requested_at": requested_at}
                    )
                except LDATAAuthError:
                    raise
                except Exception as e:
                    _LOGGER.warning(f"[v{self.version}] Error refreshing CT data for panel {panel_id}: {_safe_error(e)}")
            return results
        finally:
            self._rest_poll_lock.release()

    # Panel fields refresh_panel_status() re-reads for LDATA panels.
    _REFRESHED_PANEL_FIELDS = (
        "voltage1", "voltage2", "voltage",
        "frequency1", "frequency2", "frequency",
        "overVoltage", "underVoltage", "overVoltageThreshold", "underVoltageThreshold",
        "rssi", "installed_firmware", "firmware", "available_firmware",
    )

    def refresh_panel_status(self) -> bool:
        """Re-read panel state from the REST panel listing, in the calling thread.

        Runs fetch_panel_status() and merge_panel_status() one after the
        other. The coordinator runs them on their own threads instead: the
        fetch in the executor, the merge on the event loop.
        """
        return self.merge_panel_status(self.fetch_panel_status())

    def fetch_panel_status(self) -> dict | None:
        """Read panel state from the REST panel listing.

        The WebSocket only reports "connected" inside a panel notification, and
        an offline panel sends none, so the cached flag would otherwise keep its
        last value until the entry is reloaded. This is refreshed for every
        panel type.

        LDATA panels are subscribed with modelName "IotWhem", so their
        panel-level notifications never arrive, and the breaker REST refresh
        skips them. Their voltage, frequency, alarm flags and thresholds, RSSI
        and firmware versions are therefore only read in parse_panels() at
        setup. For LDATA panels those fields are re-read here with the same
        extraction parse_panels() uses (_extract_panel_fields). WHEMS panels get
        them from their IotWhem WebSocket notifications.

        This is a plain GET of the same listing used at startup — no bandwidth
        toggle, no breaker include. A field missing from the listing (or None)
        leaves the cached value unchanged, except LDATA rssi: null, which means
        the hub is on Ethernet and is stored as None.

        Runs in the executor and only reads; merge_panel_status() applies
        the result. Returns None when the poll was skipped or failed.
        """
        if not self.status_data or not self.status_data.get("panels"):
            return None

        if not self.auth_token:
            return None

        # Serialize with the breaker/CT polls so this listing GET can't land
        # inside their bandwidth toggle, when the panel briefly drops off the
        # cloud. Short timeout, unlike those polls: if one is mid-toggle, skip
        # this cycle — the next one is only PANEL_STATUS_POLL_INTERVAL away.
        if not self._rest_poll_lock.acquire(timeout=5):
            _LOGGER.debug(f"[v{self.version}] Panel status poll skipped — another REST poll is running")
            return None
        try:
            fetched = self._fetch_panel_status_locked()
        except requests.exceptions.RequestException as ex:
            self._record_panel_status_poll_failure(ex)
            return None
        finally:
            self._rest_poll_lock.release()

        if self._panel_status_poll_warned:
            _LOGGER.info(
                f"[v{self.version}] Panel status poll recovered after "
                f"{self._panel_status_poll_failures} failed attempts"
            )
        self._panel_status_poll_failures = 0
        self._panel_status_poll_warned = False
        return fetched

    def _record_panel_status_poll_failure(self, ex: Exception) -> None:
        """Count a failed panel status poll; warn once per failure streak.

        A failed poll only leaves the cached panel state as it was until the
        next poll, PANEL_STATUS_POLL_INTERVAL later, so a single failure is
        logged at debug. The WARNING is logged once, when the streak reaches
        PANEL_STATUS_POLL_FAILURE_WARN_THRESHOLD, and recovery is logged once
        at INFO when a poll succeeds after that.
        """
        self._panel_status_poll_failures += 1
        error = _safe_error(ex)
        if (
            self._panel_status_poll_failures >= PANEL_STATUS_POLL_FAILURE_WARN_THRESHOLD
            and not self._panel_status_poll_warned
        ):
            self._panel_status_poll_warned = True
            _LOGGER.warning(
                f"[v{self.version}] Panel status poll failed {self._panel_status_poll_failures} "
                f"times in a row; panel connection state is not being refreshed. Last error: {error}"
            )
        else:
            _LOGGER.debug(
                f"[v{self.version}] Panel status poll failed "
                f"(#{self._panel_status_poll_failures} in a row): {error}"
            )

    def _fetch_panel_status_locked(self) -> dict:
        """Inner implementation of fetch_panel_status, called under _rest_poll_lock."""
        panel_types = {p.get("panel_type", "WHEMS") for p in self.status_data["panels"]}
        raw_by_id: dict[str, tuple[str, dict]] = {}
        requested_at = time.monotonic()

        for residence_id in self.residence_id_list:
            for panel_type in panel_types:
                if panel_type not in _PANEL_TYPES:
                    continue
                result = self._get_retry_dropped_connection(
                    _panel_listing_url(residence_id, panel_type),
                    headers=self._auth_headers(filter="{}"),
                    timeout=15,
                )
                if result.status_code == 401:
                    raise LDATAAuthError(f"[v{self.version}] Auth token invalid (401) during panel status poll.")
                if result.status_code != 200:
                    _LOGGER.debug(f"[v{self.version}] Panel status poll for {panel_type} panels returned HTTP {result.status_code}")
                    continue
                for panel in result.json():
                    panel_id = panel.get("id")
                    # Same backend quirk as _fetch_panels(): LDATA panels can
                    # also appear in the WHEMS listing; the LDATA listing is
                    # authoritative for them.
                    if not panel_id or (panel_type == "WHEMS" and panel_id.startswith("LDATA-")):
                        continue
                    raw_by_id[panel_id] = (panel_type, panel)

        return {
            "requested_at": requested_at,
            "panels": raw_by_id,
            "firmware": self._fetch_firmware_recall(),
        }

    def _fetch_cloud_firmware(self, panel_id: str) -> dict | None:
        """Read the cloud's current LWHEM firmware record (what My Leviton reads).

        Returns its version and whether Leviton has flagged it as recalled,
        an empty dict when the cloud lists none, or None when the read failed.
        The My Leviton app hides updates for a hub while this record is
        recalled. A hub's own ``downloaded`` version says nothing about it.
        """
        try:
            result = self._get_retry_dropped_connection(
                f"{_API}/LcsApps/getFirmware",
                params={
                    "appId": "LWHEM",
                    "model": LWHEM_FIRMWARE_MODEL,
                    "serial": panel_id,
                    "modelType": "IotWhem",
                    "data": json.dumps({"condensed": False}, separators=(",", ":")),
                },
                headers=self._auth_headers(),
                timeout=15,
            )
            if result.status_code == 401:
                raise LDATAAuthError(f"[v{self.version}] Auth token invalid (401) reading LWHEM firmware.")
            if result.status_code != 200:
                _LOGGER.debug(f"[v{self.version}] LWHEM firmware record returned HTTP {result.status_code}")
                return None
            records = result.json()
        except (requests.exceptions.RequestException, ValueError) as ex:
            _LOGGER.debug(f"[v{self.version}] LWHEM firmware record not read: {_safe_error(ex)}")
            return None
        if not isinstance(records, list) or not records or not isinstance(records[0], dict):
            return {}
        record = records[0]
        return {
            "cloud_firmware": record.get("version") or None,
            "cloud_firmware_recalled": bool(record.get("recalled")),
        }

    def _add_firmware_recall(self, panels: list) -> None:
        """Put each LWHEM's cloud firmware record on freshly parsed panels.

        Reads the records that are due, under _rest_poll_lock. The read is
        optional, so its failure never fails the status refresh.
        """
        try:
            self._fetch_firmware_recall(panels)
        except Exception as ex:  # pylint: disable=broad-except
            _LOGGER.debug(f"[v{self.version}] LWHEM firmware record not read: {_safe_error(ex)}")
        for panel in panels:
            panel.update(self._cloud_firmware.get(panel.get("id"), {}))

    def _fetch_firmware_recall(self, panels: list | None = None) -> dict[str, dict]:
        """Read the cloud firmware record of each LWHEM that is due, under _rest_poll_lock.

        The record changes rarely, so each hub's is read every
        FIRMWARE_RECALL_REFRESH_INTERVAL (and again sooner after a failed
        read). A failed read leaves the cached values as they are.
        """
        now = time.monotonic()
        fields: dict[str, dict] = {}
        for panel in self.status_data["panels"] if panels is None else panels:
            panel_id = panel.get("id")
            if (
                not panel_id
                or panel.get("panel_type", "WHEMS") != "WHEMS"
                or panel.get("model") != "LWHEM"
                or now < self._firmware_recall_due.get(panel_id, 0.0)
            ):
                continue
            record = self._fetch_cloud_firmware(panel_id)
            if record is None:
                self._firmware_recall_due[panel_id] = now + FIRMWARE_RECALL_RETRY_INTERVAL
                continue
            self._firmware_recall_due[panel_id] = now + FIRMWARE_RECALL_REFRESH_INTERVAL
            if not record and self._cloud_firmware.get(panel_id):
                # The cloud no longer lists any firmware: drop the old flag.
                record = {"cloud_firmware": None, "cloud_firmware_recalled": None}
            self._cloud_firmware[panel_id] = record
            fields[panel_id] = record
        return fields

    def merge_panel_status(self, fetched) -> bool:
        """Apply a fetch_panel_status() result to the current status_data.

        Runs on the event loop, like the WebSocket updates, so it works on
        the panels as they are now. A panel the WebSocket updated after the
        listing was requested keeps those newer values this cycle.

        Returns True if any panel's connected flag or refreshed field changed.
        """
        if not fetched or not self.status_data or not self.status_data.get("panels"):
            return False

        raw_by_id = fetched["panels"]
        requested_at = fetched["requested_at"]
        changed = False
        panels = []
        for panel in self.status_data["panels"]:
            # Cloud firmware record: not a WebSocket field, so applied even
            # when the WebSocket updated the panel after the request.
            firmware = {
                key: value
                for key, value in (fetched.get("firmware") or {}).get(panel.get("id"), {}).items()
                if value != panel.get(key)
            }
            if firmware:
                panel = {**panel, **firmware}
                changed = True
            panel_type, raw = raw_by_id.get(panel.get("id"), (None, None))
            stamps = self._ws_field_times.get(("panel", str(panel.get("id"))), {})
            if raw is None or any(at >= requested_at for at in stamps.values()):
                panels.append(panel)
                continue
            connected = self._is_panel_connected(raw)
            if connected != panel.get("connected"):
                _LOGGER.info(
                    f"[v{self.version}] Panel {panel.get('name', panel.get('id'))} is now "
                    f"{'connected to' if connected else 'disconnected from'} the Leviton cloud"
                )
                panel = {**panel, "connected": connected}
                changed = True
            if panel_type == "LDATA":
                updated = self._refreshed_panel_fields(panel, raw, panel_type)
                if updated:
                    _LOGGER.debug(
                        f"[v{self.version}] Panel {panel.get('name', panel.get('id'))} refreshed "
                        f"{', '.join(sorted(updated))} from the panel listing"
                    )
                    panel = {**panel, **updated}
                    changed = True
            panels.append(panel)

        if changed:
            new_status_data = self.status_data.copy()
            new_status_data["panels"] = panels
            self.status_data = new_status_data

        return changed

    def _refreshed_panel_fields(self, panel: dict, raw: dict, panel_type: str) -> dict:
        """Return the cached panel fields whose listing value differs.

        Fields missing from ``raw`` keep their cached value. When only one leg
        voltage is present the combined voltage is recomputed with the cached
        other leg. Frequency falls back to the cached breakers' frequencies,
        as parse_panels() does with the raw breakers at setup.
        """
        panel_id = panel.get("id")
        breaker_frequencies = (
            (
                float(b.get("frequency1") or 0.0),
                float(b.get("frequency2") or 0.0),
            )
            for b in (self.status_data.get("breakers") or {}).values()
            if b.get("panel_id") == panel_id
        )
        fields = self._extract_panel_fields(raw, panel_type, breaker_frequencies)

        if ("voltage1" in fields or "voltage2" in fields) and "voltage" not in fields:
            v1 = fields.get("voltage1", panel.get("voltage1"))
            v2 = fields.get("voltage2", panel.get("voltage2"))
            if v1 is not None and v2 is not None:
                fields["voltage"] = self._combine_leg_voltage(
                    v1, v2, three_phase=self._three_phase, average=True
                )

        return {
            key: fields[key]
            for key in self._REFRESHED_PANEL_FIELDS
            if key in fields and fields[key] != panel.get(key)
        }

    def _update_from_websocket(self, payload):
        """Update the internal status_data cache from a WebSocket notification.
        
        PARTIAL UPDATE HANDLING:
        WebSocket updates may only contain one of activePower/activePower2.
        We cache the individual values (power1, power2) so that when only one
        value comes in, we use the cached value for the other instead of 0.
        """
        if not self.status_data:
            return None

        model_name = payload.get("modelName")
        data = payload.get("data")
        
        if not data:
            return None

        # COPY-ON-WRITE STRATEGY:
        # We must create a new top-level dictionary for self.status_data
        # so that the Coordinator detects a reference change and updates listeners.
        # We also need to copy the nested dictionaries we are modifying.
        
        new_status_data = self.status_data.copy()
        updated = False

        # Handle ResidentialBreaker (The most common update)
        if model_name == "ResidentialBreaker":
             # Power/current payloads may omit 'id' from data — fall back
             # to modelId from the notification envelope.
             breaker_id = data.get("id") or payload.get("modelId")
             if breaker_id and breaker_id in new_status_data["breakers"]:
                  breakers = new_status_data["breakers"].copy()
                  breaker = breakers[breaker_id].copy()
                  
                  power_changed = self._apply_breaker_update(breaker_id, breaker, data, source="WS")
                  self._note_ws_fields("breaker", breaker_id, data)
                  
                  breakers[breaker_id] = breaker
                  new_status_data["breakers"] = breakers
                  
                  # Recalculate totalPower for the breaker's panel if power changed
                  if power_changed:
                      panel_id = breaker.get("panel_id")
                      if panel_id:
                          self._recalc_total_power(new_status_data, panel_id)
                  
                  updated = True

        # Handle IotCt (CT Clamps)
        elif model_name == "IotCt":
             ct_id = str(data.get("id") or payload.get("modelId", ""))
             if ct_id and ct_id in new_status_data["cts"]:
                  cts = new_status_data["cts"].copy()
                  ct = cts[ct_id].copy()
                  self._apply_ct_update(ct, data)
                  self._note_ws_fields("ct", ct_id, data)
                  cts[ct_id] = ct
                  new_status_data["cts"] = cts
                  updated = True
                  
        # Handle IotWhem / ResidentialBreakerPanel (The Panel itself). Both
        # carry panel fields plus embedded ResidentialBreaker (and, for
        # IotWhem, IotCt) arrays in the same shape.
        elif model_name in ("IotWhem", "ResidentialBreakerPanel"):
             has_breaker_data = "ResidentialBreaker" in data

             if has_breaker_data:
                  breakers = new_status_data["breakers"].copy()
                  panels_with_power_change = set()
                  for b_data in data["ResidentialBreaker"]:
                       b_id = b_data.get("id")
                       if b_id and b_id in breakers:
                            breaker = breakers[b_id].copy()
                            power_changed = self._apply_breaker_update(
                                b_id, breaker, b_data, source="WS-bulk"
                            )
                            self._note_ws_fields("breaker", b_id, b_data)
                            if power_changed:
                                panels_with_power_change.add(breaker.get("panel_id"))
                            breakers[b_id] = breaker
                            updated = True
                  if updated:
                      new_status_data["breakers"] = breakers
                      for pid in panels_with_power_change:
                          if pid:
                              self._recalc_total_power(new_status_data, pid)

             if "IotCt" in data:
                  cts = new_status_data["cts"].copy()
                  for ct_data_item in data["IotCt"]:
                       ct_id = str(ct_data_item.get("id"))
                       if ct_id and ct_id in cts:
                            ct = cts[ct_id].copy()
                            self._apply_ct_update(ct, ct_data_item)
                            self._note_ws_fields("ct", ct_id, ct_data_item)
                            cts[ct_id] = ct
                            updated = True
                  if updated:
                      new_status_data["cts"] = cts

             # Handle panel-level properties (connected, voltage, frequency)
             panel_id = data.get("id")
             if panel_id and new_status_data.get("panels"):
                  panels = new_status_data["panels"].copy()
                  for i, panel in enumerate(panels):
                       if panel.get("id") == panel_id:
                            self._note_ws_fields("panel", panel_id, data)
                            panel = panel.copy()
                            
                            # Update connected status. LDATA panels follow the
                            # REST rule in _is_panel_connected: a DAU reports
                            # status "READY" instead of connected=True, so its
                            # raw connected flag alone is not a connection state.
                            # A DAU frame without status leaves it unchanged.
                            if model_name == "ResidentialBreakerPanel":
                                if panel.get("model") == "DAU":
                                    if "status" in data:
                                        panel["connected"] = self._is_panel_connected({**data, "model": "DAU"})
                                elif "connected" in data:
                                    panel["connected"] = self._is_panel_connected(data)
                            elif "connected" in data:
                                panel["connected"] = data["connected"]
                            
                            # Update voltage
                            if "rmsVoltage" in data or "rmsVoltage2" in data or "rmsVoltageA" in data or "rmsVoltageB" in data:
                                # Handle both naming conventions
                                # Explicit None checks: a real 0.0 V reading must not
                                # fall through to the other key or be dropped.
                                v1 = data.get("rmsVoltage")
                                if v1 is None:
                                    v1 = data.get("rmsVoltageA")
                                v2 = data.get("rmsVoltage2")
                                if v2 is None:
                                    v2 = data.get("rmsVoltageB")
                                
                                if v1 is not None:
                                    panel["voltage1"] = float(v1)
                                if v2 is not None:
                                    panel["voltage2"] = float(v2)
                                
                                if panel.get("voltage1") is not None and panel.get("voltage2") is not None:
                                    panel["voltage"] = self._combine_leg_voltage(
                                        panel["voltage1"], panel["voltage2"],
                                        three_phase=self._three_phase, average=True
                                    )
                            
                            # Update frequency. An LDATA panel reports no
                            # frequency of its own (frequencyA 0), and its
                            # frequency comes from the breakers (see
                            # _extract_panel_fields), so a value of 0 or below
                            # from a ResidentialBreakerPanel is ignored.
                            if "frequencyA" in data or "frequencyB" in data:
                                ldata_panel = model_name == "ResidentialBreakerPanel"
                                f1 = data.get("frequencyA")
                                f2 = data.get("frequencyB")
                                if f1 is not None and not (ldata_panel and float(f1) <= 0):
                                    panel["frequency1"] = float(f1)
                                if f2 is not None and not (ldata_panel and float(f2) <= 0):
                                    panel["frequency2"] = float(f2)
                                
                                if panel.get("frequency1") is not None and panel.get("frequency2") is not None:
                                    panel["frequency"] = (panel["frequency1"] + panel["frequency2"]) / 2
                            
                            # Update panel alarm states
                            if "overVoltage" in data:
                                panel["overVoltage"] = data["overVoltage"]
                            if "underVoltage" in data:
                                panel["underVoltage"] = data["underVoltage"]
                            if "overVoltageThreshold" in data:
                                panel["overVoltageThreshold"] = data["overVoltageThreshold"]
                            if "underVoltageThreshold" in data:
                                panel["underVoltageThreshold"] = data["underVoltageThreshold"]

                            # Firmware metadata changes infrequently, but the
                            # cloud can include it in an IotWhem notification.
                            # Preserve the last known values when a partial
                            # WebSocket payload omits these fields.
                            if data.get("version") or data.get("packageVer"):
                                panel["installed_firmware"] = (
                                    data.get("version") or data.get("packageVer")
                                )
                                panel["firmware"] = panel["installed_firmware"]
                            for key, field in _PANEL_OTA_FIELDS:
                                if data.get(key) is not None:
                                    panel[field] = data[key]
                            if "downloaded" in data:
                                panel["available_firmware"] = (
                                    data.get("downloaded")
                                    if _is_newer_version(
                                        data.get("downloaded"), panel.get("installed_firmware")
                                    )
                                    else None
                                )
                            elif (
                                data.get("updateAvailability")
                                and data.get("updateAvailability") != "UP_TO_DATE"
                                and data.get("updateVersion")
                            ):
                                panel["available_firmware"] = data["updateVersion"]
                            elif data.get("updateAvailability") == "UP_TO_DATE":
                                panel["available_firmware"] = None
                            
                            # Update WiFi signal strength. As in
                            # _extract_panel_fields, an LDATA hub on Ethernet
                            # reports rssi: null, so a present null from a
                            # ResidentialBreakerPanel clears it. An absent key
                            # keeps the cached value.
                            if "rssi" in data and data["rssi"] is not None:
                                try:
                                    panel["rssi"] = float(data["rssi"])
                                except (ValueError, TypeError):
                                    pass
                            elif "rssi" in data and model_name == "ResidentialBreakerPanel":
                                panel["rssi"] = None
                            
                            panels[i] = panel
                            new_status_data["panels"] = panels
                            updated = True
                            break

        if updated:
            self.status_data = new_status_data
            return True

        return None

    def _update_decora_from_websocket(self, payload):
        """Update the Decora device cache from a WebSocket notification.

        Independent of _update_from_websocket above — checked unconditionally
        on every notification since the two only ever match mutually
        exclusive modelNames (IotSwitch vs ResidentialBreaker/IotCt/IotWhem).
        """
        if not self.status_data:
            return None

        model_name = payload.get("modelName")
        data = payload.get("data")

        if not data or model_name != "IotSwitch":
            return None

        dev_id = data.get("id")
        if not dev_id or dev_id not in self.status_data.get("decora_devices", {}):
            return None

        new_status_data = self.status_data.copy()
        devices = new_status_data["decora_devices"].copy()
        device = devices[dev_id].copy()

        # Update fields present in the notification
        for field in (
            "power", "brightness", "connected", "rssi", "localIP", "version",
            "autoOffTime", "statusLED", "loadType", "fadeOnTime", "fadeOffTime",
            "triacOff", "reversePhase", "dimLED", "motionMode", "motionNightMode",
            "motionDisableTime", "motionTimeout", "motionOccupied", "fault", "enableBuzzer",
        ):
            if field in data:
                device[field] = data[field]
        # "downloaded" is Leviton's raw field name for the available firmware
        # candidate; renamed here to match parse_decora_devices()'s naming.
        if "downloaded" in data:
            device["available_firmware"] = data["downloaded"]

        devices[dev_id] = device
        new_status_data["decora_devices"] = devices
        self.status_data = new_status_data
        return True

    async def _ws_bandwidth_put(self, session: aiohttp.ClientSession, panel_info: list) -> None:
        """PATCH bandwidth:1 to every panel — this is what keeps the WebSocket alive.

        v1.54.2 HAR showed the app sending TWO bandwidth:1 PUTs back-to-back
        every 50 seconds. v1.66.0 HAR confirms the same cadence/body but via
        PATCH instead — PUT no longer appears in the app's traffic. Must send
        to EVERY panel using the correct endpoint.
        """
        if not panel_info:
            return
        headers = {
            "Authorization": self.auth_token,
            "Content-Type": "application/json",
            "Origin": "https://myapp.leviton.com",
            "Referer": "https://myapp.leviton.com/",
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-site",
            "DNT": "1",
        }
        # Send TWO bandwidth:1 PUTs per panel (matches v1.54.2 app behavior)
        for _round in range(2):
            for panel_id, panel_type in panel_info:
                try:
                    async with session.patch(
                        _panel_url(panel_id, panel_type),
                        headers=headers,
                        json={"bandwidth": 1},
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        if resp.status in (401, 403, 406):
                            # This keepalive PATCH has no other error-surfacing path — if the
                            # auth token has expired, silently continuing to "succeed" at
                            # debug level would let the WebSocket look connected indefinitely
                            # while the cloud has actually stopped honoring us.
                            _LOGGER.warning(
                                f"[v{self.version}] Bandwidth PATCH {panel_type} panel {panel_id} "
                                f"got HTTP {resp.status} — auth token may have expired."
                            )
                        else:
                            _LOGGER.debug(f"[v{self.version}] Bandwidth PATCH {panel_type} panel {panel_id} (round {_round+1}): {resp.status}")
                except aiohttp.ClientConnectionResetError:
                    _LOGGER.debug(f"[v{self.version}] Bandwidth PATCH panel {panel_id}: connection reset (expected)")
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    _LOGGER.debug(f"[v{self.version}] Bandwidth PATCH panel {panel_id} failed: {_safe_error(e)}")

    async def _ws_apiversion_heartbeat(self, session: aiohttp.ClientSession) -> None:
        """GET /apiversion — the Leviton web app polls this every ~10s.

        Keeps the server-side session warm so the cloud continues pushing
        data and honoring the bandwidth:1 setting for v2 firmware. Also
        tracks the Leviton cloud API version and warns on genuine changes.
        """
        try:
            async with session.get(
                "https://my.leviton.com/apiversion",
                headers={
                    "Authorization": self.auth_token,
                    "Origin": "https://myapp.leviton.com",
                    "Referer": "https://myapp.leviton.com/",
                    "Accept": "application/json, text/plain, */*",
                    "Sec-Fetch-Dest": "empty",
                    "Sec-Fetch-Mode": "cors",
                    "Sec-Fetch-Site": "same-site",
                },
                timeout=aiohttp.ClientTimeout(total=10)
            ) as resp:
                if resp.status in (401, 403, 406):
                    _LOGGER.warning(
                        f"[v{self.version}] API version heartbeat got HTTP {resp.status} "
                        f"— auth token may have expired."
                    )
                elif resp.status != 200:
                    _LOGGER.debug(
                        f"[v{self.version}] API version heartbeat: "
                        f"non-200 response ({resp.status}) — skipping"
                    )
                else:
                    api_ver = (await resp.text()).strip()
                    # Guard against HTML error pages (502 etc.) that
                    # slip through with a 200-ish proxy status, or any
                    # other non-version body.  A valid Leviton version
                    # string is digits-and-dots only (e.g. "1.57.1").
                    _ver_valid = bool(api_ver and api_ver.replace(".", "").isdigit())
                    if not _ver_valid:
                        _LOGGER.debug(
                            f"[v{self.version}] API version heartbeat: "
                            f"unexpected body ignored ({repr(api_ver[:40])})"
                        )
                    elif api_ver not in self._seen_api_versions:
                        # Genuinely new version string never seen before.
                        # First-ever observation is debug only; subsequent
                        # new versions (real upgrades) warrant a WARNING.
                        self._seen_api_versions.add(api_ver)
                        if self._leviton_api_version is None:
                            _LOGGER.debug(f"[v{self.version}] Leviton API version: {api_ver}")
                        else:
                            _LOGGER.warning(
                                f"[v{self.version}] Leviton API version changed: "
                                f"{self._leviton_api_version} → {api_ver}. "
                                f"New fields or endpoints may be available — "
                                f"consider capturing a HAR and checking for integration updates."
                            )
                        self._leviton_api_version = api_ver
                    else:
                        # Known version — update last-seen quietly.
                        # This is normal during a rolling deployment where
                        # the load balancer alternates between two versions.
                        if api_ver != self._leviton_api_version:
                            _LOGGER.debug(
                                f"[v{self.version}] API version heartbeat: {api_ver} "
                                f"(load-balanced flip, already known)"
                            )
                        else:
                            _LOGGER.debug(f"[v{self.version}] API version heartbeat: {resp.status}")
                        self._leviton_api_version = api_ver
        except asyncio.CancelledError:
            raise
        except Exception as e:
            _LOGGER.debug(f"[v{self.version}] API version heartbeat failed: {_safe_error(e)}")

    def _ws_build_subscriptions(self) -> list:
        """Build the subscribe-message list for the current residences/panels/breakers/CTs."""
        subscriptions = []
        for residence_id in self.residence_id_list:
            try:
                res_id = int(residence_id)
            except (ValueError, TypeError):
                res_id = residence_id
            subscriptions.append({
                "type": "subscribe",
                "subscription": {"modelName": "Residence", "modelId": res_id}
            })

        if self.status_data:
            for panel in self.status_data.get("panels", []):
                # The WS model name matches the REST model of the panel:
                # IotWhems/{id} for WHEMS, ResidentialBreakerPanels/{id} for
                # LDATA. An IotWhem subscription with an LDATA panel id
                # delivers nothing.
                model_name = (
                    "ResidentialBreakerPanel"
                    if panel.get("panel_type") == "LDATA"
                    else "IotWhem"
                )
                subscriptions.append({
                    "type": "subscribe",
                    "subscription": {"modelName": model_name, "modelId": panel["id"]}
                })

            for b_id in self.status_data.get("breakers", {}):
                subscriptions.append({
                    "type": "subscribe",
                    "subscription": {"modelName": "ResidentialBreaker", "modelId": b_id}
                })

            for ct_id in self.status_data.get("cts", {}):
                subscriptions.append({
                    "type": "subscribe",
                    "subscription": {"modelName": "IotCt", "modelId": int(ct_id)}
                })

            for dev_id, dev_data in self.status_data.get("decora_devices", {}).items():
                if is_decora_bridge(dev_data):
                    continue
                subscriptions.append({
                    "type": "subscribe",
                    "subscription": {"modelName": "IotSwitch", "modelId": int(dev_id)}
                })
        return subscriptions

    async def async_run_websocket(
        self, update_callback, connection_callback=None, decora_callback=None, auth_rejected_callback=None
    ):
        """Run the WebSocket connection loop — PRIMARY data source.

        WS-FIRST Strategy:
        - WebSocket is always the preferred data transport
        - All panels (regardless of firmware) start with WS-only
        - REST polling is ONLY enabled as a fallback after auto-detection
          confirms WS is not delivering breaker data for a specific panel

        Keepalive (based on official Leviton app):
        - PUT bandwidth:1 every 50 seconds (keeps WS alive)
        - GET /apiversion every 10 seconds (keeps server session alive)
        - Subscribe once at start. The server's own {"type":"keepalive"}
          frames (every 30 s) prove the connection is alive; reconnect only
          when they stop for KEEPALIVE_TIMEOUT, and re-send the subscriptions
          on the same socket every KEEPALIVE_RESUBSCRIBE_INTERVAL without
          data. Re-subscribe if no data for 60 seconds only on a connection
          that sends no keepalives.

        decora_callback: called for Decora IotSwitch WS data specifically —
        immediate, no debounce (unlike update_callback, which the coordinator
        debounces via HA_INFORM_RATE). Falls back to update_callback if not
        provided, so Decora updates still surface even without it wired up.

        auth_rejected_callback: called when Leviton rejects the WebSocket
        login, so the coordinator can log in again for a new token. The loop
        keeps backing off as for any failed attempt and uses whatever token
        the service holds at its next attempt.
        """
        uri = "wss://socket.cloud.leviton.com/"
        # Wait before every connect attempt after the first. Each attempt
        # charges the current backoff up front and doubles it (10, 20, 40 ...
        # 300 s), so every way an attempt can fail, including the early
        # `continue`s inside a session, waits before the next one. Only a
        # session that was subscribed for STABLE_SESSION_SECONDS resets it.
        RECONNECT_BASE_DELAY = 10
        max_delay = 300
        STABLE_SESSION_SECONDS = 60
        reconnect_delay = RECONNECT_BASE_DELAY
        connect_wait = 0
        # Failed attempts since the last stable session. The first one is
        # logged at warning, the rest at debug, so a server that keeps
        # refusing us does not flood the log.
        failed_attempts = 0

        # Keep strong references to fire-and-forget keepalive tasks so they
        # aren't garbage-collected mid-execution (a known asyncio.create_task
        # footgun — nothing else holds a reference to them otherwise).
        background_tasks: set[asyncio.Task] = set()

        def _track_task(task: asyncio.Task) -> None:
            background_tasks.add(task)
            task.add_done_callback(background_tasks.discard)
        
        BANDWIDTH_PUT_INTERVAL = 50      # PUT bandwidth:1 every 50 seconds to keep cloud active
        # The cloud decays bandwidth:1 to :2 within ~2 seconds. The official
        # app sends every 50s but has the UI open which generates additional
        # activity. Without the app UI, we need more frequent PUTs to keep
        # the cloud pushing breaker data via WS.
        APIVERSION_HEARTBEAT_INTERVAL = 10  # GET /apiversion every 10 seconds (keeps server session alive)
        STALE_DATA_THRESHOLD = 60        # Re-subscribe if no data for 60 seconds (no-keepalive servers only)
        # The server sends {"type":"keepalive"} every 30 s. 90 s is three
        # intervals: two late or lost frames plus the 15 s receive timeout
        # never trip it, while a dead connection is still caught well within
        # the old 6-minute re-subscribe ladder.
        KEEPALIVE_TIMEOUT = 90
        # Keepalives prove the socket is up, not that the server still holds
        # our subscriptions. If it dropped them, keepalives would continue and
        # nothing would notice until PROACTIVE_RECONNECT (55 min). So on a
        # keepalive connection, re-send the subscriptions (same socket, no
        # reconnect) after this long without a notification, and repeat at
        # this interval. Idle breakers legitimately send nothing for the whole
        # hour, so this fires on healthy connections too: 600 s keeps that to
        # at most 5 extra subscribe rounds per connection (vs. one per minute
        # under the old ladder) while bounding a silent subscription loss to
        # 10 minutes instead of 55.
        KEEPALIVE_RESUBSCRIBE_INTERVAL = 600
        PROACTIVE_RECONNECT = 3300       # Proactively reconnect every 55 minutes (before server timeout)
        
        _LOGGER.debug(f"[v{self.version}] WebSocket task starting...")
        
        # Track if this is the initial connection (for logging purposes)
        initial_connection = True
        
        # Helper to safely call connection callback
        def notify_connection(connected: bool):
            if connection_callback:
                try:
                    connection_callback(connected)
                except Exception as e:
                    _LOGGER.error(f"[v{self.version}] Connection callback error: {_safe_error(e)}")
        
        def log_attempt_failure(message: str) -> None:
            nonlocal failed_attempts
            failed_attempts += 1
            log = _LOGGER.warning if failed_attempts == 1 else _LOGGER.debug
            log(f"[v{self.version}] {message}. Reconnecting in {connect_wait}s (failure #{failed_attempts})")

        while not self._shutdown_requested:
            if connect_wait:
                await asyncio.sleep(connect_wait)
                connect_wait = 0
                if self._shutdown_requested:
                    break
            try:
                # Ensure we have a valid token
                if not self.auth_token:
                    _LOGGER.debug(f"[v{self.version}] No auth token, waiting...")
                    notify_connection(False)
                    connect_wait = 10
                    continue

                connect_wait = reconnect_delay
                reconnect_delay = min(reconnect_delay * 2, max_delay)
                session_up_at = None
                
                # Use a single session for both WebSocket AND HTTP calls
                async with aiohttp.ClientSession(
                    headers={
                        "User-Agent": defaultHeaders["user-agent"],
                        "Accept-Language": defaultHeaders["Accept-Language"],
                        "Accept-Encoding": defaultHeaders["Accept-Encoding"],
                    }
                ) as session:
                    
                    try:
                        # Compression intentionally disabled: permessage-deflate
                        # routes sends through aiohttp's shielded background-task
                        # write path for larger frames, which can leak an
                        # unhandled ClientConnectionResetError ("Cannot write to
                        # closing transport") into HA's logs if the websocket
                        # task is cancelled mid-send (e.g. during a reload).
                        # Messages here (auth/subscribe JSON) are tiny, so there's
                        # no real bandwidth cost to sending them uncompressed.
                        ws = await session.ws_connect(
                            uri,
                            headers={
                                "Origin": "https://myapp.leviton.com",
                                "Cache-Control": "no-cache",
                                "Pragma": "no-cache",
                                "Sec-Fetch-Dest": "empty",
                                "Sec-Fetch-Mode": "websocket",
                                "Sec-Fetch-Site": "cross-site",
                                "DNT": "1",
                                "Sec-GPC": "1",
                            },
                            compress=0,
                        )
                    except Exception as e:
                        loop = asyncio.get_running_loop()
                        connectivity = await loop.run_in_executor(
                            None, self._test_internet_connectivity
                        )
                        if connectivity == "DOWN":
                            _LOGGER.warning(
                                f"[v{self.version}] WS connect failed — "
                                f"no internet connectivity: {_safe_error(e)}"
                            )
                        else:
                            _LOGGER.warning(
                                f"[v{self.version}] WS connect failed — "
                                f"internet up but Leviton cloud unreachable: {_safe_error(e)}"
                            )
                        failed_attempts += 1
                        notify_connection(False)
                        continue
                    
                    if initial_connection:
                        _LOGGER.debug(f"[v{self.version}] WebSocket connected.")
                    else:
                        _LOGGER.debug(f"[v{self.version}] WebSocket reconnected.")
                    
                    try:
                        # 1. Authenticate
                        auth_payload = self._construct_auth_payload()
                        try:
                            if ws.closed:
                                log_attempt_failure(f"WS closed before auth (close code {ws.close_code})")
                                continue
                            await ws.send_json(auth_payload)
                        except (aiohttp.ClientConnectionResetError, ConnectionResetError):
                            log_attempt_failure(f"Connection reset during auth (close code {ws.close_code})")
                            continue
                        
                        # 2. Wait for Ready
                        is_ready = False
                        try:
                            deadline = asyncio.get_event_loop().time() + 10
                            while not is_ready:
                                remaining = deadline - asyncio.get_event_loop().time()
                                if remaining <= 0:
                                    raise asyncio.TimeoutError()
                                
                                msg = await asyncio.wait_for(ws.receive(), timeout=remaining)
                                if msg.type == aiohttp.WSMsgType.TEXT:
                                    data = json.loads(msg.data)
                                    if data.get("status") == "ready":
                                        is_ready = True
                                        if initial_connection:
                                            _LOGGER.debug(f"[v{self.version}] WebSocket authenticated.")
                                        else:
                                            _LOGGER.debug(f"[v{self.version}] WebSocket re-authenticated.")
                                        break
                                    elif "error" in data:
                                        _LOGGER.error(f"[v{self.version}] Leviton rejected the WebSocket login")
                                        failed_attempts += 1
                                        if auth_rejected_callback:
                                            try:
                                                auth_rejected_callback()
                                            except Exception as e:  # pylint: disable=broad-except
                                                _LOGGER.error(f"[v{self.version}] Auth rejected callback error: {_safe_error(e)}")
                                        break
                                elif msg.type in (
                                    aiohttp.WSMsgType.CLOSE,
                                    aiohttp.WSMsgType.CLOSING,
                                    aiohttp.WSMsgType.CLOSED,
                                    aiohttp.WSMsgType.ERROR,
                                ):
                                    # For CLOSE, data is the close code and
                                    # extra the reason; for ERROR, data is
                                    # the exception.
                                    log_attempt_failure(
                                        f"WS {msg.type.name} before ready: close code "
                                        f"{ws.close_code}, data {msg.data!r}, extra {msg.extra!r}"
                                    )
                                    break
                        except asyncio.TimeoutError:
                            failed_attempts += 1
                            _LOGGER.warning(f"[v{self.version}] WebSocket auth timed out.")
                            try:
                                await ws.close()
                            except aiohttp.ClientConnectionResetError:
                                pass
                            continue

                        if not is_ready:
                            try:
                                await ws.close()
                            except aiohttp.ClientConnectionResetError:
                                pass
                            continue

                        # 3. Build and send subscriptions ONCE
                        retry_count = 0
                        while not self.status_data and retry_count < 5:
                            await asyncio.sleep(2)
                            retry_count += 1
                        if not self.status_data:
                            # Subscribing now would leave this connection
                            # without its panels, breakers and CTs, and its
                            # keepalives without a panel, for its whole life.
                            # A slow first status() is normal: try again after
                            # the backoff, without a warning.
                            _LOGGER.debug(
                                f"[v{self.version}] No panel data to subscribe to yet. "
                                f"Reconnecting in {connect_wait}s"
                            )
                            continue
                        panel_info = [
                            (p.get("id"), p.get("panel_type", "WHEMS"))
                            for p in self.status_data.get("panels", [])
                            if p.get("id")
                        ]

                        # Keepalive requests only for a session that became
                        # ready: a socket the server closes right away would
                        # otherwise cost a bandwidth PUT and a heartbeat
                        # per attempt.
                        await self._ws_bandwidth_put(session, panel_info)
                        await self._ws_apiversion_heartbeat(session)

                        subscriptions = self._ws_build_subscriptions()

                        async def send_subscriptions(is_initial=False):
                            try:
                                for sub in subscriptions:
                                    if ws.closed:
                                        _LOGGER.debug(f"[v{self.version}] send_subscriptions: ws already closed")
                                        return
                                    try:
                                        await ws.send_json(sub)
                                    except (aiohttp.ClientConnectionResetError, ConnectionResetError):
                                        _LOGGER.debug(f"[v{self.version}] send_subscriptions: connection reset during send")
                                        raise aiohttp.ClientConnectionResetError("Connection reset during send")
                                if is_initial:
                                    _LOGGER.debug(f"[v{self.version}] Sent {len(subscriptions)} subscriptions.")
                                else:
                                    _LOGGER.debug(f"[v{self.version}] Re-sent {len(subscriptions)} subscriptions.")
                            except aiohttp.ClientConnectionResetError:
                                _LOGGER.debug(f"[v{self.version}] send_subscriptions: connection reset")
                                raise
                            except asyncio.CancelledError:
                                raise
                        
                        try:
                            await send_subscriptions(is_initial=initial_connection)
                        except aiohttp.ClientConnectionResetError:
                            _LOGGER.debug(f"[v{self.version}] Connection reset during initial subscribe")
                            continue
                        notify_connection(True)
                        session_up_at = asyncio.get_event_loop().time()
                        
                        # Mark initial connection complete after successful subscription
                        initial_connection = False

                        # 4. Main listen loop
                        message_count = 0
                        bandwidth_put_count = 0
                        heartbeat_count = 0
                        resubscribe_count = 0
                        start_time = asyncio.get_event_loop().time()
                        last_bandwidth_put_time = start_time
                        last_heartbeat_time = start_time
                        last_data_time = start_time
                        # Set once the server sends its first keepalive on this connection.
                        last_keepalive_time = None
                        last_keepalive_resubscribe_time = start_time
                        
                        while True:
                            current_time = asyncio.get_event_loop().time()
                            
                            # Bandwidth PATCH every 20 seconds (this keeps WebSocket alive!)
                            if current_time - last_bandwidth_put_time >= BANDWIDTH_PUT_INTERVAL:
                                bandwidth_put_count += 1
                                last_bandwidth_put_time = current_time
                                async def _safe_bandwidth_put():
                                    try:
                                        await self._ws_bandwidth_put(session, panel_info)
                                    except (aiohttp.ClientConnectionResetError, ConnectionResetError):
                                        pass  # Expected during shutdown/reconnect
                                    except asyncio.CancelledError:
                                        pass
                                    except Exception:
                                        pass
                                _track_task(asyncio.create_task(_safe_bandwidth_put(), name="ldata_bandwidth_put"))
                                _LOGGER.debug(f"[v{self.version}] Bandwidth PATCH #{bandwidth_put_count} ({len(panel_info)} panels)")
                            
                            # API version heartbeat every 10 seconds (keeps server session alive for v2 firmware)
                            if current_time - last_heartbeat_time >= APIVERSION_HEARTBEAT_INTERVAL:
                                heartbeat_count += 1
                                last_heartbeat_time = current_time
                                async def _safe_heartbeat():
                                    try:
                                        await self._ws_apiversion_heartbeat(session)
                                    except (aiohttp.ClientConnectionResetError, ConnectionResetError):
                                        pass
                                    except asyncio.CancelledError:
                                        pass
                                    except Exception:
                                        pass
                                _track_task(asyncio.create_task(_safe_heartbeat(), name="ldata_heartbeat"))
                            
                            if last_keepalive_time is not None:
                                # The server sends keepalives, so a stream without
                                # notifications is just a quiet house (breakers only
                                # report on change). Re-subscribing or reconnecting
                                # then only opens a window that drops updates, such
                                # as the hourly energy burst. Reconnect only when
                                # keepalives stop too; a re-subscribe cannot revive
                                # a connection that sends nothing at all.
                                silent_for = current_time - max(last_keepalive_time, last_data_time)
                                if silent_for >= KEEPALIVE_TIMEOUT:
                                    _LOGGER.debug(f"[v{self.version}] No keepalive for {silent_for:.0f}s, forcing reconnect")
                                    break
                                # The socket is alive but nothing arrived for a long
                                # time: refresh the subscriptions in case the server
                                # dropped them. No reconnect, no limit.
                                quiet_for = current_time - max(last_data_time, last_keepalive_resubscribe_time)
                                if quiet_for >= KEEPALIVE_RESUBSCRIBE_INTERVAL:
                                    last_keepalive_resubscribe_time = current_time
                                    _LOGGER.debug(f"[v{self.version}] No data for {quiet_for:.0f}s on a keepalive connection, re-subscribing")
                                    try:
                                        await send_subscriptions()
                                    except aiohttp.ClientConnectionResetError:
                                        _LOGGER.debug(f"[v{self.version}] Connection reset during re-subscribe")
                                        break
                            # Re-subscribe if no data for 60 seconds (max 5 per connection)
                            elif current_time - last_data_time >= STALE_DATA_THRESHOLD:
                                resubscribe_count += 1
                                last_data_time = current_time
                                if resubscribe_count <= 5:
                                    _LOGGER.debug(f"[v{self.version}] No data for {STALE_DATA_THRESHOLD}s, re-subscribing (#{resubscribe_count})")
                                    try:
                                        await send_subscriptions()
                                    except aiohttp.ClientConnectionResetError:
                                        _LOGGER.debug(f"[v{self.version}] Connection reset during re-subscribe")
                                        break
                                else:
                                    _LOGGER.debug(f"[v{self.version}] Re-subscribe limit reached (#{resubscribe_count}), forcing reconnect")
                                    break
                            
                            # Proactive reconnect every 55 minutes (before server forces disconnect)
                            if current_time - start_time >= PROACTIVE_RECONNECT:
                                elapsed = current_time - start_time
                                _LOGGER.debug(f"[v{self.version}] Proactive reconnect after {elapsed:.0f}s ({message_count} msgs)")
                                break
                            
                            # Receive with timeout
                            try:
                                msg = await asyncio.wait_for(ws.receive(), timeout=15.0)
                            except asyncio.TimeoutError:
                                continue
                            except aiohttp.ClientConnectionResetError:
                                _LOGGER.debug(f"[v{self.version}] Connection reset during receive")
                                break
                            
                            if msg.type == aiohttp.WSMsgType.TEXT:
                                message_count += 1

                                if message_count % 100 == 0:
                                    elapsed = current_time - start_time
                                    _LOGGER.debug(f"[v{self.version}] WS: {message_count} msgs, {elapsed:.0f}s, {bandwidth_put_count} PUTs, {heartbeat_count} heartbeats")

                                # Log raw unredacted WS string if enabled.
                                # Warning: contains auth tokens and device IDs.
                                if self.entry and self.entry.options.get("log_all_raw", False):
                                    _LOGGER.warning(f"[v{self.version}] WS raw: {msg.data}")

                                try:
                                    payload = json.loads(msg.data)
                                    if payload.get("type") == "notification":
                                        # A genuine application-data push from the cloud is
                                        # what proves the connection is actually delivering
                                        # data — only this resets the staleness clock.
                                        # Resetting it on *any* TEXT frame (as before) meant a
                                        # connection that degraded to non-notification traffic
                                        # (acks, junk) would look "alive" forever and never
                                        # trip the resubscribe / forced-reconnect safety net.
                                        last_data_time = current_time
                                        notification = payload.get("notification", {})
                                        data = notification.get("data", {})
                                        model = notification.get("modelName")
                                        model_id = notification.get("modelId", data.get("id", "?"))
                                        fields = [k for k in data.keys() if k not in ("id", "env", "connected", "lastUpdated")]
                                        if fields:
                                            _LOGGER.debug(
                                                f"[v{self.version}] WS {model} {model_id}: {', '.join(fields)}"
                                            )
                                        if self._update_from_websocket(notification):
                                            try:
                                                update_callback()
                                            except Exception as e:
                                                _LOGGER.error(f"[v{self.version}] Callback error: {_safe_error(e)}")
                                        # Decora is checked unconditionally alongside the LDATA
                                        # update above — the two match mutually exclusive
                                        # modelNames, so this is a no-op for LDATA notifications.
                                        if self._update_decora_from_websocket(notification):
                                            try:
                                                if decora_callback:
                                                    decora_callback()
                                                else:
                                                    update_callback()
                                            except Exception as e:
                                                _LOGGER.error(f"[v{self.version}] Decora callback error: {_safe_error(e)}")
                                    elif payload.get("type") == "keepalive":
                                        # Server-level liveness frame. It proves the
                                        # connection is up, not that subscriptions
                                        # deliver data, so it only feeds the keepalive
                                        # check above, not last_data_time. Stamped at
                                        # receipt: current_time is from before the
                                        # (up to 15 s) receive wait.
                                        last_keepalive_time = asyncio.get_event_loop().time()
                                except (ValueError, json.JSONDecodeError) as e:
                                    _LOGGER.warning(f"[v{self.version}] Invalid JSON: {_safe_error(e)}")
                                    
                            elif msg.type == aiohttp.WSMsgType.ERROR:
                                _LOGGER.error(f"[v{self.version}] WS error: {ws.exception()}")
                                break
                                
                            elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.CLOSE):
                                elapsed = current_time - start_time
                                _LOGGER.warning(f"[v{self.version}] WS closed after {elapsed:.0f}s")
                                break
                        
                    finally:
                        # Keepalive requests still in flight use this session
                        # and would outlive a cancelled loop (reload/unload),
                        # since nothing else owns them. Cancel them, and wait a
                        # bounded time for them to finish.
                        for task in background_tasks:
                            task.cancel()
                        if background_tasks:
                            await asyncio.wait(list(background_tasks), timeout=5)
                        notify_connection(False)
                        if not ws.closed:
                            try:
                                await ws.close()
                            except aiohttp.ClientConnectionResetError:
                                pass
                        _LOGGER.debug(f"[v{self.version}] WS session ended")
                        if (
                            session_up_at is not None
                            and asyncio.get_event_loop().time() - session_up_at >= STABLE_SESSION_SECONDS
                        ):
                            # The session was subscribed and stayed up, so the
                            # server accepts us again: reconnect after the base
                            # delay and restart the backoff from there.
                            failed_attempts = 0
                            connect_wait = RECONNECT_BASE_DELAY
                            reconnect_delay = min(RECONNECT_BASE_DELAY * 2, max_delay)
            
            except (aiohttp.ClientError, ConnectionResetError) as ex:
                notify_connection(False)
                _LOGGER.warning(f"[v{self.version}] WS client error: {_safe_error(ex)}. Reconnecting in {connect_wait}s...")
            except Exception as ex:
                notify_connection(False)
                _LOGGER.error(f"[v{self.version}] WS error: {_safe_error(ex)}. Reconnecting in {connect_wait}s...")

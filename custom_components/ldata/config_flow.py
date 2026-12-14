"""Config flow for Leviton LDATA integration."""
from __future__ import annotations

import logging
from typing import Any, Mapping

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.config_entries import ConfigFlowResult
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant, callback
from homeassistant.data_entry_flow import section
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import selector

from .const import (
    DOMAIN,
    LOGGER_NAME,
    ALLOW_BREAKER_CONTROL,
    ALLOW_BREAKER_CONTROL_DEFAULT,
    ALLOW_LED_BLINK,
    ALLOW_LED_BLINK_DEFAULT,
    ENABLE_DECORA,
    ENABLE_DECORA_DEFAULT,
    PANEL_LOAD,
    PANEL_LOAD_DEFAULT,
    PANEL_LOAD_LABELS,
    SHOW_SIDEBAR_PANEL,
    SHOW_SIDEBAR_PANEL_DEFAULT,
    THREE_PHASE,
    THREE_PHASE_DEFAULT,
    HA_INFORM_RATE,
    HA_INFORM_RATE_DEFAULT,
    HA_INFORM_RATE_MIN,
    HA_INFORM_RATE_MAX,
    GAP_HANDLING,
    GAP_HANDLING_DEFAULT,
    GAP_HANDLING_LABELS,
    GAP_THRESHOLD,
    GAP_THRESHOLD_DEFAULT,
    GAP_THRESHOLD_MIN,
    GAP_THRESHOLD_MAX,
    ENERGY_TRACKING_DEFAULT,
    ENERGY_TRACKING_LABELS,
    ENERGY_TRACKING_MODE,
    CONF_RESIDENCE_ID,
    RESIDENCE_IMPORT_SOURCE,
)
from .breaker_ratings import BREAKER_RATINGS, breaker_ratings
from .ldata_service import LDATAService, LDATAAuthError, TwoFactorRequired
from .sub_panels import (
    MAIN_BREAKERS,
    NOT_FED,
    PANEL_MAIN,
    PANEL_MAIN_HIDDEN,
    PANEL_SUB,
    PANEL_TYPES,
    SUB_PANELS,
    amps,
    feed_ratings,
    looped,
    main_breaker_ratings,
    panel_subentries,
    panel_types,
    shared,
    sub_panel_feeds,
)

_LOGGER = logging.getLogger(LOGGER_NAME)

STEP_USER_DATA_SCHEMA = vol.Schema(
    {
        vol.Required("username"): str,
        vol.Required("password"): str,
        vol.Required("three_phase"): bool,
        vol.Required("allow_breaker_control"): bool,
        vol.Required(ALLOW_LED_BLINK, default=ALLOW_LED_BLINK_DEFAULT): bool,
        vol.Required(ENABLE_DECORA, default=ENABLE_DECORA_DEFAULT): bool,
        vol.Required(SHOW_SIDEBAR_PANEL, default=SHOW_SIDEBAR_PANEL_DEFAULT): bool,
    }
)


class ConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Leviton LDATA."""

    VERSION = 1
    DOMAIN = DOMAIN

    def __init__(self):
        """Initialize the config flow."""
        self.service: LDATAService | None = None
        self.user_data: dict[str, Any] | None = None
        # Add this to store the entry being re-authenticated
        self.reauth_entry: config_entries.ConfigEntry | None = None
        # Populated by _after_auth() once credentials are validated, for the
        # residence-selection step on brand-new (non-reauth) setups.
        self.discovered_residences: list[dict[str, str]] = []
        self._pending_title: str | None = None

    async def _validate_input(self, hass: HomeAssistant, data: dict[str, Any]) -> dict[str, Any]:
        """Validate the user input allows us to connect."""
        
        # Pass None for entry during initial setup
        self.service = LDATAService(data[CONF_USERNAME], data[CONF_PASSWORD], None) 
        try:
            result = await hass.async_add_executor_job(self.service.auth_with_credentials)
        
        except TwoFactorRequired:
            # This is not an error, it's the next step
            raise
        except LDATAAuthError as ex:
            # This is an invalid auth error
            _LOGGER.error("Invalid credentials: %s", ex)
            raise InvalidAuth from ex
        
        except Exception as ex:
            _LOGGER.error("Error validating credentials: %s", ex)
            raise CannotConnect from ex
    
        if not result:
            # This path should not be reachable if auth_with_credentials raises
            _LOGGER.error("Failed to authenticate with Leviton API")
            raise InvalidAuth
        
        return {"title": f"Leviton LDATA ({data[CONF_USERNAME]})"}

    async def _finalize_entry(self, title: str) -> ConfigFlowResult:
        """Persist a successful auth as either a reauth update or a new entry.

        Shared by async_step_user and async_step_2fa — both reach this once
        credentials (and 2FA, if required) have been validated, by way of
        _after_auth() (which handles residence selection for new setups).
        """
        if self.reauth_entry:
            # The Leviton user id names the account. Signing in to another
            # account would point this entry at that account's homes: every
            # device and entity would be a new one, and the old ones orphaned.
            # An entry from 1.x has no user id stored and is not checked.
            old_id = str(self.reauth_entry.data.get("userid") or "")
            new_id = str(self.service.userid or "") if self.service else ""
            if old_id and new_id and old_id != new_id:
                return self.async_abort(reason="wrong_account")
            _LOGGER.debug("Re-auth successful, updating entry.")
            new_data = self.reauth_entry.data.copy()
            new_data[CONF_USERNAME] = self.user_data[CONF_USERNAME]
            new_data[CONF_PASSWORD] = self.user_data[CONF_PASSWORD]
            if self.service:
                new_data["refresh_token"] = self.service.refresh_token
                new_data["userid"] = self.service.userid

            self.hass.config_entries.async_update_entry(self.reauth_entry, data=new_data)
            await self.hass.config_entries.async_reload(self.reauth_entry.entry_id)
            return self.async_abort(reason="reauth_successful")

        # This is a new setup
        if self.service:
            self.user_data["refresh_token"] = self.service.refresh_token
            self.user_data["userid"] = self.service.userid

        # Entries created via the residence picker carry a residence_id, so
        # the same Leviton account can back multiple entries (one per
        # residence) without colliding on username alone. Entries with no
        # residence_id (discovery found nothing, or an older HA core/flow
        # path) keep the original username-only unique_id.
        residence_id = self.user_data.get(CONF_RESIDENCE_ID)
        unique_id = f"{self.user_data[CONF_USERNAME]}::{residence_id}" if residence_id else self.user_data[CONF_USERNAME]
        await self.async_set_unique_id(unique_id)
        self._abort_if_unique_id_configured()
        return self.async_create_entry(title=title, data=self.user_data)

    async def _after_auth(self, title: str) -> ConfigFlowResult:
        """Reached once credentials (and 2FA, if required) are validated.

        Reauth goes straight to _finalize_entry — residence selection only
        applies to brand-new setups, never to refreshing an existing entry's
        credentials. For new setups, discover the account's residences and,
        if there's more than one, ask which to set up; a single (or zero)
        discovered residence skips the extra step entirely.
        """
        if self.reauth_entry:
            return await self._finalize_entry(title)

        try:
            self.discovered_residences = await self.hass.async_add_executor_job(
                self.service.discover_residences
            )
        except Exception:
            _LOGGER.exception("Failed to discover residences; proceeding without residence filtering")
            self.discovered_residences = []

        if len(self.discovered_residences) <= 1:
            if self.discovered_residences:
                self.user_data[CONF_RESIDENCE_ID] = self.discovered_residences[0]["id"]
            return await self._finalize_entry(title)

        self._pending_title = title
        return await self.async_step_residence()

    def _residence_schema(self) -> vol.Schema:
        options = [
            selector.SelectOptionDict(value=r["id"], label=r["name"])
            for r in self.discovered_residences
        ]
        return vol.Schema({
            vol.Required(
                "residences", default=[self.discovered_residences[0]["id"]]
            ): selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=options,
                    multiple=True,
                    mode=selector.SelectSelectorMode.LIST,
                )
            )
        })

    async def async_step_residence(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Let the user choose which residence(s) to set up as separate entries."""
        if user_input is not None:
            selected = user_input.get("residences") or []
            if not selected:
                return self.async_show_form(
                    step_id="residence",
                    data_schema=self._residence_schema(),
                    errors={"base": "no_residence_selected"},
                )

            # async_create_entry can only be called once per flow, so the
            # first selection finishes THIS flow; any additional selections
            # are created as separate entries via the internal
            # residence_import source, reusing the auth tokens already
            # obtained here so the user isn't prompted to log in again.
            first, *rest = selected
            for residence_id in rest:
                residence_name = next(
                    (r["name"] for r in self.discovered_residences if r["id"] == residence_id),
                    residence_id,
                )
                residence_data = {**self.user_data, CONF_RESIDENCE_ID: residence_id}
                await self.hass.config_entries.flow.async_init(
                    DOMAIN,
                    context={"source": RESIDENCE_IMPORT_SOURCE},
                    data={
                        "title": f"Leviton LDATA ({residence_name})",
                        "entry_data": residence_data,
                    },
                )

            self.user_data[CONF_RESIDENCE_ID] = first
            # Give the first entry a residence-named title too, matching the
            # "rest" entries above — without this, the first selected
            # residence's entry keeps the generic username-only title set
            # back in _after_auth(), making it indistinguishable in the UI
            # from any other entry that also happens to use just the
            # username (including another "first" pick from a separate
            # multi-residence setup run).
            first_residence_name = next(
                (r["name"] for r in self.discovered_residences if r["id"] == first),
                first,
            )
            return await self._finalize_entry(f"Leviton LDATA ({first_residence_name})")

        return self.async_show_form(
            step_id="residence",
            data_schema=self._residence_schema(),
        )

    async def async_step_residence_import(self, import_data: dict[str, Any]) -> ConfigFlowResult:
        """Internal-only step: create an additional entry for a residence the
        user selected alongside their first, reusing already-obtained auth
        tokens — never reached via any user-facing form.
        """
        entry_data = import_data["entry_data"]
        residence_id = entry_data[CONF_RESIDENCE_ID]
        await self.async_set_unique_id(f"{entry_data[CONF_USERNAME]}::{residence_id}")
        self._abort_if_unique_id_configured()
        return self.async_create_entry(title=import_data["title"], data=entry_data)

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        """Handle re-authentication."""
        # Store the entry for later update
        self.reauth_entry = self.hass.config_entries.async_get_entry(self.context["entry_id"])
        
        # Store the existing config to pre-fill the form
        self.user_data = dict(entry_data)
        
        # Forward to the user step, which will be shown
        return await self.async_step_user(user_input=None)

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial step."""
        errors: dict[str, str] = {}
        if user_input is not None:
            
            # If this is a reauth, user_data is pre-filled.
            # We merge the new user_input (username/password)
            # with the old data (three_phase, allow_breaker_control).
            if self.user_data:
                self.user_data.update(user_input)
                input_to_validate = self.user_data
            else:
                input_to_validate = user_input

            try:
                # Store user data in case we need it for the 2FA step
                self.user_data = input_to_validate
                info = await self._validate_input(self.hass, input_to_validate)
                
            except CannotConnect:
                errors["base"] = "cannot_connect"
            except InvalidAuth:
                errors["base"] = "invalid_auth"
            except TwoFactorRequired:
                # 2FA is needed. Move to the 2FA step.
                return await self.async_step_2fa()
            except Exception:  # pylint: disable=broad-except
                _LOGGER.exception("Unexpected exception")
                errors["base"] = "unknown"
            else:
                # 2FA was not required, create or update entry
                return await self._after_auth(info["title"])

        schema = STEP_USER_DATA_SCHEMA
        if self.reauth_entry:
            # A re-authentication stores the new login and nothing else (see
            # _finalize_entry), so it asks for nothing else: the other
            # choices are changed in the entry's options.
            schema = vol.Schema({
                vol.Required(CONF_USERNAME, default=self.user_data.get(CONF_USERNAME)): str,
                vol.Required(CONF_PASSWORD): str,
            })
        elif self.user_data:
            # A first setup that was refused comes back as it was filled in.
            schema = vol.Schema({
                vol.Required(CONF_USERNAME, default=self.user_data.get(CONF_USERNAME)): str,
                vol.Required(CONF_PASSWORD): str,
                vol.Required(THREE_PHASE, default=self.user_data.get(THREE_PHASE, THREE_PHASE_DEFAULT)): bool,
                vol.Required(ALLOW_BREAKER_CONTROL, default=self.user_data.get(ALLOW_BREAKER_CONTROL, ALLOW_BREAKER_CONTROL_DEFAULT)): bool,
                vol.Required(ALLOW_LED_BLINK, default=self.user_data.get(ALLOW_LED_BLINK, ALLOW_LED_BLINK_DEFAULT)): bool,
                vol.Required(ENABLE_DECORA, default=self.user_data.get(ENABLE_DECORA, ENABLE_DECORA_DEFAULT)): bool,
                vol.Required(SHOW_SIDEBAR_PANEL, default=self.user_data.get(SHOW_SIDEBAR_PANEL, SHOW_SIDEBAR_PANEL_DEFAULT)): bool,
            })

        return self.async_show_form(
            step_id="user",
            data_schema=schema, # Use the potentially modified schema
            errors=errors,
        )

    async def async_step_2fa(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Handle the 2FA step."""
        errors: dict[str, str] = {}

        if user_input is not None:
            if not self.service or not self.user_data:
                # Something went wrong, start over
                return self.async_abort(reason="unknown")

            code = user_input["2fa_code"]
            try:
                # Call the new complete_2fa method
                result = await self.hass.async_add_executor_job(
                    self.service.complete_2fa, code
                )
            except LDATAAuthError as ex:
                _LOGGER.warning("2FA failed: %s", ex)
                errors["base"] = "invalid_2fa"
            except Exception:
                _LOGGER.exception("Unexpected error during 2FA validation")
                errors["base"] = "unknown"
            else:
                if not result:
                    # This should not be reachable if complete_2fa raises LDATAAuthError
                    errors["base"] = "invalid_2fa"
                else:
                    # 2FA was successful, create or update entry — deliberately
                    # OUTSIDE the try/except above (matches async_step_user's
                    # pattern) so a legitimate AbortFlow raised deep inside
                    # (_finalize_entry's "already configured" check, when
                    # re-adding an account/residence that's already set up)
                    # propagates to HA's flow manager instead of being caught
                    # by the broad `except Exception` and misreported as a
                    # generic "unknown" error.
                    username = self.user_data[CONF_USERNAME]
                    return await self._after_auth(f"Leviton LDATA ({username})")
        
        # Show the 2FA form
        return self.async_show_form(
            step_id="2fa",
            data_schema=vol.Schema({vol.Required("2fa_code"): str}),
            errors=errors,
            description_placeholders={"username": self.user_data[CONF_USERNAME]} if self.user_data else {},
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: config_entries.ConfigEntry) -> "OptionsFlow":
        """Get the options flow for this handler."""
        return OptionsFlow(config_entry)


def _field_name(label: str, panel_id: str, taken: set[str]) -> str:
    """Return a load center's field name, unique together with its "(Amps)" field's.

    Next to a load center called "Garage", one called "Garage (Amps)" gets its
    id added, as does the second of two with the same name. Both names are
    added to taken.
    """
    name, tries = label, 1
    while name in taken or f"{name} (Amps)" in taken:
        tries += 1
        name = f"{label} ({panel_id})" if tries == 2 else f"{label} ({panel_id} {tries})"
    taken.update((name, f"{name} (Amps)"))
    return name


class _SubPanelSection:
    """The options form's "Sub-panels" section.

    Two fields for each load center: the breaker in another load center
    that feeds it, and that breaker's size in amps, which only matters when
    it isn't a smart breaker. Home Assistant labels a field it has no
    translation for with the field's own name, so each field is named after
    its load center. Offered while Leviton reports two or more load centers.

    A load center the options give a feed for but that Leviton no longer
    reports (a hub that was replaced, or one left out of this fetch) gets a
    field too, offering only that feed and "Not fed from another load center". Its feed holds
    a breaker that no other load center can then be given, so there has to be
    a way to take it off.

    Home Assistant checks the answer against the form it showed, so the
    options flow keeps the section it showed for reading the answer: built
    again in between, a load center Leviton renamed meanwhile would not find
    its field, and would lose its feed.
    """

    def __init__(self, coordinator: Any, entry: Any, options: Mapping[str, Any]) -> None:
        data = getattr(coordinator, "data", None) or {}
        panels = sorted(
            (panel for panel in data.get("panels", []) if panel.get("id")),
            key=lambda panel: (str(panel.get("name") or "").casefold(), str(panel["id"])),
        )
        self.stored = sub_panel_feeds(options)
        self.stored_ratings = feed_ratings(options, self.stored)
        self.fields: dict[str, str] = {}  # field -> the load center it is about
        self.rating_fields: dict[str, str] = {}  # its feeder's size -> the load center
        self._choices: dict[str, tuple[str, int]] = {}  # choice -> (feeding panel, position)
        self._offered: dict[str, list[selector.SelectOptionDict]] = {}
        # Only a loaded entry knows what Leviton reports; one that is not
        # loaded shows no section and leaves the feeds alone.
        reported = {panel["id"] for panel in panels}
        titles = {panel_id: subentry.title for panel_id, subentry in panel_subentries(entry).items()}
        self._unreported = (
            sorted(
                (sub_id for sub_id in self.stored if sub_id not in reported),
                key=lambda sub_id: (str(titles.get(sub_id) or sub_id).casefold(), sub_id),
            )
            if data
            else []
        )
        asked = panels if len(panels) >= 2 else []
        if not asked and not self._unreported:
            return

        taken: set[str] = set()
        names: dict[str, str] = {}

        def field_for(panel_id: str, label: str) -> str:
            names[panel_id] = _field_name(label, panel_id, taken)
            return names[panel_id]

        for panel in asked:
            name = field_for(panel["id"], str(panel.get("name") or panel["id"]))
            self.fields[name] = panel["id"]
            self.rating_fields[f"{name} (Amps)"] = panel["id"]
        for sub_id in self._unreported:
            self.fields[field_for(sub_id, str(titles.get(sub_id) or sub_id))] = sub_id

        def panel_name(panel_id: Any) -> str:
            return names.get(panel_id) or str(titles.get(panel_id) or panel_id)

        breakers: dict[str, list[selector.SelectOptionDict]] = {}
        for panel in asked:
            found = [
                breaker
                for breaker in (data.get("breakers") or {}).values()
                if breaker.get("panel_id") == panel["id"]
            ] + list(panel.get("dumb_breakers") or [])
            listed = []
            for breaker in found:
                try:
                    position = int(breaker.get("position"))
                except (TypeError, ValueError):
                    continue
                listed.append((position, breaker))
            listed.sort(key=lambda item: item[0])
            breakers[panel["id"]] = [
                self._choice(panel["id"], names[panel["id"]], position, breaker)
                for position, breaker in listed
            ]

        none = selector.SelectOptionDict(value=NOT_FED, label="Not fed from another load center")
        listed_choices = {option["value"]: option for choices in breakers.values() for option in choices}
        for sub_id in self.fields.values():
            offered = [none]
            if sub_id in breakers:
                for panel_id, choices in breakers.items():
                    if panel_id != sub_id:
                        offered.extend(choices)
            # A stored link to a breaker, or a load center, that Leviton no
            # longer lists stays on offer, or saving the form for another
            # reason would drop it. For a load center Leviton doesn't report,
            # it is the only choice besides "Not fed from another load center".
            feed = self.stored.get(sub_id)
            if feed and self._value(*feed) not in {option["value"] for option in offered}:
                offered.append(
                    listed_choices.get(self._value(*feed))
                    or self._choice(feed[0], panel_name(feed[0]), feed[1], {})
                )
            self._offered[sub_id] = offered

    @staticmethod
    def _value(panel_id: str, position: int) -> str:
        return f"{panel_id}|{position}"

    def offered_for(self, sub_id: str) -> list[selector.SelectOptionDict]:
        """Return the choices for what feeds a load center, "not fed" first."""
        return list(self._offered.get(sub_id, []))

    def value_of(self, sub_id: str) -> str:
        """Return the form's choice for what feeds a load center now."""
        feed = self.stored.get(sub_id)
        return self._value(*feed) if feed else NOT_FED

    @staticmethod
    def options_value(
        feeds: Mapping[str, tuple[str, int]], sizes: Mapping[str, float]
    ) -> dict[str, dict[str, Any]]:
        """Return the feeds as the options keep them."""
        return {
            sub_id: {"panel": panel_id, "position": position}
            | ({"rating": sizes[sub_id]} if sub_id in sizes else {})
            for sub_id, (panel_id, position) in feeds.items()
        }

    def _choice(
        self, panel_id: str, panel_name: str, position: int, breaker: Mapping[str, Any]
    ) -> selector.SelectOptionDict:
        value = self._value(panel_id, position)
        self._choices[value] = (panel_id, position)
        two_pole = str(breaker.get("poles")) == "2"
        parts = [panel_name, f"{position}/{position + 2}" if two_pole else str(position)]
        if breaker.get("name"):
            parts.append(str(breaker["name"]))
        if breaker.get("rating"):
            parts.append(f"{breaker['rating']} A")
        return selector.SelectOptionDict(value=value, label=" · ".join(parts))

    def schema(self, chosen: Mapping[str, Any] | None) -> dict[Any, Any]:
        """Return the section for the form, or nothing when it does not apply."""
        if not self.fields:
            return {}
        fields = {}
        for field, sub_id in self.fields.items():
            feed = self.stored.get(sub_id)
            default = (chosen or {}).get(field) or (self._value(*feed) if feed else NOT_FED)
            if default not in {option["value"] for option in self._offered[sub_id]}:
                default = NOT_FED
            fields[vol.Required(field, default=default)] = selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=self._offered[sub_id],
                    mode=selector.SelectSelectorMode.DROPDOWN,
                    # Names the "none" choice; a breaker keeps its own label.
                    translation_key="sub_panel_feed",
                )
            )
            rating_field = f"{field} (Amps)"
            if rating_field not in self.rating_fields:
                # A load center Leviton doesn't report: its feed can only be
                # kept or taken off, and its size is kept with it.
                continue
            # Suggested rather than default, so that it can be emptied.
            rating = (chosen or {}).get(rating_field) if chosen else self.stored_ratings.get(sub_id)
            fields[vol.Optional(rating_field, description={"suggested_value": rating})] = selector.NumberSelector(
                selector.NumberSelectorConfig(
                    min=1, max=1200, step=1, mode=selector.NumberSelectorMode.BOX, unit_of_measurement="A"
                )
            )
        linked = any(sub_id in self.stored for sub_id in self.fields.values())
        # Optional: Home Assistant's form always sends the section, but
        # something that posts only the options it wants to change does not.
        return {
            vol.Optional(SUB_PANELS): section(
                vol.Schema(fields), {"collapsed": not (linked or chosen)}
            )
        }

    def read(self, chosen: Mapping[str, Any] | None) -> dict[str, tuple[str, int]]:
        """Return every feed after the form: what was chosen, and what it did not show."""
        shown = set(self.fields.values())
        feeds = {sub_id: feed for sub_id, feed in self.stored.items() if sub_id not in shown}
        for field, sub_id in self.fields.items():
            choice = (chosen or {}).get(field)
            if choice is None and sub_id in self._unreported:
                # Left out of an answer that did not come from Home Assistant's
                # own form: a load center that isn't reported keeps its feed.
                choice = self._value(*self.stored[sub_id])
            feed = self._choices.get(choice if choice is not None else NOT_FED)
            if feed and feed[0] != sub_id:
                feeds[sub_id] = feed
        return feeds

    def read_ratings(self, chosen: Mapping[str, Any] | None, feeds: Mapping[str, Any]) -> dict[str, float]:
        """Return the feeder sizes after the form, for the load centers that are fed."""
        shown = set(self.rating_fields.values())
        sizes = {sub_id: size for sub_id, size in self.stored_ratings.items() if sub_id not in shown}
        for field, sub_id in self.rating_fields.items():
            size = amps((chosen or {}).get(field))
            if size is not None:
                sizes[sub_id] = size
        return {sub_id: size for sub_id, size in sizes.items() if sub_id in feeds}


class _MainBreakerSection:
    """The options form's "Panel type and load capacity" section.

    Two fields for each load center Leviton reports, as in the sub-panel
    section. The one named after the load center is its type: a main panel
    with its main breaker drawn, or hidden, or a sub-panel without one. Each
    one is a sub-panel until the user says otherwise, so that is stored only
    next to a capacity. Which way up it is drawn is Leviton's to report, not
    a choice here. The one ending in (Amps) is its load capacity: a main
    panel's main breaker rating, or the rating of what feeds a sub-panel (a
    main breaker by the meter, say). Leviton reports neither. Offered from
    one load center up, unlike the sub-panel section.

    A load center the options cover but Leviton no longer reports keeps its
    settings and gets no fields. As with the sub-panel section, the options
    flow keeps the section it showed for reading the answer.
    """

    def __init__(self, coordinator: Any, options: Mapping[str, Any]) -> None:
        data = getattr(coordinator, "data", None) or {}
        panels = sorted(
            (panel for panel in data.get("panels", []) if panel.get("id")),
            key=lambda panel: (str(panel.get("name") or "").casefold(), str(panel["id"])),
        )
        self.stored_ratings = main_breaker_ratings(options)
        self.stored_types = panel_types(options)
        self.fields: dict[str, str] = {}  # its type field -> the load center
        taken: set[str] = set()
        for panel in panels:
            name = _field_name(str(panel.get("name") or panel["id"]), panel["id"], taken)
            self.fields[name] = panel["id"]

    def schema(self, chosen: Mapping[str, Any] | None) -> dict[Any, Any]:
        """Return the section for the form, or nothing without a load center to set."""
        if not self.fields:
            return {}
        kinds = [
            selector.SelectOptionDict(value=PANEL_MAIN, label="Main panel (main breaker)"),
            selector.SelectOptionDict(value=PANEL_MAIN_HIDDEN, label="Main panel (hide main breaker)"),
            selector.SelectOptionDict(value=PANEL_SUB, label="Sub-panel (no main breaker)"),
        ]
        fields = {}
        for field, panel_id in self.fields.items():
            kind = (chosen or {}).get(field) or self.stored_types.get(panel_id)
            if kind not in PANEL_TYPES:
                kind = PANEL_SUB
            fields[vol.Required(field, default=kind)] = selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=kinds,
                    mode=selector.SelectSelectorMode.DROPDOWN,
                    translation_key="panel_type",
                )
            )
            rating_field = f"{field} (Amps)"
            # Suggested rather than default, so that it can be emptied.
            rating = chosen.get(rating_field) if chosen is not None else self.stored_ratings.get(panel_id)
            fields[vol.Optional(rating_field, description={"suggested_value": rating})] = selector.NumberSelector(
                selector.NumberSelectorConfig(
                    min=1, max=1200, step=1, mode=selector.NumberSelectorMode.BOX, unit_of_measurement="A"
                )
            )
        shown = set(self.fields.values())
        stored = any(panel_id in shown for panel_id in (*self.stored_ratings, *self.stored_types))
        return {
            vol.Optional(MAIN_BREAKERS): section(
                vol.Schema(fields), {"collapsed": not (stored or chosen)}
            )
        }

    def read(self, chosen: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
        """Return every load center's settings after the form: what was entered, and what it did not show."""
        shown = set(self.fields.values())
        settings: dict[str, dict[str, Any]] = {}
        for panel_id, size in self.stored_ratings.items():
            if panel_id not in shown:
                settings.setdefault(panel_id, {})["rating"] = size
        for panel_id, kind in self.stored_types.items():
            if panel_id not in shown:
                settings.setdefault(panel_id, {})["type"] = kind
        for field, panel_id in self.fields.items():
            entry: dict[str, Any] = {}
            size = amps(chosen.get(f"{field} (Amps)"))
            if size is not None:
                entry["rating"] = size
            kind = chosen.get(field)
            # A sub-panel is what a load center is until said otherwise, so
            # it is stored only next to a capacity: there, a missing type
            # means a main panel, as the first test builds stored it.
            if kind in PANEL_TYPES and (kind != PANEL_SUB or entry):
                entry["type"] = kind
            if entry:
                settings[panel_id] = entry
        return settings


class _MeteredBreakerSection:
    """The options form's "Metered breaker ratings" section.

    A field for each standard breaker that Metering Accessories meter: its
    size in amps. Leviton stores no rating for such a breaker (the
    accessories report their own, which says nothing about it), so the panel
    card draws it without one unless the user gives it here. Home Assistant
    labels a field it has no translation for with the field's own name, so
    each field is named after its breaker. Offered while Leviton reports a
    breaker like that.

    A breaker Leviton no longer reports keeps its size and gets no field. As
    with the sections above, the options flow keeps the section it showed for
    reading the answer.
    """

    def __init__(self, coordinator: Any, options: Mapping[str, Any]) -> None:
        data = getattr(coordinator, "data", None) or {}
        panels = sorted(
            (panel for panel in data.get("panels", []) if panel.get("id")),
            key=lambda panel: (str(panel.get("name") or "").casefold(), str(panel["id"])),
        )
        self.stored = breaker_ratings(options)
        self.fields: dict[str, tuple[str, int]] = {}  # its size field -> (load center, position)
        taken: set[str] = set()
        for panel in panels:
            listed = []
            for breaker in panel.get("metered_breakers") or []:
                try:
                    listed.append((int(breaker.get("position")), breaker))
                except (TypeError, ValueError):
                    continue
            for position, breaker in sorted(listed, key=lambda item: item[0]):
                where = f"{position}/{position + 2}" if str(breaker.get("poles")) == "2" else str(position)
                label = f"{panel.get('name') or panel['id']} · {where} · {breaker.get('name') or 'Breaker'}"
                name = _field_name(label, f"{panel['id']} {position}", taken)
                self.fields[f"{name} (Amps)"] = (panel["id"], position)

    def schema(self, chosen: Mapping[str, Any] | None) -> dict[Any, Any]:
        """Return the section for the form, or nothing without a breaker to rate."""
        if not self.fields:
            return {}
        fields = {}
        for field, (panel_id, position) in self.fields.items():
            # Suggested rather than default, so that it can be emptied.
            size = chosen.get(field) if chosen is not None else self.stored.get(panel_id, {}).get(position)
            fields[vol.Optional(field, description={"suggested_value": size})] = selector.NumberSelector(
                selector.NumberSelectorConfig(
                    min=1, max=1200, step=1, mode=selector.NumberSelectorMode.BOX, unit_of_measurement="A"
                )
            )
        given = any(
            position in self.stored.get(panel_id, {}) for panel_id, position in self.fields.values()
        )
        return {
            vol.Optional(BREAKER_RATINGS): section(
                vol.Schema(fields), {"collapsed": not (given or chosen)}
            )
        }

    def read(self, chosen: Mapping[str, Any]) -> dict[str, dict[str, float]]:
        """Return every size after the form: what was entered, and what it did not show."""
        shown = set(self.fields.values())
        sizes: dict[str, dict[str, float]] = {}
        for panel_id, by_position in self.stored.items():
            for position, size in by_position.items():
                if (panel_id, position) not in shown:
                    sizes.setdefault(panel_id, {})[str(position)] = size
        for field, (panel_id, position) in self.fields.items():
            size = amps(chosen.get(field))
            if size is not None:
                sizes.setdefault(panel_id, {})[str(position)] = size
        return sizes


class OptionsFlow(config_entries.OptionsFlow):
    """Handle the options flow for Leviton LDATA."""

    def __init__(self, config_entry: config_entries.ConfigEntry) -> None:
        """Initialize options flow."""
        # The sub-panel section as the form showed it (see _SubPanelSection).
        self._sub_panels: _SubPanelSection | None = None
        # The main breaker section as the form showed it (see _MainBreakerSection).
        self._main_breakers: _MainBreakerSection | None = None
        # The metered breaker section as the form showed it (see _MeteredBreakerSection).
        self._metered: _MeteredBreakerSection | None = None

    async def async_step_init(self, user_input=None) -> ConfigFlowResult:
        """Return the options form."""
        coordinator = self.hass.data.get(DOMAIN, {}).get(self.config_entry.entry_id)
        if user_input is None or self._sub_panels is None:
            self._sub_panels = _SubPanelSection(coordinator, self.config_entry, self.config_entry.options)
        sub_panels = self._sub_panels
        if user_input is None or self._main_breakers is None:
            self._main_breakers = _MainBreakerSection(coordinator, self.config_entry.options)
        main_breakers = self._main_breakers
        if user_input is None or self._metered is None:
            self._metered = _MeteredBreakerSection(coordinator, self.config_entry.options)
        metered = self._metered
        errors: dict[str, str] = {}
        chosen_feeds = None
        chosen_mains = None
        chosen_sizes = None
        if user_input is not None:
            user_input = dict(user_input)
            # Home Assistant's frontend leaves an emptied optional text field
            # out of the submission, so a missing log_fields means the user
            # cleared it.
            user_input.setdefault("log_fields", "")
            if not user_input["log_fields"].strip():
                user_input["log_fields"] = ""
            # The section is only on the form while Leviton reports two or
            # more load centers; without it, or when a submission leaves it
            # out, the stored links are left alone.
            chosen_feeds = user_input.pop(SUB_PANELS, None)
            if sub_panels.fields and chosen_feeds is not None:
                feeds = sub_panels.read(chosen_feeds)
                sizes = sub_panels.read_ratings(chosen_feeds, feeds)
                if looped(feeds):
                    errors["base"] = "sub_panel_loop"
                elif shared(feeds):
                    # A breaker feeds one load center; the card shows that one.
                    errors["base"] = "sub_panel_same_breaker"
                else:
                    user_input[SUB_PANELS] = sub_panels.options_value(feeds, sizes)
            # The same for the main breakers' section, which is on the form
            # while Leviton reports a load center.
            chosen_mains = user_input.pop(MAIN_BREAKERS, None)
            if main_breakers.fields and chosen_mains is not None:
                user_input[MAIN_BREAKERS] = main_breakers.read(chosen_mains)
            # And for the sizes of the breakers Metering Accessories meter.
            chosen_sizes = user_input.pop(BREAKER_RATINGS, None)
            if metered.fields and chosen_sizes is not None:
                user_input[BREAKER_RATINGS] = metered.read(chosen_sizes)
            # The entry's options also hold keys this form does not show: the
            # sensor platform's import-sensor classifications
            # (confirmed_solar_import_uids, suppressed_import_uids), and the gap
            # options when they are hidden. async_create_entry replaces all of
            # entry.options, so start from the current options and apply the
            # form values on top.
            if not errors:
                return self.async_create_entry(
                    title="", data={**self.config_entry.options, **user_input}
                )

        # After a refused submission the form comes back as it was filled in.
        current_options = {**self.config_entry.options, **(user_input or {})}
        current_data = self.config_entry.data

        # Check if any panel uses power×time fallback (no hw counters).
        # If ALL panels have hw counters, gap handling options are irrelevant.
        show_gap_options = True
        # Energy tracking mode only applies to LDATA panels: shown when the
        # entry has one, or the option was changed before.
        show_energy_tracking = ENERGY_TRACKING_MODE in current_options
        if coordinator and hasattr(coordinator, '_service') and coordinator._service:
            service = coordinator._service
            if hasattr(service, '_panel_has_hw_counters') and service._panel_has_hw_counters:
                # If every panel has hw counters, hide gap options
                show_gap_options = not all(service._panel_has_hw_counters.values())
            if getattr(service, '_ldata_panel_ids', None):
                show_energy_tracking = True

        options_schema = {
            vol.Optional(
                HA_INFORM_RATE,
                default=current_options.get(HA_INFORM_RATE, HA_INFORM_RATE_DEFAULT),
            ): vol.All(
                vol.Coerce(float),
                vol.Range(min=HA_INFORM_RATE_MIN, max=HA_INFORM_RATE_MAX)
            ),
            vol.Optional(
                THREE_PHASE,
                default=current_options.get(THREE_PHASE, current_data.get(THREE_PHASE, THREE_PHASE_DEFAULT)),
            ): bool,
            vol.Optional(
                ALLOW_BREAKER_CONTROL,
                default=current_options.get(ALLOW_BREAKER_CONTROL, current_data.get(ALLOW_BREAKER_CONTROL, ALLOW_BREAKER_CONTROL_DEFAULT)),
            ): bool,
            vol.Optional(
                ALLOW_LED_BLINK,
                default=current_options.get(ALLOW_LED_BLINK, current_data.get(ALLOW_LED_BLINK, ALLOW_LED_BLINK_DEFAULT)),
            ): bool,
            vol.Optional(
                ENABLE_DECORA,
                default=current_options.get(ENABLE_DECORA, current_data.get(ENABLE_DECORA, ENABLE_DECORA_DEFAULT)),
            ): bool,
            vol.Optional(
                SHOW_SIDEBAR_PANEL,
                default=current_options.get(SHOW_SIDEBAR_PANEL, current_data.get(SHOW_SIDEBAR_PANEL, SHOW_SIDEBAR_PANEL_DEFAULT)),
            ): bool,
            vol.Optional(
                PANEL_LOAD,
                default=current_options.get(PANEL_LOAD, PANEL_LOAD_DEFAULT),
            ): selector.SelectSelector(
                selector.SelectSelectorConfig(
                    # The translations (selector.panel_load) name the options;
                    # these English labels show where a language has none.
                    options=[
                        selector.SelectOptionDict(value=value, label=label)
                        for value, label in PANEL_LOAD_LABELS.items()
                    ],
                    mode=selector.SelectSelectorMode.DROPDOWN,
                    translation_key=PANEL_LOAD,
                )
            ),
        }
        options_schema.update(main_breakers.schema(chosen_mains))
        options_schema.update(sub_panels.schema(chosen_feeds))
        options_schema.update(metered.schema(chosen_sizes))

        # Only show gap handling when at least one panel lacks hw counters
        if show_gap_options:
            options_schema[vol.Optional(
                GAP_HANDLING,
                default=current_options.get(GAP_HANDLING, GAP_HANDLING_DEFAULT),
            )] = selector.SelectSelector(
                selector.SelectSelectorConfig(
                    # The translations (selector.gap_handling) name the
                    # options; these English labels show where a language
                    # has none.
                    options=[
                        selector.SelectOptionDict(value=value, label=label)
                        for value, label in GAP_HANDLING_LABELS.items()
                    ],
                    mode=selector.SelectSelectorMode.DROPDOWN,
                    translation_key=GAP_HANDLING,
                )
            )
            options_schema[vol.Optional(
                GAP_THRESHOLD,
                default=current_options.get(GAP_THRESHOLD, GAP_THRESHOLD_DEFAULT),
            )] = vol.All(
                vol.Coerce(float),
                vol.Range(min=GAP_THRESHOLD_MIN, max=GAP_THRESHOLD_MAX)
            )

        if show_energy_tracking:
            options_schema[vol.Optional(
                ENERGY_TRACKING_MODE,
                default=current_options.get(ENERGY_TRACKING_MODE, ENERGY_TRACKING_DEFAULT),
            )] = selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=[
                        selector.SelectOptionDict(value=value, label=label)
                        for value, label in ENERGY_TRACKING_LABELS.items()
                    ],
                    mode=selector.SelectSelectorMode.DROPDOWN,
                )
            )

        options_schema.update({
            vol.Optional(
                "log_warnings",
                default=current_options.get("log_warnings", True),
            ): bool,
            vol.Optional(
                "log_data_warnings",
                default=current_options.get("log_data_warnings", True),
            ): bool,
            vol.Optional(
                "log_all_raw",
                default=current_options.get("log_all_raw", False),
            ): bool,
            vol.Optional(
                "log_parsed_data",
                default=current_options.get("log_parsed_data", False),
            ): bool,
            vol.Optional(
                "enable_specific_logging",
                default=current_options.get("enable_specific_logging", False),
            ): bool,
            # suggested_value, not default: a default would refill the stored
            # value when the user clears the field.
            vol.Optional(
                "log_fields",
                description={"suggested_value": current_options.get("log_fields", "")},
            ): selector.TextSelector(selector.TextSelectorConfig(multiline=True)),
        })

        return self.async_show_form(
            step_id="init", data_schema=vol.Schema(options_schema), errors=errors
        )


class CannotConnect(HomeAssistantError):
    """Error to indicate we cannot connect."""


class InvalidAuth(HomeAssistantError):
    """Error to indicate there is invalid auth."""

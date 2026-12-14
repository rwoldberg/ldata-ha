# Options, energy and actions

[← Back to the README](../README.md)

Change the options under **Settings > Devices & Services > Leviton LDATA > Configure**.

## Contents

- [Options](#options)
- [Energy sensors](#energy-sensors)
- [Actions](#actions)

## Options

The integration reloads by itself when you save.
- HA Inform Rate (Seconds)
  - How often to update sensors in Home Assistant (2-600 seconds). Lower values = more responsive but higher system load and DB writes.
 
  - In the older 1.x you could adjust the "polling rate", how often to ask Leviton for new data. With the WebSocket you ask once and Leviton turns on a faucet of data: any value that changes is passed back to you (at about a 0.5-1 second rate). So the HA Inform Rate listens to the stream but only passes values to Home Assistant for database writing at the rate you set.

- 120/208V Network Service (Apartment/Condo) (default off)
  - Enable this ONLY if you live in an apartment or building with a 120/208V Network setup. This correctly calculates 2-pole breaker voltages using 208V math instead of 240V. Do not enable this for a standard residential house.

- Allow Breaker Control (default off)
  - HA will not create Switch entities for breaker control (Breakers are only treated as Sensors)

- Allow Identify (default off)
  - HA will not create the per-breaker Blink LED switch used to physically locate a breaker. Independent of Allow Breaker Control — a config with breaker control off can still enable this (or vice versa) if you just want the ability to blink a breaker's LED without granting power control.

- Enable Decora Smart Wi-Fi devices (default off)
  - Discovers and creates entities for Decora Smart Wi-Fi switches, dimmers, fans, outlets, and GFCIs on your account (a separate Leviton product line from the LDATA/WHEM breaker panels). Leave off if you don't have any — it avoids extra API calls on every update. Can be set at initial setup or toggled later here.

- Show the load center in the sidebar (default off)
  - Adds a sidebar item that opens a full-page, interactive view of your load center(s). See [Sidebar page](panel-card.md#sidebar-page).

- Panel type and load capacity
  - Whether each load center is a main panel, with its main breaker drawn or hidden, or a sub-panel without one, and its load capacity in amps, which Leviton doesn't report. See [Panel type and load capacity](panel-card.md#panel-type-and-load-capacity).

- Sub-panels (shown with two or more load centers)
  - For a load center that is fed from a breaker in another one, the breaker that feeds it. See [Sub-panels](panel-card.md#sub-panels).

- Panel load shows (default: what the breakers add up to)
  - Whether the card's **Panel load** is the sum of the smart breakers or your Grid CT clamp's reading, split into monitored and unmonitored. See [Panel load](panel-card.md#panel-load-what-the-breakers-add-up-to-or-the-grid).

- Metered breaker ratings (shown with Leviton Metering Accessories)
  - The real size of a standard breaker that Metering Accessories meter, which Leviton doesn't store. See [Breakers that Metering Accessories meter](panel-card.md#breakers-that-metering-accessories-meter).

- Energy Tracking Mode (LDATA panels only, default Auto)
  - LDATA hubs report breaker energy in one of two ways: some (seen on a DAU) send the kWh used in the last hour, with now and then the lifetime total; others send a lifetime counter.
  - Auto: a panel uses its lifetime counters until its values show they are hourly deltas (they drop again and again, which a lifetime counter never does, in 3 different hours). This can take most of a day: a quiet panel shows no drops, so it takes loads switching on and off. Drops count for 7 days, and a restart or reload of the integration (saving its options reloads it) before the switch starts the count over. From then on its consumption energy comes from an hourly ledger that also fills missed hours from the Leviton energy history. The Lifetime and Daily sensors continue from where they were, and add the energy the ledger booked in the hours before the switch that they had not counted. The result is remembered across restarts and shown in the diagnostics (`energy_tracking`).
  - Hourly deltas: always use the hourly ledger. Lifetime counter: never use it (the behaviour before the ledger existed).
  - On a DAU, or another hub you know sends hourly deltas, choose Hourly deltas to skip the wait.
  - On a panel that follows the ledger, energy appears about an hour late: each hour is booked from the hub's report at the start of the next. The Daily sensors start a new day at 01:00 instead of 00:00, when the last hour of the day has arrived. A breaker's Import sensors count only breakers set as Solar in the Leviton app.
  - WHEM panels ignore this setting.
- Gap Handling and Gap Threshold (mins)
  - For panels where the daily energy is worked out from power over time: how a breaker's Daily energy counts a gap with no data. **Skip** (the default) adds nothing for the gap, **Extrapolate** assumes the last known power continued, and **Average** uses the mean of the last power and the one when data returned. The threshold (1-30 minutes) is how long without data counts as a gap.

- Log General Integration Errors
  - Integration crashes or web errors

- Log Data Value Warnings (Spikes/Resets)
  - Outputs warnings of data inconsistencies from Leviton to the log

- Log Raw WebSocket String
  - Log the exact, unparsed JSON string received directly from the Leviton WebSocket (WARNING: Contains unredacted tokens/IDs).
  
- Log All Parsed Data
  - Log the complete parsed data dictionary (after redaction) that the integration retains from the API/WebSocket.

- Enable Specific Field Logging
  - Outputs any specified field to the log. Enter the field names under **Fields to Log**, separated by commas. The field names can be seen by briefly enabling **Log All Parsed Data** and looking in the log.

<img width="548" height="914" alt="options" src="https://github.com/user-attachments/assets/4d756e48-0c5e-4a97-8a2f-073d1a97f563" />

## Energy sensors

The energy sensors report kWh with the `energy` device class and the `total_increasing` state class, so Home Assistant offers them under **Settings > Dashboards > Energy**. The Daily sensors start again at 0 each day.

## Actions

Two actions, under **Developer tools > Actions** or in automations, repair energy sensors after a hub reset or a bad reading. Both write what they did, and the values before and after, to the Home Assistant log.

- **Reset energy sensor baseline** (`ldata.reset_energy_baseline`): resets one stuck energy sensor. Choose the sensor under **Entity**. A lifetime sensor (Consumption or Import) accepts the next reading from Leviton, and a Daily sensor starts again from the current readings. **New value in kWh** forces a value instead, and **Hardware Baseline in kWh** sets the counter reading a Daily sensor counts from.
- **Reset all panel energy sensors** (`ldata.reset_panel_energy`): resets every Daily and lifetime energy sensor of one WHEM panel at once. Use it after a panel factory reset, when all its energy counters drop to zero together. Under **Panel device**, choose any device of that panel: the panel, one of its breakers or a CT clamp.

A sensor on an LDATA panel that follows the hourly ledger (see **Energy Tracking Mode**) is handled differently by both actions. Its Lifetime sensor has nothing to reset, because the ledger is built from hourly values that a panel reset does not change, and the log says so. Its Daily sensor is set to the ledger's total for the day instead of starting again from zero.

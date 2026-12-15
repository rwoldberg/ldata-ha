# Leviton LDATA for Home Assistant

Monitor and control Leviton smart breakers through your [My Leviton](https://my.leviton.com/) account, with LDATA and LWHEM hubs. It also supports **Decora Smart Wi-Fi** switches, dimmers, fans, outlets and GFCI outlets on the same account (optional, [see below](#decora-smart-wi-fi-support)).

[![Latest release](https://img.shields.io/github/v/release/rwoldberg/ldata-ha)](https://github.com/rwoldberg/ldata-ha/releases)
[![Home Assistant 2026.8 or newer](https://img.shields.io/badge/Home%20Assistant-2026.8%2B-41BDF5?logo=homeassistant&logoColor=white)](#installation)
[![Total downloads](https://img.shields.io/github/downloads/rwoldberg/ldata-ha/total?label=downloads)](https://github.com/rwoldberg/ldata-ha/releases)
[![Tests](https://github.com/rwoldberg/ldata-ha/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/rwoldberg/ldata-ha/actions/workflows/tests.yml)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/panel-card-dark.png">
    <img width="380" alt="The panel card: a 40-space main panel with its main breaker, live readings above the door, and a tripped breaker in red" src="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/panel-card-light.png">
  </picture>
</p>

<p align="center"><em>The included panel card, shown with example data from a made-up house.</em></p>

## 🙌 A huge thank you to kedube

> **The realistic panel design is the work of [kedube](https://github.com/rwoldberg/ldata-ha/pulls?q=is%3Apr+state%3Aclosed+author%3Akedube).** The card that looks like the load center on your wall, with its cover, dead front and every breaker in its real space, exists because of them, right down to the Blender script that renders it.
>
> They also brought the sidebar page, sub-panel links, 20 translations, the main breaker and load capacity settings, and a long run of fixes for reliability, privacy and sign-in.
>
> **Thank you, kedube!** [See their pull requests →](https://github.com/rwoldberg/ldata-ha/pulls?q=is%3Apr+state%3Aclosed+author%3Akedube)

## Contents

- [Features](#features)
- [Panel Card (Lovelace)](#panel-card-lovelace)
- [Installation](#installation)
  - [Home Assistant 2026.11 or newer: Marketplace](#home-assistant-202611-or-newer-marketplace)
  - [Home Assistant 2026.10 or older: HACS](#home-assistant-202610-or-older-hacs)
  - [Manual install](#manual-install)
- [Setup](#setup)
- [What the integration creates](#what-the-integration-creates)
- [Options](#options)
- [Firmware Update Notifications](#firmware-update-notifications)
- [Decora Smart Wi-Fi Support](#decora-smart-wi-fi-support)
- [Languages](#languages)
- [Troubleshooting](#troubleshooting)
- [Known issues](#known-issues)
- [Support](#support)

## Features

- **Live readings and energy** for each load center, breaker and CT clamp, ready for Home Assistant's Energy dashboard.
- **A panel card** that looks like your panel on the wall, on a dashboard or as its own sidebar page.
- **Breaker control and Identify** (both off by default): switch breakers, or blink a breaker's LED to find it.
- **Sub-panels, load capacity, Metering Accessories, and grid and solar** readings on the card.
- **Firmware update notifications** for your panel and Decora devices.
- **Decora Smart Wi-Fi devices** on the same account: lights and dimmers, fans, switches, outlets and GFCI outlets, controlled and updated in real time ([details](#decora-smart-wi-fi-support), off by default).
- **Translated** setup dialogs and card (see [Languages](#languages)).

## Panel Card (Lovelace)

A custom card assembled from ray-traced images of a Leviton load center and its breakers. It finds your breakers by itself, shows each circuit's live power, and opens a detail sheet for any breaker. Most setups have nothing to install: add it to a dashboard with **+ Add Card > LDATA Panel Card**, or turn on **Show the load center in the sidebar**.

<p align="center">
  <img width="380" alt="A breaker's detail sheet: a GFCI breaker that tripped on a ground fault, with its controls, live readings, energy, protection and diagnostics" src="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/panel-card-breaker-sheet.png">
  <img width="300" alt="The panel card on a phone, with shorter circuit labels" src="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/panel-card-phone.png">
</p>

<p align="center">
  <img width="720" alt="The sidebar page showing a sub-panel on its own tab, with a Fed from link back to the main panel and its load shown against the feeding breaker" src="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/sidebar-page.png">
</p>

**[Read the panel card guide](https://github.com/rwoldberg/ldata-ha/blob/main/docs/panel-card.md)**: [card options](https://github.com/rwoldberg/ldata-ha/blob/main/docs/panel-card.md#add-the-card-to-a-dashboard), [panel load from the grid](https://github.com/rwoldberg/ldata-ha/blob/main/docs/panel-card.md#panel-load-what-the-breakers-add-up-to-or-the-grid), [sub-panels](https://github.com/rwoldberg/ldata-ha/blob/main/docs/panel-card.md#sub-panels), [Metering Accessories](https://github.com/rwoldberg/ldata-ha/blob/main/docs/panel-card.md#breakers-that-metering-accessories-meter), [load capacity](https://github.com/rwoldberg/ldata-ha/blob/main/docs/panel-card.md#panel-type-and-load-capacity) and the [sidebar page](https://github.com/rwoldberg/ldata-ha/blob/main/docs/panel-card.md#sidebar-page).

## Installation

Requires **Home Assistant 2026.8 or newer** and a [My Leviton](https://my.leviton.com/) account with your LDATA or LWHEM hub. Home Assistant 2026.11 replaced HACS with a built-in **Marketplace**, so the steps depend on your version.

### Home Assistant 2026.11 or newer: Marketplace

[![Open your Home Assistant instance and open a repository in the Marketplace.](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=rwoldberg&repository=ldata-ha&category=integration)

Select the button above, or add the repository by hand:

1. Go to **Settings** > **Marketplace** (administrators only).
2. Select **Add from link** in the upper-right corner.
3. Under **GitHub link**, enter `rwoldberg/ldata-ha` (or `https://github.com/rwoldberg/ldata-ha`) and select **Add**. If it asks for a **Type**, choose **Integration** and select **Add** again.
4. Open the repository's page, accept the community-content risk notice if asked, and select **Install**.
5. Restart Home Assistant.

Adding a custom repository needs a GitHub connection: the Marketplace asks you to connect with GitHub's device sign-in the first time. It only reads public information.

If you used HACS before updating to 2026.11, you don't need to do anything: Home Assistant moves HACS and everything installed with it, including this integration, to the Marketplace when it starts after the update.

### Home Assistant 2026.10 or older: HACS

HACS can't be installed on Home Assistant 2026.11 or newer. On older versions, use [HACS](https://hacs.xyz/):

1. Navigate to the HACS add-on
2. Select 'Custom Repositories'
3. Add 'https://github.com/rwoldberg/ldata-ha' as the repository and 'Integration' as the Category
4. Restart Home Assistant

### Manual install

Download the latest version from the [releases page](https://github.com/rwoldberg/ldata-ha/releases), copy its `custom_components/ldata` folder into your Home Assistant `custom_components` folder, and restart Home Assistant.

## Setup

[![Open your Home Assistant instance and start setting up LDATA.](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=ldata)

Select the button above, or go to **Settings > Devices & Services**, select **+ Add Integration** and search for `LDATA`. You will be asked for:

- your my.leviton.com username and password
- your two-factor code, if you use one
- which residences to set up, if your account has more than one

The same form offers breaker control, Identify, Decora, the sidebar page and 120/208V service. All can be changed later under [Options](#options).

<img width="450" alt="Configure LDATA from Home Assistant" src="https://user-images.githubusercontent.com/2048887/220187938-142446b6-81f9-491f-a880-b54f5ec33591.png">

## What the integration creates

Each load center, breaker and CT clamp becomes its own device, and the breakers and CT clamps are linked to their load center. Entity names start with the device's name (for example "Kitchen Watts"). Which entities appear depends on your hardware, firmware and options.

| Device | Entities |
|---|---|
| Load center | Cloud Connected, Over Voltage and Under Voltage alarms, Watts and Amps (and the same per leg, with Volts and Frequency), Daily Consumption, Daily Import, Wi-Fi Signal, firmware Update |
| Breaker | Status, Over Current, Over Voltage and Under Voltage alarms, Watts, Amps, Consumption (lifetime), Daily Consumption, Breaker State, Operational State, BLE Signal, Position, firmware Update |
| Breaker, with its option on | Breaker switch (**Allow Breaker Control**), Blink LED switch (**Allow Identify**) |
| Breaker that feeds energy back, such as Solar | Import, Daily Import |
| CT clamp | Watts, Amps, Consumption, Import, Daily Consumption, Daily Import |
| Decora device | Depends on its type: see [Decora Smart Wi-Fi](https://github.com/rwoldberg/ldata-ha/blob/main/docs/decora.md) |

The energy sensors work with **Settings > Dashboards > Energy**. See [Energy sensors](https://github.com/rwoldberg/ldata-ha/blob/main/docs/options.md#energy-sensors) and, to repair one after a hub reset, [Actions](https://github.com/rwoldberg/ldata-ha/blob/main/docs/options.md#actions).

## Options

Change these under **Settings > Devices & Services > Leviton LDATA > Configure**. The integration reloads by itself when you save. [Every option in detail](https://github.com/rwoldberg/ldata-ha/blob/main/docs/options.md#options).

| Option | Default | What it does |
|---|---|---|
| HA Inform Rate (seconds) | 60 | How often sensors are updated in Home Assistant (2 to 600) |
| 120/208V Network Service | Off | Only for a 120/208V apartment or condo service |
| Allow Breaker Control | Off | Creates a switch for each breaker |
| Allow Identify | Off | Creates a Blink LED switch for each breaker |
| Enable Decora Smart Wi-Fi devices | Off | Adds your Decora devices |
| Show the load center in the sidebar | Off | Adds the sidebar page |
| Panel load shows | Breakers' total | Or the Grid CT clamp's reading |
| Panel type and load capacity | Sub-panel, no capacity | Main breaker and how much of the capacity is in use |
| Sub-panels | Not set | Which breaker feeds each load center |
| Metered breaker ratings | Not set | Size of a breaker that Metering Accessories meter |
| Energy Tracking Mode | Auto | LDATA panels only: how breaker energy is counted |
| Gap Handling and Gap Threshold | Skip, 5 minutes | Older firmware only: what to do when data is missing |
| Logging options | Errors and data warnings on | For troubleshooting |

> [!WARNING]
> **Allow Breaker Control** lets Home Assistant switch real circuits off. Leave it off unless you need it.

## Firmware Update Notifications

Your panel and any Decora devices each get a firmware `update` entity (Settings > Devices & Services > your device) that reports when Leviton has a newer firmware version available — installing it still happens in the My Leviton app, this is detection only.

On an LWHEM, no update is offered while Leviton has recalled its current LWHEM firmware, as in the My Leviton app, unless the hub is already downloading or applying one. The version the hub has staged stays in the entity's `staged_firmware` attribute.

To get notified when one becomes available, import this blueprint and create an automation from it — it automatically covers every current and future LDATA `update.*` entity, no per-device setup required:

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fraw.githubusercontent.com%2Frwoldberg%2Fldata-ha%2Fmain%2Fblueprints%2Fautomation%2Fldata_firmware_notify.yaml)

By default it creates a persistent notification inside Home Assistant. To get a mobile push instead, set the blueprint's "Notification action" input to your device's notify action (e.g. `notify.mobile_app_your_phone`, found under Settings > Devices & Services > Mobile App > your phone).

## Decora Smart Wi-Fi Support

The integration also supports Leviton's **Decora Smart Wi-Fi** product line, a separate line of devices from the LDATA and LWHEM breaker panels, on the same My Leviton account. It is off by default, because most LDATA users have none of these and leaving it off avoids extra API calls on every update.

Turn on **Enable Decora Smart Wi-Fi devices** during setup, or later under **Settings > Devices & Services > Leviton LDATA > Configure**. Every supported device on your account is discovered automatically, with no device IDs or manual setup.

| Device | Entities |
|---|---|
| Lights and dimmers | `light` (on/off, plus brightness if it dims) |
| Fans | `fan` (on/off, plus speed if supported) |
| Switches, outlets and GFCI outlets | `switch` |
| GFCI outlets | Fault status (Protected, Fault, Test), a buzzer `switch` and a silence-alert `button` |
| Every device | Wi-Fi signal strength, connectivity and an Identify `button` |
| Dimmers and motion-capable devices | Settings such as auto-shutoff, status LED, fade rate and motion timing, where the device supports them |

Supported models include the `D2` and `DW` series (for example `D26HD`, `D2ELV`, `DW6HD`, `D215S`, `DW15S`, `D24SF`, `D2GF1`) and the `MLWSB` Wi-Fi bridge. State changes, such as flipping a physical switch, reach Home Assistant immediately. See the [full model list](https://github.com/rwoldberg/ldata-ha/blob/main/docs/decora.md#supported-decora-devices) and [what each device creates](https://github.com/rwoldberg/ldata-ha/blob/main/docs/decora.md#what-gets-created).

## Languages

The panel card, the sidebar page, the setup and options dialogs, and the integration's two actions are translated into:

Chinese (Simplified and Traditional), Czech, Danish, Dutch, English, Finnish, French, German, Hungarian, Italian, Norwegian Bokmål, Polish, Portuguese (Portugal and Brazil), Romanian, Russian, Spanish (Spain and Latin America), Swedish and Ukrainian.

These are the languages of the countries where Home Assistant is used most, covering roughly 94% of installations that report to [Home Assistant Analytics](https://analytics.home-assistant.io/). Everything follows the language in your Home Assistant profile; any other language gets English.

Entity names (for example "Kitchen Watts") stay in English. The panel card finds each breaker's entities by those names, so translating them would break existing dashboards and automations.

To add or correct a language, copy `custom_components/ldata/translations/en.json` to `<language code>.json` (Home Assistant's own code, such as `ja` or `pt-BR`), translate the values and leave the keys and the `{placeholders}` as they are. Add the code to `LANGUAGES` in `tests/test_translations.py`; `python3 -m pytest tests/test_translations.py` then checks the file.

## Troubleshooting

- To report a problem, open an [issue](https://github.com/rwoldberg/ldata-ha/issues) with the integration's diagnostics: **Settings > Devices & Services > Leviton LDATA**, the three dots next to the entry, **Download diagnostics**. Account details are left out of it.
- To see what Leviton sends, turn on one of the logging options above for a short while and look in **Settings > System > Logs**.
- If an energy sensor is stuck or wrong after a hub reset, see [Actions](https://github.com/rwoldberg/ldata-ha/blob/main/docs/options.md#actions).

> [!WARNING]
> **Log Raw WebSocket String** writes your tokens and device ids to the log. Remove them before you share it.

## Known issues

These are limits of what Leviton reports.

- CT clamp and Breaker lifetime values are only available via triggering a Poll request then WS gets a update **(NOTE as of WHEM firmware v2.1.0 these lifetime values no longer function)**
- BLErssi on 2-pole breakers always 0 due to not reporting from Leviton

## Support

If this integration has been useful to you, please consider buying us a coffee.

| RWoldberg | MrToast99 |
|---|---|
| [![Buy RWoldberg a coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/RWoldberg) | [![Buy MrToast99 a coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/mrtoast99) |

See the [changelog](https://github.com/rwoldberg/ldata-ha/blob/main/CHANGELOG.md) for what's new.

---

*This is a DIY integration and is not supported or affiliated with Leviton in any way.*

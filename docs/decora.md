# Decora Smart Wi-Fi

[← Back to the README](../README.md)

Optional support for Leviton's **Decora Smart Wi-Fi** product line — a separate line of devices from the LDATA/WHEM breaker panels (switches, dimmers, fans, outlets, GFCI outlets, and Wi-Fi bridges), fetched from the same Leviton cloud account via a different API. Off by default — most LDATA users don't have any of these, and leaving it off avoids extra API calls on every update.

## Contents

- [Enabling it](#enabling-it)
- [What gets created](#what-gets-created)
- [Supported Decora devices](#supported-decora-devices)

## Enabling it

Turn on **Enable Decora Smart Wi-Fi devices** — either during initial setup, or later via **Settings > Devices & Services > Leviton LDATA > Configure**. Home Assistant will discover every supported Decora device on your account automatically; no device IDs or manual entity setup required.

## What gets created

Each Decora device becomes its own HA device, with entities depending on its type:

- **Lights & dimmers** — a `light` entity (on/off, plus brightness if the device supports dimming).
- **Fans** — a `fan` entity (on/off, plus speed if supported).
- **Switches, outlets, and GFCI outlets** — a `switch` entity.
- **GFCI outlets specifically** — an additional fault-status `binary_sensor` and `sensor` (Protected/Fault/Test), plus a buzzer enable/disable `switch` and a silence-alert `button`.
- **Every device** — a Wi-Fi signal strength `sensor`, a connectivity `binary_sensor`, and an identify `button` (blinks the device's LED so you can find it physically).
- **Dimmable/motion-capable devices** — config `select` entities for things like auto-shutoff time, status LED behavior, fade rate, and motion sensor timing/mode, where the device reports support for them.

Devices update in real time over the same WebSocket connection used for breaker/panel data, so state changes (e.g. flipping a physical switch) reflect in HA immediately.

## Supported Decora devices

| Type | Models |
|---|---|
| Controllers | `D2SCS`, `DW4BC` |
| Fans | `D24SF`, `DW4SF` |
| GFCI Outlets | `D2GF1`, `D2GF2` |
| Lights | `D23LP`, `D26HD`, `D2ELV`, `D2MSD`, `DN6HD`, `DW1KD`, `DW3HL`, `DW6HD`, `DWVAA` |
| Motion Sensors (capability of the light above, not a separate device) | `D2MSD` |
| Outlets | `D215O`, `D215P`, `D215R`, `DW15A`, `DW15P`, `DW15R` |
| Switches | `D215S`, `D2SCS`, `DW15S`, `DN15S` |
| Wi-Fi Bridge | `MLWSB` |

If you add a new Decora device to your account, reload the integration to pick it up.

![GitHub Release](https://img.shields.io/github/v/release/rwoldberg/ldata-ha) ![GitHub Downloads (all assets, latest release)](https://img.shields.io/github/downloads/rwoldberg/ldata-ha/latest/total)  ![GitHub Downloads (all assets, all releases)](https://img.shields.io/github/downloads/rwoldberg/ldata-ha/total?label=Total%20Downloads&color=blue)


# ldata-ha
# leviton LDATA and LWHEM integration for Home Assistant (https://my.leviton.com/)

This is a Home Assistant integration for the LDATA and LWHEM hubs for Leviton's smart breakers. It can also optionally discover and control Decora Smart Wi-Fi devices (switches, dimmers, fans, outlets, GFCIs) on the same account — see [Decora Smart Wi-Fi Support](#decora-smart-wi-fi-support) below.

<br>

If this integration has been useful to you, please consider chipping in and buying us a coffee!

RWoldberg
[!["Buy Me A Coffee"](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/RWoldberg)

MrToast99
[!["Buy Me A Coffee"](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/mrtoast99)

## Install

Requires Home Assistant 2026.8 or newer. Install through the Home Assistant **Marketplace** (Home Assistant 2026.11 or newer), through **HACS** (2026.10 or older), or by hand. See [Installation](#installation) below. Once the integration is installed go to your integrations and follow the configuration options to specify the below:

- Username (my.leviton.com Username)
- Password (my.leviton.com Password)
- 2FA (If Enabled)

## Installation

Home Assistant 2026.11 replaced HACS with a built-in **Marketplace**, so the steps depend on your Home Assistant version.

### 1. Install the integration

#### Home Assistant 2026.11 or newer: Marketplace

[![Open your Home Assistant instance and open a repository in the Marketplace.](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=rwoldberg&repository=ldata-ha&category=integration)

Select the button above, or add the repository by hand:

1. Go to **Settings** > **Marketplace** (administrators only).
2. Select **Add from link** in the upper-right corner.
3. Under **GitHub link**, enter `rwoldberg/ldata-ha` (or `https://github.com/rwoldberg/ldata-ha`) and select **Add**. If it asks for a **Type**, choose **Integration** and select **Add** again.
4. Open the repository's page, accept the community-content risk notice if asked, and select **Install**.
5. Restart Home Assistant.

Adding a custom repository needs a GitHub connection: the Marketplace asks you to connect with GitHub's device sign-in the first time. It only reads public information.

If you used HACS before updating to 2026.11, you don't need to do anything: Home Assistant moves HACS and everything installed with it, including this integration, to the Marketplace when it starts after the update.

#### Home Assistant 2026.10 or older: HACS

HACS can't be installed on Home Assistant 2026.11 or newer. On older versions, use [HACS](https://hacs.xyz/):

1. Navigate to the HACS add-on
2. Select 'Custom Repositories'
3. Add 'https://github.com/rwoldberg/ldata-ha' as the repository and 'Integration' as the Category
4. Restart Home Assistant

<img width="450" alt="Select Custom Repositories " src="https://user-images.githubusercontent.com/2048887/220187592-3c88bb8f-fd4f-412f-aebe-6c8202bb552c.png">

<img width="450" alt="Add ldata-ha" src="https://user-images.githubusercontent.com/2048887/220187501-0f339218-4b07-4ee1-9e75-81c1f3f55e3f.png">

#### Manual install

Download the latest version from the [releases page](https://github.com/rwoldberg/ldata-ha/releases), copy its `custom_components/ldata` folder into your Home Assistant `custom_components` folder, and restart Home Assistant.

### 2. Configure via Home Assistant

1. Navigate to Home Assistant Settings > Devices & Services
2. Click `+ Add Integration`
3. Search for `LDATA`
4. Complete the guided configuration

<img width="450" alt="Configure LDATA from Home Assistant" src="https://user-images.githubusercontent.com/2048887/220187938-142446b6-81f9-491f-a880-b54f5ec33591.png">


## What the integration creates

Each load center, breaker and CT clamp becomes its own device in Home Assistant, and the breakers and CT clamps are linked to their load center. Entity names start with the device's name (for example "Kitchen Watts"). Which entities appear depends on your hardware, firmware and options.

- **Load center**: Cloud Connected, Over Voltage and Under Voltage alarms, Watts and Amps (and the same per leg, with Volts and Frequency), Daily Consumption, Daily Import, Wi-Fi Signal, and a firmware Update entity.
- **Breaker**: Status, Over Current, Over Voltage and Under Voltage alarms, Watts, Amps, Consumption (lifetime), Daily Consumption, Breaker State, Operational State, BLE Signal, Position and a firmware Update entity. A Breaker switch needs **Allow Breaker Control**, and a Blink LED switch needs **Allow Identify** (see [Options](#options)). Import and Daily Import appear only for breakers that feed energy back, such as a Solar breaker.
- **CT clamp**: Watts, Amps, Consumption, Import, Daily Consumption and Daily Import.
- **Decora devices**: see [Decora Smart Wi-Fi Support](#decora-smart-wi-fi-support).

The energy sensors report kWh with the `energy` device class and the `total_increasing` state class, so Home Assistant offers them under **Settings > Dashboards > Energy**. The Daily sensors start again at 0 each day.

## Panel Card (Lovelace)

A custom Lovelace card that shows your panel as it looks on the wall. It isn't a drawing: the card is assembled from ray-traced images of a Leviton load center and its breakers, modeled from Leviton's own product photos. You get the white cover with its embossed door surround, the dead front, and every breaker in its real space.

<p align="center">
  <img width="400" alt="The panel card on a light dashboard: a 40-space main panel with its main breaker, live readings above the door, and a tripped breaker in red" src="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/panel-card-light.png">
  <img width="400" alt="The same panel card on a dark dashboard" src="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/panel-card-dark.png">
</p>

*Example data: a made-up house, shown with a 200 A main breaker, a Grid and a Solar CT clamp, a sub-panel fed from position 21 (the blue label), a breaker tripped by a ground fault and a few switched off.*

Features:
- Auto-discovers breakers for a panel via Home Assistant's device registry — no manual entity list to maintain.
- Sized to your panel: a 20-space panel shows 10 rows, a 42-space panel 21. Breakers keep their true proportions at any card width and the circuit labels take the rest. On a phone the labels drop the amp reading and rating (both still in the breaker's details) so circuit names stay readable.
- Breakers show what the hardware shows, following Leviton's own handle and LED table: a green handle window when on, a white one with the handle switched over when turned off by hand, red with the handle centered when tripped. A breaker switched off remotely keeps its green handle and lights its "OFF" LED, as the real one does. Gen 1 smart breakers are drawn as they look: no "OFF" LED, their LEDs in a light strip down the seam, and on a plain one a single unlabelled LED that blinks when you identify the breaker (a protected one blinks its AF and GF LEDs). Switched off remotely, they show as tripped, because that is how Leviton switches them off.
- AFCI, GFCI and dual function (AFCI/GFCI) breakers are drawn as they are, with their `AF` and `GF` LEDs and an `OFF/TEST` handle. When a breaker trips, its label says why (ground fault, arc fault, overload, short circuit) and the card lights the LED the real breaker lights for that cause: `GF` for a ground fault, `AF` for an arc fault. A breaker that reports a fault in itself (a failed self-test, end of life or a GFCI error, on either pole of a 2-pole breaker) is drawn tripped with those LEDs flashing fast, and its label says it needs service, as Leviton's app does. The LEDs blink at the rates in Leviton's spec sheets, which differ slightly between Gen 1 and Gen 2 breakers. The kind of breaker is read from its Leviton model number, so there is nothing to set up.
- Left/right column placement and space numbering match the physical panel (odd positions left, even positions right). 2-pole (240V) breakers span both of their positions with the single handle where Leviton puts it, open spaces show filler plates, and non-smart breakers are shown as standard Leviton breakers.
- Panel mounting orientation (normal vs. rotated 180°) is auto-detected from Leviton's own data, as set in the My Leviton app — no config needed unless you want to force an orientation.
- Each circuit is labeled beside the door with its name, live power and current. The line under a label fills to show how close the circuit runs to its rating (amber above 50%, red above 80%). Over-current, over-voltage, under-voltage and fault alarms turn the label red.
- Click a breaker's rocker to switch it. The card asks for confirmation first and shows the breaker as switching until Leviton confirms the change. Needs **Allow Breaker Control** in the integration options.
- Click a label, or anywhere else on a breaker, for its detail sheet: on/off control, Identify (Blink LED), live power, current and load, today's and lifetime energy, every alarm, the raw breaker state and last change reason, Bluetooth signal, model, firmware and serial number. Each row opens Home Assistant's own dialog (with history) for that entity, and, for administrators, **Device page** goes to the breaker's device.
- Gen1 breakers can be tripped remotely but not reset remotely — trying to turn one on explains that instead of sending a command that would do nothing.
- Above the door, the cover shows the panel's load, each leg's voltage and current, line frequency, today's energy and your CT clamps (e.g. Grid, Solar), with pilot lights for the cloud connection, Wi-Fi signal, and a firmware update when one is available. While the panel is offline, or Leviton can't be reached, the cover says so, and each breaker is shown where it last was: the card keeps the panel's layout in the browser, so it can draw it even then.
- Knows your sub-panels once you say which breaker feeds each one (see [Sub-panels](#sub-panels)): the feeding breaker shows the sub-panel's live Watts/Amps, clicking it opens the sub-panel, and the sub-panel's header shows how much of that breaker it uses.
- Follows your theme: with a dark theme the panel is shown under dimmer lighting.
- Speaks your language: the card's texts follow the language set in your Home Assistant profile (see [Languages](#languages)).
- Can also be a page of its own in Home Assistant's sidebar, with no dashboard to set up (see [Sidebar page](#sidebar-page)).

<p align="center">
  <img width="380" alt="A breaker's detail sheet: a GFCI breaker that tripped on a ground fault, with its controls, live readings, energy, protection and diagnostics" src="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/panel-card-breaker-sheet.png">
  <img width="300" alt="The panel card on a phone, with shorter circuit labels" src="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/panel-card-phone.png">
</p>

*A breaker's detail sheet (left) and the card at phone width (right).*

### 1. Install the card file

Nothing to do here for most setups — the integration serves the card directly from its own `custom_components/ldata/www/` folder and registers it as a Lovelace resource automatically, so there's no file to copy and no manual "Add Resource" step. Just make sure Home Assistant has been **restarted** (not just reloaded) after installing or updating the integration. The registration runs at startup, and after an update it points browsers at the new card, so no hard refresh is needed. The card's images are served from the same folder, so there is nothing else to install.

If your dashboard is in legacy YAML mode (not the default UI/storage mode), auto-registration doesn't apply and you'll need to add the resource manually: URL `/ldata_static/ldata-panel-card.js`, type **JavaScript Module**. Use that exact URL rather than a copy of the file somewhere else, so the card can find its images next to it. After an update, a hard browser refresh (Ctrl+Shift+R / Cmd+Shift+R) picks up the new card.

### 2. Add the card to a dashboard

1. Edit a dashboard, click **+ Add Card**, and choose **LDATA Panel Card**. It picks your panel automatically; if you have more than one, choose the panel in the card's editor, where the options below can also be set.
2. Or choose **Manual** and use the YAML below, filling in `device_id` with your panel's device (find it under **Settings > Devices & Services > Devices**, click your LDATA/LWHEM panel — not a breaker — and copy the device ID from the page URL).

```yaml
type: custom:ldata-panel-card
device_id: <panel device id>
title: "Main Panel"        # optional, defaults to the device's name
show_power: true           # optional, live Watts/Amps on each circuit label
show_alarms: true          # optional, flag over-current/over-voltage/under-voltage alarms
toggle: true               # optional, let each breaker's rocker switch it (needs Allow Breaker Control)
confirm: true              # optional, ask before switching a breaker
show_panel_info: true      # optional, the panel's own readings above the door
panel_load: auto           # optional, what the header's big number shows: auto (as set in the integration's options, the default), monitored (what the breakers add up to) or grid (see Panel load, below)
appearance: auto           # optional, auto (follow theme), light, or dark (dimmed lighting)
# load_capacity: 200       # optional, what this load center can carry, in amps: the header shows how much of it is in use, and a main panel's main breaker is drawn with it as its rating (Leviton doesn't report it); overrides the capacity set under Panel type and load capacity in the integration's options. The first test builds called it main_breaker, which still works
# rotate_180: true         # optional override — only set this if auto-detected orientation is wrong
```

If you have multiple panels, add one card per panel, each with its own `device_id`.

#### Panel load: what the breakers add up to, or the grid

By default the header's **Panel load** is the sum of the smart breakers' readings. A breaker that isn't a smart one, which the card labels *Unmonitored*, adds nothing to it, and neither does a sub-panel behind one, so with such breakers the number is lower than what the panel really draws.

If you have a Grid CT clamp, you can make **Panel load** the clamp's reading, which counts every circuit. It goes below zero while you export. The clamp's own cell makes way for two others: **Monitored**, the breakers' sum, and **Unmonitored**, the rest (the grid reading less the monitored load, never below 0 W). The small amps reading beside the big number is left out, because it is the legs' own current. Other clamps, such as Solar, keep their cells, and a panel without a Grid clamp keeps showing the breakers' sum.

**Which clamp is used.** The one Leviton types as the grid. Without one, a clamp with **Grid** in its name. Without that, the load center's one clamp typed as a sub-panel, which is how an LWHEM in a sub-panel reports the clamp on its own feed; **Grid power** then means what feeds that sub-panel. This last rule is not used for a load center whose **Panel type** is set to Main, and not when there are two such clamps: rename the device of the one you mean so that it has **Grid** in its name. A clamp Leviton types as solar is never used.

**Solar on a smart breaker.** Set that breaker's **Circuit Type** to **Solar** in the My Leviton app (the breaker's details on the card show what it is set to). The clamp reads what is left after the solar, so the header then shows a third cell, **Solar**, the watts those breakers feed in; **Monitored** is the other breakers' load, plus anything a solar breaker draws; and **Unmonitored** is the grid reading plus Solar, less Monitored. A breaker that feeds another load center or a garage with solar of its own counts the same way if it is typed Solar. Solar on a breaker that isn't a smart one, or wired through a breaker but not typed Solar, can't be told apart, and the split is then wrong.

The load center's **Watts** and **Amps** sensors, per leg too, are its load whatever **Panel load shows** says: a solar breaker is counted only while it draws power. So the breakers' total (the default), the leg amps and the share of the load capacity leave production out. A breaker has to be typed **Solar** for this.

You can change it in three places:

- **The gear in the card's header**, if you are an administrator. It opens a **Settings** sheet with **Panel load shows**. Make your choices, then press **Save**: the sheet says **Saved.** and the card follows at once, without reloading the integration. This is the way to set it on the [sidebar page](#sidebar-page), which has no card settings of its own. If the integration has just been updated, restart Home Assistant first, or the sheet says so instead of saving. With **Grid power** chosen but no Grid CT clamp found for the load center, the sheet says so too, and the panel keeps showing the breakers' total. The same sheet also sets the load center's own type, capacity and feeder (see [Sub-panels](#sub-panels) and [Panel type and load capacity](#panel-type-and-load-capacity)).
- **Panel load shows** in the integration's options (**Settings > Devices & services > Leviton LDATA > Configure**). It is one setting for the whole Leviton account: every card, the sidebar page and every load center of the account follow it.
- **`panel_load`** on a single card (in YAML, or **Panel load shows** in the card's editor): `grid` or `monitored` for that card only, which wins over the integration's setting; `auto`, the default, follows it. The sheet says so when a card has a setting of its own.

### Showing live CT (Grid/Solar) Watts and Amps above the panel card

The card already shows each CT clamp's live power above the door. If you'd also like those readings as their own tiles or trend graphs, add standard Home Assistant cards above the panel card using your CT clamp's own sensors. Each CT is its own device, named after its usage type (e.g. "Grid", "Solar") — find its Watts/Amps entity IDs under **Settings > Devices & Services > Devices**, click the CT device (linked under your panel), and copy them from its Sensors tab.

```yaml
cards:
  - type: horizontal-stack
    cards:
      - type: tile
        entity: sensor.grid_watts
        name: Grid Power
      - type: tile
        entity: sensor.grid_amps
        name: Grid Current

  # If your panel also has a Solar CT, add a second row the same way:
  # - type: horizontal-stack
  #   cards:
  #     - type: tile
  #       entity: sensor.solar_watts
  #       name: Solar Power
  #     - type: tile
  #       entity: sensor.solar_amps
  #       name: Solar Current

  - type: custom:ldata-panel-card
    device_id: <panel device id>
    title: "Main Panel"
```

A `glance` card is a more compact alternative to the `tile`/`horizontal-stack` pair above:

```yaml
  - type: glance
    title: Grid
    entities:
      - entity: sensor.grid_watts
        name: Power
      - entity: sensor.grid_amps
        name: Current
```

Or use `sensor` cards with `graph: line` if you'd rather see a trend line under each value instead of just the live number:

```yaml
  - type: horizontal-stack
    cards:
      - type: sensor
        graph: line
        entity: sensor.grid_watts
        name: Grid Power
      - type: sensor
        graph: line
        entity: sensor.grid_amps
        name: Grid Current
```

### Doing the same for a nested/sub-panel (e.g. a panel 2)

If you have a second physical panel (a sub-panel fed from the main one) that shows up as its own device under **Settings > Devices & Services** — separate from your main panel — the integration treats it exactly the same as the main panel: its own breakers, its own CT clamp(s) if it has any, and its own `device_id`. There's nothing "nested" about it structurally, so just repeat the exact same pattern with that panel's own `device_id` and its own CT entity IDs:

```yaml
cards:
  # Main panel
  - type: horizontal-stack
    cards:
      - type: tile
        entity: sensor.grid_watts
        name: Grid Power
      - type: tile
        entity: sensor.grid_amps
        name: Grid Current
  - type: custom:ldata-panel-card
    device_id: <main panel device id>
    title: "Main Panel"

  # Panel 2 (sub-)panel — same pattern, its own device_id and CT entities
  - type: horizontal-stack
    cards:
      - type: tile
        entity: sensor.Panel_2_grid_watts
        name: Panel2 Grid Power
      - type: tile
        entity: sensor.Panel_2_grid_amps
        name: Panel 2 Grid Current
  - type: custom:ldata-panel-card
    device_id: <Panel 2 panel device id>
    title: "Panel 2 Panel"
```

If the sub-panel doesn't have its own CT clamp, it won't have a "Grid Power"-style entity of its own — in that case the closest equivalent is the Watts/Amps of whichever breaker on the main panel feeds power to it (every smart breaker has its own Watts/Amps sensors, same as any other breaker).

### Sub-panels

Leviton reports each load center separately; nothing in its data says that one of them is a sub-panel fed from a breaker in another. Tell the integration once and every panel card uses it, on a dashboard and on the [sidebar page](#sidebar-page) alike:

1. Open **Settings > Devices & Services > Leviton LDATA > Configure** and expand **Sub-panels**. The section is there when the integration has found two or more load centers.
2. Each load center has a field under its name. For a sub-panel, choose the breaker in the other load center that feeds it (listed as *load center · position · breaker name*). Leave the others on **Not fed from another load center**.
   If that breaker isn't a smart breaker, also enter its size in the field below, ending in **(Amps)**: Leviton knows a smart breaker's rating but not a dumb one's.
3. Save. The link shows at once, without a reload or a restart.

Or, on a panel card, open the **gear** in the header (administrators only) and, under **This load center**, choose what feeds it in **Fed from**, and its size under **Feeding breaker size (A)** if it isn't a smart breaker. It sets the same options for that one load center, with the same rules: a breaker can feed only one load center, and load centers can't feed each other in a circle. Press **Save** to apply your choices; a refused one is named and stays in the sheet for you to change.

What you get:

- A **"dumb" (non-smart) feeder breaker** has no monitoring data of its own. Linked, its label shows the sub-panel's live Watts/Amps instead, printed in blue after a "↳", so it reads at a glance as "feeds another panel" rather than "just unmonitored". The amps are the sub-panel's busier leg, which is what that pole of the feeder carries. With the feeder's size given, the label shows its rating and a load bar, like any other circuit. Clicking it opens the sub-panel.
- A **smart feeder breaker** stays a breaker, with its own readings and rocker. Its detail sheet gains a **Feeds *sub-panel*** row that opens the sub-panel.
- With the feeder's rating known (a smart feeder's own, or the size you entered), the sub-panel's header shows how much of it is in use under **Panel load**, e.g. *16% of 100 A*, with the same colors as the circuit bars. It is the busier leg's current against the feeder's rating. A load center shows the same against its load capacity once you give it (see [Panel type and load capacity](#panel-type-and-load-capacity)); a sub-panel with both uses the smaller.
- On a dashboard the sub-panel opens in a popup; on the sidebar page it opens the sub-panel's own tab.

A load center has one feed and a breaker feeds one load center. A sub-panel can feed another sub-panel, but two load centers cannot feed each other.

#### Per-card extras in YAML

The card's own `sub_panels` option still works. It adds to what is set in the integration's options, and wins for the same breaker, so it is the place for the two things the integration does not ask about (a dumb breaker's rating, and a dashboard view to open instead of the popup). A card can also link a breaker that way with nothing set in the options:

```yaml
type: custom:ldata-panel-card
device_id: <main panel device id>
sub_panels:
  - breaker_position: 9                    # the dumb breaker's slot number (printed beside it on the panel)
    panel_device_id: <sub-panel device id>  # find under Settings > Devices & Services > Devices, same as device_id above
    rating: 50                             # optional — see below
```

Add one entry per breaker — a single card can link more than one, e.g. if a panel has two breakers each feeding a different sub-panel. `panel_device_id` can be left out for a breaker that is already linked in the integration's options.

Leviton's API never reports a rating for a dumb breaker (it's not a smart device, so there's no data on it at all) — if you know the breaker's own max amp rating (e.g. it's a 50A double-pole feeding the sub-panel), add `rating` and it shows on the label the same way a smart breaker's does.

Clicking the linked breaker opens that sub-panel's own full breaker layout right there in a popup — a live, independent `ldata-panel-card` for the sub-panel's `device_id`, with nothing more to configure than what's already in the entry above. It is shown with this card's settings (`toggle`, `confirm`, `show_power`, `show_alarms`, `show_panel_info` and `appearance`). Close it with ✕, Escape, or by clicking outside it.

If you'd rather leave this card entirely and jump to a real dashboard view instead — say the sub-panel already has its own `ldata-panel-card` on some other dashboard — add `view_path` with the URL path to it (open that dashboard/view in your browser and copy the path after the domain, e.g. `/lovelace/DASHBOARD_NAME`) and it replaces the popup with a normal page navigation:

```yaml
sub_panels:
  - breaker_position: 9
    panel_device_id: <sub-panel device id>
    view_path: /lovelace/DASHBOARD_NAME   # optional override — see above
```

There's no registry mapping a device id to "the dashboard view showing its card" — a device can appear on any number of dashboards or none — so this can't be auto-detected; the popup is the default precisely because it needs nothing beyond `panel_device_id`, and `view_path` only takes effect once you set it explicitly.

#### Breakers that Metering Accessories meter

A standard breaker that Leviton Metering Accessories (LSBMA) meter has no device of its own: each accessory is a breaker device, one for each pole. The panel card draws the two of them as the one breaker they meter, in its own position and as a 2-pole breaker, and adds their readings up: its label shows the power of both poles and the mean of their currents, and its detail sheet adds up their energy, with what each pole reads beneath each total, and lists both accessories' own entities as **First pole** and **Second pole**. Each accessory is still a device of its own, with its own entities.

Leviton stores no rating for that breaker. The accessories report their own 125 A, which says nothing about it, so the card prints none. To print the real size:

1. Open **Settings > Devices & Services > Leviton LDATA > Configure** and expand **Metered breaker ratings**.
2. In the field ending in (Amps) named after the breaker (its load center, its slot numbers and its name), enter its size in amps.

Every card shows it, on a dashboard and on the sidebar page alike. A card of its own can also set it, in YAML, which wins over the options, and works for any breaker, including an unmonitored one:

```yaml
type: custom:ldata-panel-card
device_id: <panel device id>
breaker_ratings:
  - breaker_position: 9   # the slot number printed beside the breaker
    rating: 100           # amps
```

### Panel type and load capacity

Leviton doesn't report what a load center can carry either. Give each load center's type and capacity once, and every panel card shows how much of it is in use under **Panel load**, e.g. *40% of 200 A*, on the [sidebar page](#sidebar-page) and on dashboard cards alike:

1. Open **Settings > Devices & Services > Leviton LDATA > Configure** and expand **Panel type and load capacity**.
2. In the field with the load center's name, choose its type:
   - **Main panel (main breaker)**: the card draws the main breaker with your rating printed on it, next to positions 1 and 2. That is at the top, or at the bottom of a panel whose orientation is set to flipped in the My Leviton app.
   - **Main panel (hide main breaker)**: the same panel, without the main breaker drawn.
   - **Sub-panel (no main breaker)**, the default: one fed from a main breaker by the meter, or from a breaker in another load center (see [Sub-panels](#sub-panels)). No main breaker is drawn.
3. In the field ending in **(Amps)**, enter its capacity: the main breaker's rating for a main panel, or the feeding breaker's rating for a sub-panel. Leave it empty to show neither.
4. Save. The cards show it at once, without a reload or a restart.

The gear in a panel card's header (administrators only) sets the same for that one load center, under **This load center**: **Panel type** and **Load capacity (A)**. A card's own `load_capacity` wins over it there too, and the sheet says so.

The main breaker is Leviton's 2nd Gen one (LM100-T to LM225-T). It shows as switched off when neither leg has voltage, and at the bottom of the panel it is upside down, as it is fitted there. A dashboard card's own `load_capacity` wins over the capacity set here, and its `rotate_180` over the orientation Leviton reports. The integration reads that orientation when it starts, so after changing it in the My Leviton app, reload the integration or restart Home Assistant.

<p align="center">
  <img width="400" alt="The same main panel mounted the other way up: positions 1 and 2 and the upside-down main breaker are at the bottom" src="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/panel-card-main-at-bottom.png">
</p>

*The same panel with its orientation set to flipped: positions 1 and 2 and the main breaker are at the bottom.*

## Sidebar page

The integration can add a **Load Center** item to Home Assistant's sidebar. It opens a full page with the panel card of your load center. With more than one load center, each has its own tab at the top of the page, so every panel gets the full width. There is no dashboard to create and nothing to configure on the card.

<p align="center">
  <img width="720" alt="The sidebar page showing a sub-panel on its own tab, with a Fed from link back to the main panel and its load shown against the feeding breaker" src="https://raw.githubusercontent.com/rwoldberg/ldata-ha/main/docs/images/sidebar-page.png">
</p>

*A sub-panel's tab: the header shows how much of the feeding breaker it uses, and Fed from leads back.*

It is **off by default**. Turn it on with **Show the load center in the sidebar**, either when you first set the integration up or later under **Settings > Devices & Services > Leviton LDATA > Configure**. The item appears (or disappears) as soon as you save; no restart is needed.

- The tabs are in name order, with a sub-panel right after the load center that feeds it (see [Sub-panels](#sub-panels)). Breakers are switched, and their details opened, exactly as on the dashboard card.
- Clicking a breaker that feeds a sub-panel opens that sub-panel's tab, and the sub-panel's page has a **Fed from** link back. Each tab has its own address (`/ldata/<device id>`), so the browser's back button works and a wall tablet can be left on one load center.
- On a phone, where Home Assistant doesn't allow pinch-zoom, the button at the right of the header zooms the panel to 1.5× or 2×. Swipe sideways to see the rest of the panel. The phone remembers the zoom.
- If you have more than one LDATA entry (one per residence), there is still a single sidebar item. It shows the load centers of every entry that has the option turned on.
- The item is there as soon as Home Assistant starts and stays while the integration reloads or cannot reach Leviton, so a wall tablet left on the page stays on it. Until the integration has data, the breakers show as unavailable.
- The page uses the card's defaults and the capacities under [Panel type and load capacity](#panel-type-and-load-capacity). For the card's other options (lighting and so on), add the card to a dashboard instead; both can be used at the same time.
- The item's name in the sidebar is in the language Home Assistant itself is set to (**Settings > System > General**). Home Assistant shows one name to all users, so it does not follow each user's own language the way the page does. You can hide or move the item like any other by editing the sidebar.

## Languages

The panel card, the sidebar page, the setup and options dialogs, and the integration's two actions are translated into:

Chinese (Simplified and Traditional), Czech, Danish, Dutch, English, Finnish, French, German, Hungarian, Italian, Norwegian Bokmål, Polish, Portuguese (Portugal and Brazil), Romanian, Russian, Spanish (Spain and Latin America), Swedish and Ukrainian.

These are the languages of the countries where Home Assistant is used most, covering roughly 94% of installations that report to [Home Assistant Analytics](https://analytics.home-assistant.io/). Everything follows the language in your Home Assistant profile; any other language gets English.

Entity names (for example "Kitchen Watts") stay in English. The panel card finds each breaker's entities by those names, so translating them would break existing dashboards and automations.

To add or correct a language, copy `custom_components/ldata/translations/en.json` to `<language code>.json` (Home Assistant's own code, such as `ja` or `pt-BR`), translate the values and leave the keys and the `{placeholders}` as they are. Add the code to `LANGUAGES` in `tests/test_translations.py`; `python3 -m pytest tests/test_translations.py` then checks the file.

## Decora Smart Wi-Fi Support

Optional support for Leviton's **Decora Smart Wi-Fi** product line — a separate line of devices from the LDATA/WHEM breaker panels above (switches, dimmers, fans, outlets, GFCI outlets, and Wi-Fi bridges), fetched from the same Leviton cloud account via a different API. Off by default — most LDATA users don't have any of these, and leaving it off avoids extra API calls on every update.

### Enabling it

Turn on **Enable Decora Smart Wi-Fi devices** — either during initial setup, or later via **Settings > Devices & Services > Leviton LDATA > Configure**. Home Assistant will discover every supported Decora device on your account automatically; no device IDs or manual entity setup required.

### What gets created

Each Decora device becomes its own HA device, with entities depending on its type:

- **Lights & dimmers** — a `light` entity (on/off, plus brightness if the device supports dimming).
- **Fans** — a `fan` entity (on/off, plus speed if supported).
- **Switches, outlets, and GFCI outlets** — a `switch` entity.
- **GFCI outlets specifically** — an additional fault-status `binary_sensor` and `sensor` (Protected/Fault/Test), plus a buzzer enable/disable `switch` and a silence-alert `button`.
- **Every device** — a Wi-Fi signal strength `sensor`, a connectivity `binary_sensor`, and an identify `button` (blinks the device's LED so you can find it physically).
- **Dimmable/motion-capable devices** — config `select` entities for things like auto-shutoff time, status LED behavior, fade rate, and motion sensor timing/mode, where the device reports support for them.

Devices update in real time over the same WebSocket connection used for breaker/panel data, so state changes (e.g. flipping a physical switch) reflect in HA immediately.

### Supported Decora devices

**Controllers**

    D2SCS
    DW4BC

**Fans**

    D24SF
    DW4SF

**GFCI Outlets**

    D2GF1
    D2GF2

**Lights**

    D23LP
    D26HD
    D2ELV
    D2MSD
    DN6HD
    DW1KD
    DW3HL
    DW6HD
    DWVAA

**Motion Sensors** (capability of the light above, not a separate device)

    D2MSD

**Outlets**

    D215O
    D215P
    D215R
    DW15A
    DW15P
    DW15R

**Switches**

    D215S
    D2SCS
    DW15S
    DN15S

**Wi-Fi Bridge**

    MLWSB

If you add a new Decora device to your account, reload the integration to pick it up.

## Firmware Update Notifications

Your panel and any Decora devices each get a firmware `update` entity (Settings > Devices & Services > your device) that reports when Leviton has a newer firmware version available — installing it still happens in the My Leviton app, this is detection only.

On an LWHEM, no update is offered while Leviton has recalled its current LWHEM firmware, as in the My Leviton app, unless the hub is already downloading or applying one. The version the hub has staged stays in the entity's `staged_firmware` attribute.

To get notified when one becomes available, import this blueprint and create an automation from it — it automatically covers every current and future LDATA `update.*` entity, no per-device setup required:

[![Open your Home Assistant instance and show the blueprint import dialog with a specific blueprint pre-filled.](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fraw.githubusercontent.com%2Frwoldberg%2Fldata-ha%2Fmain%2Fblueprints%2Fautomation%2Fldata_firmware_notify.yaml)

By default it creates a persistent notification inside Home Assistant. To get a mobile push instead, set the blueprint's "Notification action" input to your device's notify action (e.g. `notify.mobile_app_your_phone`, found under Settings > Devices & Services > Mobile App > your phone).

## Actions

Two actions, under **Developer tools > Actions** or in automations, repair energy sensors after a hub reset or a bad reading. Both write what they did, and the values before and after, to the Home Assistant log.

- **Reset energy sensor baseline** (`ldata.reset_energy_baseline`): resets one stuck energy sensor. Choose the sensor under **Entity**. A lifetime sensor (Consumption or Import) accepts the next reading from Leviton, and a Daily sensor starts again from the current readings. **New value in kWh** forces a value instead, and **Hardware Baseline in kWh** sets the counter reading a Daily sensor counts from.
- **Reset all panel energy sensors** (`ldata.reset_panel_energy`): resets every Daily and lifetime energy sensor of one WHEM panel at once. Use it after a panel factory reset, when all its energy counters drop to zero together. Under **Panel device**, choose any device of that panel: the panel, one of its breakers or a CT clamp.

A sensor on an LDATA panel that follows the hourly ledger (see **Energy Tracking Mode**) is handled differently by both actions. Its Lifetime sensor has nothing to reset, because the ledger is built from hourly values that a panel reset does not change, and the log says so. Its Daily sensor is set to the ledger's total for the day instead of starting again from zero.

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
  - Adds a sidebar item that opens a full-page, interactive view of your load center(s). See [Sidebar page](#sidebar-page).

- Panel type and load capacity
  - Whether each load center is a main panel, with its main breaker drawn or hidden, or a sub-panel without one, and its load capacity in amps, which Leviton doesn't report. See [Panel type and load capacity](#panel-type-and-load-capacity).

- Sub-panels (shown with two or more load centers)
  - For a load center that is fed from a breaker in another one, the breaker that feeds it. See [Sub-panels](#sub-panels).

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

<br>
<br>
<br>

## Troubleshooting

- To report a problem, open an [issue](https://github.com/rwoldberg/ldata-ha/issues) with the integration's diagnostics: **Settings > Devices & Services > Leviton LDATA**, the three dots next to the entry, **Download diagnostics**. Account details are left out of it.
- To see what Leviton sends, turn on one of the logging options above for a short while and look in **Settings > System > Logs**. **Log Raw WebSocket String** is not redacted: remove tokens and device ids before sharing it.
- If an energy sensor is stuck or wrong after a hub reset, see [Actions](#actions).

# Known Issues (Leviton Lacking support)

- CT clamp and Breaker lifetime values are only available via triggering a Poll request then WS gets a update **(NOTE as of WHEM firmware v2.1.0 these lifetime values no longer function)**
- BLErssi on 2-pole breakers always 0 due to not reporting from Leviton

<br>
<br>
<br>
This is a DIY integration and is not supported or affiliated with Leviton in any way.

# Panel card

[← Back to the README](../README.md)

The card that shows your panel as it looks on the wall, on a dashboard or as a page of its own in the sidebar.

> 🙌 **A huge thank you to [kedube](https://github.com/rwoldberg/ldata-ha/pulls?q=is%3Apr+state%3Aclosed+author%3Akedube)**, who created the realistic panel design and the sidebar page.

## Contents

- [What it shows](#what-it-shows)
- [Install the card file](#install-the-card-file)
- [Add the card to a dashboard](#add-the-card-to-a-dashboard)
- [Panel load: what the breakers add up to, or the grid](#panel-load-what-the-breakers-add-up-to-or-the-grid)
- [Sub-panels](#sub-panels)
  - [Per-card extras in YAML](#per-card-extras-in-yaml)
- [Breakers that Metering Accessories meter](#breakers-that-metering-accessories-meter)
- [Panel type and load capacity](#panel-type-and-load-capacity)
- [Sidebar page](#sidebar-page)
- [CT clamp readings above the card](#ct-clamp-readings-above-the-card)

## What it shows

A custom Lovelace card that shows your panel as it looks on the wall. It isn't a drawing: the card is assembled from ray-traced images of a Leviton load center and its breakers, modeled from Leviton's own product photos. You get the white cover with its embossed door surround, the dead front, and every breaker in its real space.

<p align="center">
  <img width="400" alt="The panel card on a light dashboard: a 40-space main panel with its main breaker, live readings above the door, and a tripped breaker in red" src="images/panel-card-light.png">
  <img width="400" alt="The same panel card on a dark dashboard" src="images/panel-card-dark.png">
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
- Speaks your language: the card's texts follow the language set in your Home Assistant profile (see [Languages](../README.md#languages)).
- Can also be a page of its own in Home Assistant's sidebar, with no dashboard to set up (see [Sidebar page](#sidebar-page)).

<p align="center">
  <img width="380" alt="A breaker's detail sheet: a GFCI breaker that tripped on a ground fault, with its controls, live readings, energy, protection and diagnostics" src="images/panel-card-breaker-sheet.png">
  <img width="300" alt="The panel card on a phone, with shorter circuit labels" src="images/panel-card-phone.png">
</p>

*A breaker's detail sheet (left) and the card at phone width (right).*

## Install the card file

Nothing to do here for most setups — the integration serves the card directly from its own `custom_components/ldata/www/` folder and registers it as a Lovelace resource automatically, so there's no file to copy and no manual "Add Resource" step. Just make sure Home Assistant has been **restarted** (not just reloaded) after installing or updating the integration. The registration runs at startup, and after an update it points browsers at the new card, so no hard refresh is needed. The card's images are served from the same folder, so there is nothing else to install.

If your dashboard is in legacy YAML mode (not the default UI/storage mode), auto-registration doesn't apply and you'll need to add the resource manually: URL `/ldata_static/ldata-panel-card.js`, type **JavaScript Module**. Use that exact URL rather than a copy of the file somewhere else, so the card can find its images next to it. After an update, a hard browser refresh (Ctrl+Shift+R / Cmd+Shift+R) picks up the new card.

## Add the card to a dashboard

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

## Panel load: what the breakers add up to, or the grid

By default the header's **Panel load** is the sum of the smart breakers' readings. A breaker that isn't a smart one, which the card labels *Unmonitored*, adds nothing to it, and neither does a sub-panel behind one, so with such breakers the number is lower than what the panel really draws.

If you have a Grid CT clamp, you can make **Panel load** the clamp's reading, which counts every circuit. It goes below zero while you export. The clamp's own cell makes way for two others: **Monitored**, the breakers' sum, and **Unmonitored**, the rest (the grid reading less the monitored load, never below 0 W). The small amps reading beside the big number is left out, because it is the legs' own current. Other clamps, such as Solar, keep their cells, and a panel without a Grid clamp keeps showing the breakers' sum.

**Which clamp is used.** The one Leviton types as the grid. Without one, a clamp with **Grid** in its name. Without that, the load center's one clamp typed as a sub-panel, which is how an LWHEM in a sub-panel reports the clamp on its own feed; **Grid power** then means what feeds that sub-panel. This last rule is not used for a load center whose **Panel type** is set to Main, and not when there are two such clamps: rename the device of the one you mean so that it has **Grid** in its name. A clamp Leviton types as solar is never used.

**Solar on a smart breaker.** Set that breaker's **Circuit Type** to **Solar** in the My Leviton app (the breaker's details on the card show what it is set to). The clamp reads what is left after the solar, so the header then shows a third cell, **Solar**, the watts those breakers feed in; **Monitored** is the other breakers' load, plus anything a solar breaker draws; and **Unmonitored** is the grid reading plus Solar, less Monitored. A breaker that feeds another load center or a garage with solar of its own counts the same way if it is typed Solar. Solar on a breaker that isn't a smart one, or wired through a breaker but not typed Solar, can't be told apart, and the split is then wrong.

<p align="center">
  <img width="560" alt="The card's header with Panel load set to grid power: 7.62 kW, with Solar, Monitored and Unmonitored cells" src="images/panel-card-grid-load.png">
</p>

*Example data: **Panel load** set to grid power, with solar on a smart breaker typed **Solar**.*

The load center's **Watts** and **Amps** sensors, per leg too, are its load whatever **Panel load shows** says: a solar breaker is counted only while it draws power. So the breakers' total (the default), the leg amps and the share of the load capacity leave production out. A breaker has to be typed **Solar** for this.

You can change it in three places:

- **The gear in the card's header**, if you are an administrator. It opens a **Settings** sheet with **Panel load shows**. Make your choices, then press **Save**: the sheet says **Saved.** and the card follows at once, without reloading the integration. This is the way to set it on the [sidebar page](#sidebar-page), which has no card settings of its own. If the integration has just been updated, restart Home Assistant first, or the sheet says so instead of saving. With **Grid power** chosen but no Grid CT clamp found for the load center, the sheet says so too, and the panel keeps showing the breakers' total. The same sheet also sets the load center's own type, capacity and feeder (see [Sub-panels](#sub-panels) and [Panel type and load capacity](#panel-type-and-load-capacity)).
- **Panel load shows** in the integration's options (**Settings > Devices & services > Leviton LDATA > Configure**). It is one setting for the whole Leviton account: every card, the sidebar page and every load center of the account follow it.
- **`panel_load`** on a single card (in YAML, or **Panel load shows** in the card's editor): `grid` or `monitored` for that card only, which wins over the integration's setting; `auto`, the default, follows it. The sheet says so when a card has a setting of its own.

<p align="center">
  <img width="360" alt="The Settings sheet: Panel load shows, then this load center's panel type, load capacity, Fed from and feeding breaker size, with a Save button" src="images/panel-card-settings.png">
</p>

*The gear's **Settings** sheet, here for a sub-panel.*

## Sub-panels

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

### Per-card extras in YAML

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

## Breakers that Metering Accessories meter

A standard breaker that Leviton Metering Accessories (LSBMA) meter has no device of its own: each accessory is a breaker device, one for each pole. The panel card draws the two of them as the one breaker they meter, in its own position and as a 2-pole breaker, and adds their readings up: its label shows the power of both poles and the mean of their currents, and its detail sheet adds up their energy, with what each pole reads beneath each total, and lists both accessories' own entities as **First pole** and **Second pole**. Each accessory is still a device of its own, with its own entities.

<p align="center">
  <img width="380" alt="The detail sheet of a 2-pole breaker metered by two accessories: today's and lifetime energy, each with First pole and Second pole beneath it" src="images/panel-card-metered-sheet.png">
</p>

*A metered breaker's detail sheet, with what each pole reads beneath each total. Its 50 A rating was entered by hand.*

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

## Panel type and load capacity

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
  <img width="400" alt="The same main panel mounted the other way up: positions 1 and 2 and the upside-down main breaker are at the bottom" src="images/panel-card-main-at-bottom.png">
</p>

*The same panel with its orientation set to flipped: positions 1 and 2 and the main breaker are at the bottom.*

## Sidebar page

The integration can add a **Load Center** item to Home Assistant's sidebar. It opens a full page with the panel card of your load center. With more than one load center, each has its own tab at the top of the page, so every panel gets the full width. There is no dashboard to create and nothing to configure on the card.

<p align="center">
  <img width="720" alt="The sidebar page showing a sub-panel on its own tab, with a Fed from link back to the main panel and its load shown against the feeding breaker" src="images/sidebar-page.png">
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

## CT clamp readings above the card

The card already shows each CT clamp's live power above the door. For tiles or trend graphs of your own, add standard Home Assistant cards above it using the clamp's sensors. Each CT clamp is its own device, named after what it measures (e.g. "Grid", "Solar"): find its entity IDs under **Settings > Devices & Services > Devices**.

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
  - type: custom:ldata-panel-card
    device_id: <panel device id>
    title: "Main Panel"
```

A sub-panel is its own device, with its own `device_id` and CT clamps, so the same pattern works for it. Without a CT clamp of its own, use the Watts and Amps of the breaker that feeds it.

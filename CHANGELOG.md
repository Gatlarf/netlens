# Changelog

The version is `<major.minor from VERSION>.<commits since VERSION last changed>` (`contrib/version.sh`). Each heading below is a release: it covers every build from that number up to the next heading. A leading ★ marks a notable change; those are what the "What's new" popup shows after an update. Netlens reads this file for Settings → About → Changelog, so keep the format (`## 0.2.N — date`, `### Added|Changed|Fixed`, `- ★ **Title**: text`).

## 0.4.487 — 2026-12-05

### Changed
- ★ **Netlens has a new home**: the code and the container image now live at `github.com/codeshrimp-dev/netlens` and `ghcr.io/codeshrimp-dev/netlens`. New installations should use the new image name (compose files and README are updated). Installations that still pull `ghcr.io/gatlarf/netlens` keep receiving every build for about six months, so nothing breaks; change the image line when it suits you. The update check, the changelog link and the plugin index now use the new address (the old addresses redirect).

## 0.4.483 — 2026-12-03

### Added
- **Next-question buttons in Ask**: when an answer shows a machine with a full disk, high memory or a busy processor, a button under it asks the obvious next question ("What is using the disk space on X?") with one click.

### Fixed
- Ask no longer ends an answer with an offer such as "I can check what is using the space if you want", which could not be answered. The language model is told to look it up straight away with the tools for disk space, processor and memory use.

## 0.4.482 — 2026-12-03

### Added
- **Graphs in Ask**: a question about a reading over time (disk, memory, processor, temperature, traffic ...) now shows a small line graph of the history next to the answer, up to four lines (for example every disk of one machine). The graph is drawn from the stored readings; the language model never receives the points, so it costs no extra tokens.

## 0.4.481 — 2026-12-02

### Added
- ★ **Visual answers in Ask**: under the sentences, an answer now shows small cards made from the same data: numbers (online, health score), bars (availability, response times, disks, memory, temperature), short lists (what is offline, needs attention, incidents) and a device table. They are built by Netlens, not written by the language model, so they cost no extra tokens and cannot contain an invented number. Long lists show eight rows and "+ N more". Switch them off under Insights → "Show visual answers" to keep answers to text.

## 0.4.477 — 2026-11-25

### Added
- ★ **Trial keys from the website**: a 30-day trial key of the full version can be requested on codeshrimp.com. It works once per installation: after one trial key (or the built-in trial) this installation refuses any other trial key, also after a restored backup. A trial key gets a 7-day grace period instead of 30 days. Every installation has an **installation ID** (Settings → Licence, with a Copy button); a trial key is made for one ID and is refused on any other installation, so it cannot be shared.

### Changed
- A new installation no longer offers a trial by itself: the "Start the free 30-day trial" button is gone. Whoever wants the paid features requests a trial key on codeshrimp.com/trial. Installations that already started a trial keep it.

### Fixed
- Installing a key that ended long ago now says "this licence key has expired" instead of "not a valid key".

## 0.4.475 — 2026-11-21

### Added
- ★ **Netlens has a new home**: the project moves to a new GitHub organisation (`codeshrimp-dev`) with a new container image name. Administrators get a one-time window with the new GitHub address, the new image name and how to switch (compose, docker run, Portainer, Synology). It appears only once the new image has been published, only when you still run the old image name, and never when the update check is switched off. Nothing changes in your installation or data; the old image name keeps receiving updates for a transition period.

### Changed
- ★ **Insights and the digital engineer are now free in every edition**: asking your network questions, incidents explained as one story, unusual readings, predictions and the language-model digital engineer no longer need a licence or the trial. Auto-remediation, escalation and more than one remote site still do.
- The "Buy me a coffee" buttons (top bar, account menu, Settings) go to the new page, `buymeacoffee.com/codeshrimp`.

## 0.4.470 — 2026-11-18

### Added
- ★ **Hide offline devices in the HUD**: in the "All devices" view there is a new "Hide offline" switch. It leaves out the offline devices that are not always-on (phones, tablets, TVs) from the radar, the counters and the event feed, so only the devices that matter can show a red dot. They reappear as soon as they are online, and the switch is remembered.

## 0.4.467 — 2026-11-18

### Added
- **★ A redesigned Grafana dashboard and a one-command Grafana + Prometheus set-up.** The ready-made dashboard (`contrib/grafana`) was rebuilt: a network health gauge and key numbers at the top, then devices and services, Wi-Fi (airtime, neighbouring networks, signal, clients per radio), internet connections, containers, virtual machines and sites, Netlens itself and the monitored devices. `contrib/grafana/stack` starts Prometheus and Grafana with the data source and the dashboard already installed (`docker compose up -d`).
- **New numbers at `/metrics`:** the network health score and its parts, the health score of every device, per radio of an access point (clients, airtime, other networks on the same channel, whether a quieter channel exists), the networks each access point hears, and per internet connection of a gateway whether it is up and whether it carries the traffic.

## 0.4.466 — 2026-11-18

### Added
- **★ Ask and the AI assistant know about Wi-Fi channels and internet connections.** Ask "Is my Wi-Fi channel crowded?" or "Is the second internet connection up?" and Netlens answers from the channel and connection cards (channel in use, other networks on it, airtime used, a quieter channel; failover or balancing, which connection is up and which carries the traffic). The AI assistant (MCP) has two new tools for one device each: `get_device_wifi_channels` and `get_device_uplinks`.

### Changed
- **★ Phones, tablets, TVs, speakers and game consoles no longer show the "Health monitoring" card** on their page. Nobody sets up SNMP or SSH on them. A device of those types that already has monitoring set up keeps the card.

### Fixed
- **A DNS name taken by another device stuck for ever.** When two devices shared an address, the second one was registered as, say, `steamdeck-2`; the reverse lookup then returned that name as the device's own hostname, so the device kept it even after the name of the first device was no longer in the way, and its own name in Netlens was never used. A name Netlens gave only because the plain name was taken is no longer mistaken for the device's own hostname.

## 0.4.463 — 2026-11-18

### Changed
- The Orbit map no longer shows the line "Point at a device" under the map; the line only appears while you point at a device.

## 0.4.462 — 2026-11-18

### Added
- **★ Delete many devices at once.** In **Edit many** on the Devices page there is a new **Delete** column. Tick the devices you no longer need (the tick box in the column title marks every listed device, so a filter such as "offline" plus one click lists and marks them all), press **Save changes**, and confirm: the window names the devices and offers **Also ignore them in future scans** (on by default when some of them are online, so a scan does not add them back). Nothing is deleted before that confirmation; cancelling leaves everything as it was. Marked rows are struck through and tinted red. Administrators only, like the delete on a device's page.

### Fixed
- **Devices that waited for DNS registration were never registered.** A device without a DNS record waits two hours in case it registers itself. Netlens worked out the plan twice per scan (once to remember it, once to apply it) and the first one cleared the waiting clock when the two hours were over, so the second one started waiting again, every time. Automatic registration therefore only worked for devices that registered themselves. The clock now stays until the record exists.

## 0.4.461 — 2026-11-18

### Fixed
- **Device pages only show the cards that fit the device.** After a check of every device type: **Host probes** (read-only looks over SSH or WinRM), **Network cards** (linking the several cards of one machine) and **Bonded connection** are now shown for computers, servers, NAS boxes, virtual machines and devices of unknown type, not for phones, tablets, TVs, cameras, printers, IoT devices, switches and routers. A card still appears when the device already has something of that kind (probe results, linked cards, a bond). One list of what is a host and what is network gear now serves all the cards.

## 0.4.459 — 2026-11-18

### Fixed
- **A computer that hosts virtual machines no longer gets a "Connected devices" card meant for switches.** A PC or server that runs Hyper-V or other virtual machines showed the switch card ("No device is linked to a port of this switch yet") because its virtual machines hang below it. The card now appears only for switches, routers and access points, for devices with ports, and for devices something was plugged into; the virtual machines are in their own card.

## 0.4.458 — 2026-11-18

### Added
- **★ Choose and save the columns of every big list.** The **View** menu and the **Columns** button of the Devices page are now on the other lists too: **Services** (checks and plugins: status, name, device, kind, target, history, availability, answer time, interval, importance, in this state since), **vulnerability findings** (severity, finding, device, port, score, CVE, exploited, last seen; built-in views Standard, Work list and By CVE), **scans**, **speed test results**, **smart-home devices** and the **audit log**. On each of them you can tick and order the columns, drag a heading to move it, drag its edge to resize it, sort on any column, **download the table you see as CSV**, save the set-up as a view of your own, and (administrators) share a view with everybody. Your views follow your account to every browser.
- **★ A health score on every device page.** Next to the name of a device a small chip shows its health score (0 to 100, green, amber or red): how reachable it was this week, how many checks it answered today, how fast it answers and how warm it runs. Point at it to read what holds the score back and whether the device counts towards the network health score; a click opens the Health tab. The AI can read it too (`get_device_score`).

### Changed
- The demo network now shows the newer features: Wi-Fi channels with crowded and quiet channels for the mesh nodes, a router with a fibre and a backup 4G connection, a month of health score history, three alert rules and two customer report templates.

## 0.4.457 — 2026-11-17

### Changed
- **Correlate and Compare: choose the device from a list.** The device in the Correlate and Compare windows was a box you had to type in; it is now a selection box with every device, so you can pick a measurement of another device (for example a camera's response time against the recorder's processor load) without knowing its name.

## 0.4.449 — 2026-11-17

### Added
- **★ Graphs you can work with.** The graphs on a device's Health tab (and on service checks and the ports) now behave as one set. **Drag across any graph to zoom in** on that stretch: every graph on the card moves to the same period, a bar above them says what is shown and offers **Earlier / Later / Zoom out / Back / Show full period**, and choosing one of the period buttons ends the zoom. With the keyboard: focus a graph, **+** and **−** change the period, the arrow keys move it, **Esc** goes back. **Point at one graph and a cursor appears at the same moment in all the others**, and the number in each graph's corner follows it. The **⋯** menu on a graph has **Compare with…** (lay another measurement of this or any other device over it: the same unit shares the scale, a different unit, one at a time, gets its own scale on the right; up to three lines, each removable) and **Download as CSV**. The **Correlate…** button (and the same item in the menu) shows two measurements against each other as a scatter plot with the correlation (r, in words) and the line that fits, for the period you are looking at. The ports card works the same way. A zoom and the lines you laid over a graph stay when the page refreshes itself.
- **★ Table views on the Devices page.** Choose which columns the list shows and in which order: the **Columns** button lists everything the table can show (28 columns: besides name, address, type and group also the MAC address, vendor, network, IPv6, tags, OS, open ports, importance, always-on, first and last seen, DNS name, **what the device is connected to and on which port, cable or Wi-Fi, the Wi-Fi band, signal and access point, the 7-day availability and the answer time**, maintenance and notes); tick a column, move it with the arrows, or **drag a heading** to a new place and **drag its edge** to resize it (double-click the edge for the automatic width). Sorting works on every column; devices without a value are listed last. The **View** menu switches between built-in views (Standard, Network, Wi-Fi, Inventory, Health) and your own: **save the columns, widths, sort order and filters as a view**, update, rename or delete it, **download the table you see as CSV**, or (administrators) **share a view with everybody** (shared views can only be changed by an administrator, anybody can save a copy). Changes you have not saved are remembered when you leave the page and are marked "changed" with **Update view** and **Undo**. Your views and the open one follow your account to every browser. Columns that need more data (connection, Wi-Fi, availability) are only fetched while they are shown. On a phone the list stays the compact card. `#/devices?view=network` opens a built-in view.
- **★ Export and import a dashboard.** In **Customize**, **Export…** downloads the dashboard as a small file (the cards, their order and width, and the cards somebody made; a shared card travels as a card of its own; it holds no data), and **Import…** reads one back: a window shows what is in the file and what is left out (a card of a plugin this Netlens does not have, a card that shows one device or one service check, which has another number elsewhere) before **Replace my dashboard** (or, for administrators, **Use as default for everyone**). Imported cards get new ids, so they can never replace a card of your own, and the server checks every card again. Use it to give the same dashboard to another customer or site, or to keep one safe.
- **★ A start page per role.** **Settings → Access → Roles** has a new section, **Start page after signing in**: choose where administrators, operators, viewers and each custom role land when they open Netlens (saved at once). Anybody can still choose their own page under My account, which wins; My account now says what an empty choice means for that person ("Uptime (set for your role)").
- **★ Alert rules: less noise, nothing lost.** **Settings → Notifications → Alert rules** decides which events are not sent. A muted event is still recorded, still counts for the incident views, Home Assistant, the metrics and log forwarding, and is listed in **Scans & events** marked "muted: <rule>" (the new filter **Only held back (muted)** shows just those, and each rule shows how many it muted in 7 days). Three kinds of rule: **Ignore these events** (for chosen devices, a group, everything behind a device, an importance level or a device type, optionally only on certain days and hours, also past midnight), **Ignore them while a device is offline** (a dependency the map does not know: cameras and their recorder, a NAS and its backup job) and **Ignore repeats** (after 3 offline messages for a device in 10 minutes, the rest is muted and **one** message, a new event "Alerts muted by a rule", tells you; counted per device or for the chosen devices together). Rules can also silence the "back online" of what they mute, never touch critical events unless you allow it, and can never mute security events (a tampered audit log, an emergency sign-in, a two-factor reset). **What would this have done?** replays the last 7 days of events through the rule before you save it ("it would have muted 14 of 53 events", with examples), and three starting points (quiet nights, behind a device that is down, stop flapping alerts) fill the form in. The MCP tools `list_alert_rules` and `preview_alert_rule` give the AI the same view, and `list_events` accepts `held`. Existing channels do not hear the new summary event until you tick it in their event list.
- **★ Customer reports: branded PDFs, on demand or on a schedule.** **Settings → Notifications → Customer reports** makes report templates with your own look (title, subtitle, "prepared for", colour, footer and a **logo**), the **sections** you want (at a glance with the health score and its trend, availability, incidents, what changed, capacity, problems now, vulnerabilities, Wi-Fi and internet connections, devices), the period (last 7 or 30 days, or the last full month), what it is about (the whole network, or **only the devices of some groups, for one customer**), and optionally **a weekly or monthly schedule that e-mails the PDF** to the addresses you give (through an e-mail channel you already have; nothing is sent for a slot that has already passed when you set it up, and a failure raises a "Report not sent" event). On the **Reports** page the new **Customer reports** tab lists them: **Download PDF**, **Look at it** (the same report as a web page you can print) and **E-mail it…** (to its recipients, or only to an address you type, for a test); each can be made for another period or any month. The PDF is made by Netlens itself (no extra software): tables that carry their heading row over the pages, bars and a score ring, a line chart of the score, "Page n of N" and your footer on every page; a PNG or JPEG logo (with transparency) goes on the first page. The PDF uses the standard fonts that every viewer has, so characters outside Western European alphabets (for example Cyrillic or Chinese device names) show as "?" in the PDF; the web page shows them all. Reports are for administrators; the MCP tools `list_report_templates` and `send_customer_report` give the AI the same.
- **★ The health score has a trend.** Netlens now keeps the score of every day (400 days) and the dashboard card says how it moved ("+2 since yesterday"); the same history feeds the line chart in the reports.
- The MCP server has a new tool, `correlate_metrics`, and `get_metric` accepts `start` and `end` (epoch seconds) for a zoomed period; the API: `GET /api/timeseries/{entity}/{id}/{metric}?start=&end=` and `GET /api/timeseries/correlate?x=&y=`. A viewer may use both; a customer view (limited to some groups) may not correlate, because two devices could belong to different customers.

## 0.4.446 — 2026-11-16

### Added
- **★ Wi-Fi channels.** An access point's page (Network tab) has a new **Wi-Fi channels** card: every radio with its channel, width, clients and how much of the airtime is in use, a strip showing how many neighbouring networks sit on each channel, and the networks the access point hears (name, channel, signal, security). When a clearly quieter channel exists the card says which, and a line under **Needs attention** opens it ("Hall AP (2.4 GHz, channel 6) shares its channel with 5 other networks; channel 11 is much quieter"). Wide channels (40, 80, 160 MHz) are counted by the channels they really cover. The UniFi plugin (1.2.0) reads it from the controller's own radio scans, so nothing is interrupted; the OpenWrt plugin (1.2.0) reads the channel of every radio and, when you switch **Scan for neighbouring networks** on, scans at most every 30 minutes (a scan interrupts the radio for a few seconds, so it is off by default). Neighbours not heard for a week are forgotten; devices Netlens knows are never listed as neighbours.
- **★ Traffic per device from the router's own counters.** A router plugin can now report the bytes each device has moved; Netlens works out the traffic per device and day from the growth between two syncs (a device that re-joins or a router that restarts starts the count again) and shows it where the other traffic figures are (the device's Applications card, Statistics). UniFi (1.2.0) reports it for every client; OpenWrt (1.2.0) reads it from nlbwmon when that is installed and the login may run it. It only runs while **Settings > Traffic statistics** is on, like the other traffic figures.
- **★ Internet connections (multi-WAN).** A gateway with two or more internet connections has an **Internet connections** card on its page: each connection with its state (in use, standby, down), address, gateway, priority or share and answer time, and whether the connections work as failover or share the load. **Needs attention** says when a connection is down ("2 of 3 still up", or "no connection left") and when the traffic runs over the backup. Three new events, **Internet connection down**, **back** and **failover**, can be sent by any notification channel. UniFi reads it from the gateway and the WAN network settings, OpenWrt from mwan3, MikroTik from its default routes (1.2.0 of each).
- Plugin contract: a topology node may carry `wifi` (`radios`, `neighbours`) and `uplinks` (`mode`, `connections`), and a client may carry the counters `rx_bytes` and `tx_bytes`. All optional; plugins that do not send them work as before. Written from each vendor's documented fields and tested against simulated answers; not yet verified on real hardware. These plugin versions are in the repository and reach a router only after they are released to the plugin store.

- **★ Orbit view of the map.** A new way to see the network (Map > view menu > **Orbit view**, and a choice for the default under Settings > Map): the gateway in the middle, the switches, access points and hosts on rings around it, and the devices that hang on each circling it in small rows. A dot is filled and green-ringed while the device is up, hollow when it is down; servers, virtual machines and containers have their own colours, and a slow spark runs along the links to every hub that is up. Pointing at a device lights the path it depends on and everything below it and reads out its name, address, vendor and where it hangs; clicking opens the device. Drag to move, wheel or +/− to zoom, **Fit** to see everything, **Names** to write every name, and the search and Online/Offline filter dim what does not match without moving anything. It is drawn from the same hierarchy as the other views, in the colours of the theme (light or dark).

### Fixed
- **★ The "What's new" window after an update was easy to miss.** It only looked once when a page was opened, so a tab left open during an update never showed it; it counted as seen the moment it appeared, so a reload hid it; and an update with no ★ change showed nothing at all. It now looks again when you come back to the tab (and every ten minutes), counts as seen when you close it, and when no change in the update is marked ★ it lists what was added or changed (never fixes alone).

## 0.4.444 — 2026-11-16

### Added
- **★ Health score.** The dashboard has a new "Network health" card: one number from 0 to 100, a plain sentence about what holds it back, the devices that cost the most points (each a link) and the readings it is made of (uptime, answers lost, answer time, temperature, containers). It counts the always-on routers, switches and access points, the always-on servers, NAS and virtual machines, and the containers. The importance you gave a device multiplies its weight (critical three times, low not at all); a virtual machine counts half of a switch and all containers together a quarter. A reading that is not measured is left out, never counted as zero, and a device that is offline cannot score more than 30. **Cameras have a score of their own** ("Cameras" card: how many are online and how steadily) and never lower the network score. Both cards are on the start page of a new installation; on an existing dashboard, add them with Customize. The number is also in the summary (`score`, so the MCP tool `get_summary` and Home Assistant have it) and in the answer to "what is wrong right now?".

## 0.4.438 — 2026-11-15

### Changed
- **Every "needs attention" line now opens the place that shows what it is about.** Checked one by one: expiring certificates and proxy sites that do not answer open Statistics at the Reverse proxy sites section (which now lists the failing sites by name); "devices not marked as known" opens the device list on "Unknown only"; failed sign-ins open the event list on that kind; devices that keep going up and down open the Uptime page on the devices with a problem; a disk, temperature, UPS, interface or service problem opens the device's graphs; a lost bonded connection opens the bonded-connection card; a remote site's failed backups open that site; and a login the customer's PAM refused now shows the reason in the Credentials list. Device links can name any card (`#/device/5/health/performance`). The same rule holds for the rest: critical or exploited vulnerabilities open the findings filtered on them, unavailable or low-battery smart-home devices open that filter, and failing service checks are listed first.

## 0.4.437 — 2026-11-15

### Fixed
- **Stopped containers were counted as "unhealthy".** A container that has exited keeps the last health Docker saw (a finished one-shot job such as a Greenbone set-up step, or a container you stopped), so it was counted in "N unhealthy containers" on the dashboard, in Statistics and in the metrics. Only a running container can be unhealthy now. It is no longer listed under **Needs attention** on the host's card either.

## 0.4.436 — 2026-11-15

### Changed
- **"N unhealthy and N restarting containers" on the dashboard now says which, and opens the right place.** The item names the containers ("4 unhealthy and 0 restarting containers: greenbone-gvmd-1, ...") and its link opens the Docker host's page at its **Virtualization** card (before: the list of all devices, which showed nothing useful). The card has a new **Needs attention** list above the container table: for a restarting container the number of restarts, for an unhealthy one what its health check printed last (for example `socat ... connect ... No such file or directory`), so you can see why without logging in to the host.
- **Docker plugin 1.6.2** reads that health-check output (cut to 200 characters). Until the plugin is updated the card says "the health check is failing" without the reason.

## 0.4.434 — 2026-11-15

### Changed
- **Greenbone plugin 1.0.4: a set-up that keeps Greenbone's web interface working.** The old instructions told you to make gvmd listen on a network port, but gvmd cannot do that and keep the unix socket that Greenbone's own web interface needs, so the web interface stopped working. Leave gvmd alone and add one small container instead: `contrib/greenbone/docker-compose.netlens.yml` passes gvmd's socket on to port 9390 with TLS (made from the same image, nothing extra to download) and prints the certificate fingerprint in its log. The plugin's README, its help text and the connection error now say so. What the plugin reads is unchanged; installs that already use the network-port set-up keep working.

## 0.4.431 — 2026-11-14

### Fixed
- **ASUS plugin 1.6.4: UPnP was reported as on while the router said it was off.** The plugin read the global `upnp_enable` flag, which can stay 1 on ASUS 3.0.0.4.388 while the **Enable UPnP** setting on the WAN page (`wan_upnp_enable`) is No. It now reads the WAN setting and falls back to the global flag on a firmware that does not have it. The "UPnP is switched on" recommendation (Gateway recommendations) therefore goes away when you switch UPnP off. Netlens records one *Configuration changed* event for `nat.upnp` when the plugin is updated, because the value it reads changes. This is in the repository; it reaches a router only after the plugin is released to the plugin store (or uploaded).

## 0.4.430 — 2026-11-14

### Fixed
- **A service check you deleted came back**: the check "Site <domain>" is not made by hand but by the reverse-proxy plugin (one per proxied site), and every sync made the missing ones again. A check a plugin made is now remembered as deleted and stays deleted (the delete question says so). The site's list (plugin card, device page) then shows "removed" with a **Restore** button that makes the check again. The memory is dropped when the site itself disappears from the proxy.

### Changed
- **The device card "Recommendations" is now "Gateway recommendations" and has a "Scan again" button** (Network tab of a router, firewall or controller). It reads the settings again through the device's plugin and checks the recommendations at once, so you can see that what you just fixed is solved: the card says how many recommendations are solved and how many are still open, and the "last read" time is updated.

### Added
- **★ No more processor warnings for expected busy periods** (Health → *When to warn* → "Do not warn about expected busy periods"; on by default). A processor that is past its limit is now judged by what it is doing and when it happens:
  - **A known heavy job**: when one process holds most of the load and it is a known harmless job (Windows Defender / MsMpEng, Windows Update, Windows telemetry and search indexing, package updates, the ClamAV scan, log rotation, backups such as borg and restic, RAID checks, Greenbone / OpenVAS scans), there is no warning as long as it runs for a normal time (for example 90 minutes for a Defender scan).
  - **A regular time**: Netlens now keeps every busy period of a host (also the ones it did not warn about) and recognises when the host is busy every day around the same hour, on the same weekday, or at a steady interval (every 4 hours). A busy period that fits is not reported while it lasts no longer than the earlier ones (plus a margin).
  - **When it does warn**, the warning names the cause: "…is 99% (limit 98%), mostly msmpeng (Windows Defender, the anti-malware scan); it has been busy for 95 minutes, longer than the usual 90". A stuck scan is still a problem. A warning that is already out is never hidden afterwards.
  - The readings of Windows (WinRM and SSH) and Linux (SSH) hosts now also note the busiest processes while the processor is busy (Windows: three processes through one extra query; Linux: the processor time of the busiest 40 processes between two rounds). Hosts read over SNMP or through the locked-down probe account have no process names; the regular-time check still works for them.
  - A device's **Health** tab lists its **Busy periods** of the last 14 days: when, how long, how high, what, and whether Netlens explained it.

## 0.4.429 — 2026-11-14

### Added
- **Accept… on the dashboard**: a router or controller recommendation in *Needs attention* has an **Accept…** button next to it (instead of a Snooze menu, because it is a choice, not an event). It asks why it is intended and takes the line off the list at once; *Undo* is on the device page. Accepting or undoing now also refreshes the dashboard immediately.

## 0.4.427 — 2026-11-14

### Fixed
- **A router recommendation on the dashboard now opens the place where you can accept it**: "ariel: UPnP is switched on" and the other findings of a router's or controller's configuration used to open the device on its Overview tab, where there is nothing to dismiss. The link now opens the device's **Network** tab at the **Recommendations** card (briefly outlined), where **Accept…** keeps a finding out of the problem list. Device addresses can name a tab and a card: `#/device/5/network/config`.

## 0.4.426 — 2026-11-14

### Changed
- **★ A plugin whose host is switched off is no longer reported as "failing"**: when a sync cannot reach a machine (no route, timed out, refused, name not found) and Netlens itself sees the device behind that address as offline, the plugin now shows a grey *Waiting for <host>* instead of a red *Failing*, raises no problem on the dashboard, in the reports or in Ask, and no longer spoils the plugin's own heartbeat. The host's own offline handling (importance, always-on, notifications) says that the machine is down. A plugin that fails while its host is up (a refused login, a certificate or service error, a closed port) is reported as before. Without a matching device only a private address counts as a silent host; a cloud address stays a plugin problem.
- While a host is offline its plugin is tried once an hour instead of at every scan, and at once when the host is back online.
- When a host has not answered for 7 days (setting `plugins.unreachable_days`) the dashboard shows one quiet warning: "Plugin X has had no answer from <host> for 9 days: still in use?".

## 0.4.425 — 2026-11-13

### Changed
- **Settings → Sign-in security is in three tabs** instead of one very long page: *Sign-in* (second factor, sessions), *Logins & access* (access token, password sign-in, API tokens, where administration may be done from) and *Privileged actions* (confirmation, four-eyes approval, session recording, access review). One **Save** keeps the settings of all three tabs, and the tab you were on is remembered.

## 0.4.424 — 2026-11-13

### Fixed
- **"You have changes that are not saved" after editing many devices**: after **Save changes** (or throwing the changes away) the page still asked whether to leave. The editor now empties itself when you leave it, so the question only comes when something is really not saved.

## 0.4.423 — 2026-11-13

### Added
- ★ **Edit many devices at once**: the **Edit many** button on the Devices page opens a separate list with one row per device and a control for each of Name, Known device, Always on, Alert when offline, Leave out of reports, Gentle scanning, Type and Group. The tick box in a column title sets all listed devices at once (the filters of the page choose which), changed rows are marked, and nothing is saved until **Save changes**. The normal list stays as it was.

### Changed
- The list of devices now reports gentle scanning as the device page does: also on when the device is gentle because of its type.

### Fixed
- The check that every kind of event is known to the AI did not know `config_changed` (a notice, not a problem).

## 0.4.422 — 2026-11-12

### Changed
- **Recommendations and Configuration changes are two cards** on a device's Network tab (each can be moved, widened or hidden with Customize on its own).

## 0.4.421 — 2026-11-12

### Changed
- **Configuration card on a device**: every recommendation and every change is one line with just its title. Click the title to open it and see the explanation and the steps to fix it. The **Accept…** (or Undo) button sits at the end of the title line and does not open or close the item. The same goes for the second opinion of the AI.

## 0.4.420 — 2026-11-12

### Changed
- **Every page of cards fills the screen like the dashboard now**: the device page (Overview, Health, Network, Settings), Statistics, Network health and Insights keep each card at its own height and let shorter cards move up beside tall ones, instead of leaving empty space or stretching them. The device tabs that were a single column of cards as wide as their text now flow in columns as intended.

### Fixed
- **Statistics scrolled sideways** on a wide screen: the hidden pop-up texts of the "?" marks on that page were still laid out to the right of the page. They are only drawn while you point at the mark.

## 0.4.419 — 2026-11-12

### Changed
- **The dashboard fills the screen**: a card next to a tall one (Needs attention, Recent events) was stretched to its height and left empty. Cards now keep their own height and the shorter ones move up beside the tall one, so the grid has no holes. Cards that grow or shrink when their numbers refresh are fitted again by themselves.

## 0.4.418 — 2026-11-12

### Fixed
- The **Save** button on a device's Settings tab was above *Network position* although it saves that part too. It is now the last thing in the card.

## 0.4.417 — 2026-11-12

### Changed
- **The Settings tab of a device is compact**: Identity across the top, then Monitoring and reports, Scanning, Addresses and DNS registration side by side (they wrap on a narrower screen), tighter rows, a shorter notes box, and Network position as two columns. On a wide screen the page is less than half as long as before (about 880 px instead of 1900 px).

## 0.4.416 — 2026-11-12

### Changed
- **The Settings tab of a device is shorter**: the long explanations next to the fields and under the headings are now behind a "?" (like on the Settings pages), so the form shows only the fields. The edit form keeps its full width, and the fields in a row line up.

## 0.4.415 — 2026-11-11

### Changed
- **The reading boxes at the top of a device page** (Processor, Memory, Disk, In, Out, Temperature ...) now take you to the graph of that reading: they open the Health tab, scroll to the graph and flash it. With several disks or interfaces it is the one that is shown in the box (the fullest disk).

## 0.4.414 — 2026-11-11

### Fixed
- **Remote desktop on a touch screen**: every click in the session brought the keyboard up again, also after you had put it away. A tap now keeps a keyboard that is up and never brings back one that is away. The *Keyboard* button is an on/off switch: press it again to put the keyboard (and the key row) away.

## 0.4.413 — 2026-11-11

### Added
- **Keyboard button for remote desktop on a touch screen (iPad)**: an RDP or VNC session on a touch screen has a *Keyboard* button that brings up the system keyboard and sends what you type to the remote machine. A row of keys the iPad keyboard lacks appears with it: Esc, Tab, Ctrl, Alt, Shift and Win (each for the next key), the arrow keys and Delete. Tapping the screen keeps the keyboard open.

## 0.4.412 — 2026-11-11

### Changed
- **HUD has its own heading** in the left menu, between Dashboard and Network. **The dashboard folds its menu away too** after 8 seconds, like the HUD: both are pages that stay open on a screen. The left edge of the screen or the menu button brings it back for a moment.

## 0.4.410 — 2026-11-11

### Changed
- ★ **The page menu works like the Settings menu**: the left menu lists only the headings (Dashboard, Network, Monitoring, Analysis, Automation, Settings); the pages of a heading are tabs above the page. A heading opens the tab you used last. The tab bar slides away while you read down a page and returns at once when you scroll up. Every page keeps its address.
- **Only what is useful to you**: Backups, Storage, Smart home, Vulnerabilities and DNS are listed only while a plugin of that kind is installed and switched on (also when a NAS plugin such as TrueNAS or Synology has reported storage; data left behind by a plugin that was removed or switched off no longer keeps them in the menu). A read-only user no longer sees pages that need an administrator: DNS, Network health, Vulnerabilities, Backups, Storage, Smart home, Insights, Remediation and Remote access.
- **The HUD gives its menu up**: after 8 seconds on the HUD the page menu and the tab bar fold away, because the HUD is meant to stay open. Move the pointer to the left edge of the screen, or press the menu button, to bring them back for a moment. Leaving the HUD restores the menu as it was.

## 0.4.409 — 2026-11-11

### Fixed
- **"You have changes that are not saved" after adding a user** (and after any other change that redraws a card with a list of users, roles or other pre-selected choices): the redraw treated a choice the page itself had made (a new user's role set to Viewer) as something you had typed. Only what you typed counts as unsaved now.
- **Settings → HTTPS** had no clear save button: *Make a self-signed certificate* and *Save certificate and key* are now blue, like the other save buttons.

## 0.4.408 — 2026-11-11

### Changed
- ★ **Settings is easier to find your way in.** The left menu now holds only the ten headings (Scanning, Monitoring, Hosts, Display, Access, Privileged access, Notifications, AI, Integrations, Data, System). The pages of a heading are tabs above the page; a heading opens the tab you used last. Every page keeps its address (`#/settings/<page>`), so old links, search results and bookmarks still work.
- **More room**: while you are in Settings the page menu on the left folds away on a wide screen, and returns when you leave (your own choice with the menu button is kept). The tab bar slides away while you read down the page and comes back at once when you scroll up, like in ProxMenux Monitor.
- **Settings moved to where they belong**: *Version check*, *Traffic statistics* and *Device messages* are under Monitoring; *Hosts*, *Credentials*, *Host probes* and *Host agents* have their own heading; *Web terminal*, *Approvals*, *Session recordings* and *Access review* are under Privileged access; *Analysis reports* are under AI; *Report to a central Netlens* is under Integrations; *Log forwarding* stays with Notifications.
- **Fixed: Settings → Plugin guide froze the browser tab.** A table row separated from its table by a blank line made the page's Markdown reader loop for ever. The guide is repaired and the reader can no longer get stuck.
- **One Save per page**: *Router exposure* is now its own page next to *Network checks*, and *AI agents* is split into *AI assistant* and *MCP server*.

## 0.4.407 — 2026-11-11

### Fixed
- An analysis report opened from the app (Open the report, or Reports → Analysis reports) now has a **Back to Netlens** bar. In an installed app, for example on an iPad, the report opens in its own window without a browser bar, and there was no way back. The e-mail version is unchanged.

## 0.4.406 — 2026-11-11

### Added
- ★ **Analysis reports in the interface**: Reports → *Analysis reports* lists every report the digital engineer wrote (the AR-… numbers in the e-mails), with the incident it belongs to and what it found. You can find one by number, device or text, open it again and send it again. Typing `AR-745` in the search box opens that report.
- **MCP**: the health monitor tool now says that it also returns Windows services that stopped with an error.

## 0.4.405 — 2026-11-11

### Added
- **Search** also finds service checks (by name or device) and configuration recommendations (by title or device) and opens the services page or the device.
- **Ask**: "Which Windows services are stopped?" lists the automatic services that stopped with an error, per host.

## 0.4.404 — 2026-11-11

### Fixed
- **Search** now finds the settings added over the last weeks: Hosts (monitoring set-up), Credentials, Host probes, Host agents, Traffic statistics (categories and own rules), Router exposure, Gateway, AI agents, Sign-in security, HTTPS, Client certificates, SCIM, Roles, Approvals, Session recordings, Access review, DNS registration, Reliability target, Analysis reports and the Plugin guide, and the HUD page. A test now fails when a settings section is added without being searchable.

## 0.4.403 — 2026-11-11

### Fixed
- **Health page**: a storage system whose pool is filling up (or has a failed disk) was listed twice: once for the pool ("pool storage1 is 86.3% full") and once for the system ("health is warning"). The system line is now left out when its own pool or disk already explains it; a system that is not reachable or critical is still listed.

## 0.4.399 — 2026-11-11

### Changed
- The Windows readout now sends the list of services and Netlens decides which stopped ones matter (automatic services that stopped with an error, as before). Hosts with the read-only probe keep working as before; the probe script is now version 8.

### Fixed
- The device page no longer refreshes (and closes) the *Limits for this device* box while it is open.

## 0.4.398 — 2026-11-11

### Fixed
- **Setting up monitoring for several Windows hosts at once** no longer fails with "neither SSH nor WinRM is open on this host" on hosts that are ready. The scan does not record the https WinRM port (5986), so a host that showed only 5985 in the scan was refused even though adding it on its own page worked. Netlens now tries the ports (22, 5986) on the host itself when the scan did not show one, uses 5986 when it answers, and the host list shows "WinRM ?" instead of a warning for such hosts and includes them in "not monitored".

## 0.4.394 — 2026-11-11

### Added
- ★ **Configuration recommendations**: from the settings a router or controller reports (ASUS, UniFi, Omada), Netlens now points out what looks wrong: a DNS server that is public next to local ones (and when it looks like a typing mistake, such as 102.168.0.200 for 192.168.0.200), a single DNS server, remote administration from the internet, Telnet, SSH from the internet, an admin page over HTTP, UPnP, WPS, a firewall that is off, a DMZ host, Wi-Fi without a password or with WEP/WPA/TKIP, port forwards to dangerous ports (Remote Desktop, SMB, databases...) and "allow everything" firewall rules. They show on the device's Configuration card with the steps to fix, on the dashboard, in Ask, through the MCP tool `get_config_advice`, as a *Configuration recommendation* event for notifications, and in the problem list. A finding that is intended can be accepted with a reason: it then stays out of the problem list but remains visible on the device. Administrators only.
- **Second opinion from the language model** (optional, needs the digital engineer and Insights): a button on the Configuration card sends the settings, with addresses anonymised like every other question, and shows what else the model sees. Only findings that cite a setting that really exists are kept, an unchanged configuration is not sent again, and the answer is advice, never an alert.
- **Plugins**: ASUS 1.6.3 also reads the second DHCP DNS server.

### Fixed
- A plugin that starts reading more settings after an update no longer raises a *Configuration changed* event for every new setting; only a changed value of a setting both versions read is a change.

## 0.4.387 — 2026-11-10

### Added
- ★ **Configuration change control**: a router, firewall or controller plugin can now report its settings (networks, Wi-Fi, port forwards, firewall rules, UPnP, remote administration), and Netlens keeps the latest set and tells you what changed between two syncs: **Configuration changed** in the timeline, in notifications and in "What changed before it broke?", with the before and after of every setting on the device page (administrators only). The first read is only a baseline. Nothing is written to a router, and Netlens drops any setting whose name looks like a password, key or token. A section a plugin could not read is not reported as a change.
- **Plugins**: the ASUS, UniFi and Omada plugins have a new setting, **Record configuration changes**, off by default. ASUS 1.6.2 is released to the plugin store (needs this Netlens); the UniFi and Omada changes are in the repository but not released yet. The UniFi and Omada readers are tested against simulated controllers only.

## 0.4.386 — 2026-11-10

### Changed
- **Router exposure check**: the findings are no longer only on the Settings page. A risk or warning appears in the dashboard's "needs attention" list (and so in reports and Ask), as a line on Network health, and in the MCP tool for the network checks. Nothing is shown while the check is switched off.

## 0.4.385 — 2026-11-10

### Fixed
- **Router exposure check, admin page**: Netlens now reads what the plain-HTTP admin page really does before anyone signs in. It is OK when the server or the page itself sends the browser to HTTPS (an HTTP redirect, a meta refresh, a script, or the HTTPS redirect of ASUS routers), and it follows the small redirect pages that routers put in front of their login page. It is a warning when the sign-in form or a Basic login is served over plain HTTP, even when HTTPS also exists. A page that only shows a status page, with HTTPS available, is OK. The UPnP question is now also asked on the multicast group, because many routers only answer that.

## 0.4.384 — 2026-11-10

### Fixed
- **Router exposure check**: an admin page that answers on port 80 but also offers HTTPS (on 443 or 8443, as ASUS routers do) is now reported as OK, with a note that choosing HTTPS only would rule out a plain login completely. Only a page with no HTTPS at all is a warning.

## 0.4.383 — 2026-11-10

### Fixed
- **Router exposure check**: an admin page on port 80 that sends the browser on to HTTPS (for example to port 8443) is no longer reported as plain HTTP, because Netlens now follows what the page answers. The admin password and WPS are no longer listed at all, since they can not be seen from outside the router.

## 0.4.382 — 2026-11-10

### Added
- ★ **Router exposure check**: Netlens can now check what the gateway itself exposes to the network: provider remote management (TR-069 on 7547, 4567, 30005), Telnet, SSH, FTP, MikroTik Winbox, an admin page without HTTPS, and UPnP including the port mappings that devices have opened. Each finding shows the evidence and numbered steps to fix it, and there is a score out of 100. A risk or warning that was not there on the previous run raises "Router exposes something new". It is off until you switch it on in Settings → Network checks, it only reads, it never logs in or tries a password, and every run is in the audit log. Where it cannot know something (the admin password, WPS, or a router that answers nothing) it says unknown. Ask and the security overview include the findings.

## 0.4.381 — 2026-11-10

### Fixed
- **Load average of a container (LXC)**: a container no longer reports a load average, because it can only see the one of the whole machine, which made a quiet container look overloaded.

## 0.4.380 — 2026-11-10

### Fixed
- **Processor use of a container (LXC)**: a container is now measured by what it used itself, not by what `/proc/stat` shows. On a Proxmox node that file can show the physical cores the container is pinned to, including the virtual machines running on them, so a frozen VM next door looked like a container with 90% processor use and raised false warnings, anomalies and analysis reports. Ordinary hosts and virtual machines are measured as before.

## 0.4.379 — 2026-11-09

### Added
- ★ **Lock it to one access point?** For a Wi-Fi device that looks fixed in place (a server, printer, TV, camera, smart plug...) but keeps hopping between access points, Ask ("What is wrong with X?") now names the access point that served it best (average signal and band against the other one) and suggests locking it to that one in the Wi-Fi controller. Netlens only advises; it does not change the controller. The same advice is in `GET /api/devices/{id}/wifi`.

## 0.4.378 — 2026-11-09

### Fixed
- Uptime on a wide screen (two or three rows side by side): the response-time graph no longer overlaps the availability bars; the two graphs sit side by side on a second line of each row.
- Switching the Response-time graphs box, the sort order or the filter on Uptime no longer triggers "You have changes that are not saved" when you leave the page.

## 0.4.377 — 2026-11-09

### Added
- ★ **Traffic by category** (Statistics → Network, and on the device page): the applications and domains a router reports are grouped into categories (streaming, social media, messaging, gaming, shopping, cloud, software updates...), next to the list of applications. Your own rules (`*.example.com` or a word) refine it; names nothing matches show as "Uncategorised".
- ★ **Categories only** (Settings → Traffic statistics → What is kept): store only the category, so no application or domain name ever reaches the database. New installs start this way; an install that already holds names keeps them until you choose. Switching rewrites what is stored and cannot be undone.
- ★ **Show a category as…** (same card): show a whole category, such as Adult or Social media, under another label such as "Others", for the privacy of the people on the network. The names of such a category are never stored, and the statistics, device pages, Ask and the reports only see the label. Setting it rewrites the stored history after a warning; that cannot be undone.

## 0.4.376 — 2026-11-09

### Fixed
- Leaving the Replay of an incident, the time machine of the HUD or the outage picker of a device no longer asks "You have changes that are not saved": their sliders and menus only change what you see.

## 0.4.375 — 2026-11-08

### Added
- ★ **Replay an incident** (Insights, button on every incident): the devices of the incident on the network tree turn red and green in the order they went wrong and came back; play it or drag the slider.
- ★ **A year of availability** (device page, under Uptime): one square per day, from green (a full day) to red, with a dot on the days a firmware or system change was logged; hover a square for the day, the percentage and the outages.
- **Traffic flow** (Statistics → Network, when a router plugin counts traffic): devices on the left, applications on the right, the width of a band is the amount of traffic. The router counts devices and applications separately, so a band never says which device used which application.
- **Roaming** (Statistics → Network → Wi-Fi): the access points as dots and the moves of clients between them as arrows, thicker for more moves, for the range you chose.

## 0.4.374 — 2026-11-08

### Changed
- The time machine no longer prints a sentence about the amber ticks under the radar; it is a tooltip on the strip.

## 0.4.373 — 2026-11-08

### Added
- ★ **What changed before it broke?** (Insights, on every device page under Uptime, and as a button on every incident): the ports, updates, containers, upstream devices and settings that changed shortly before an outage, ranked by how close in time and how related they are. Pick any recent outage. They are suspects, not proof, and the page says so.
- ★ **If this goes down…** (device page): what depends on the device, as rings around it (one ring per level, a dot per device, green online, red offline) and as a list, plus its containers and service checks, with a risk and a sentence such as "If switch goes down, 14 devices in 3 levels depend on it. 2 of them are always-on." Use it before you reboot or unplug something.
- **Ask and the MCP server know both**: "What changed before the camera went offline?" and "What would break if I reboot the switch?" (tools `causes` and `impact`, and `get_device_causes` / `get_device_impact` for assistants).
- **Time machine (HUD)**: amber ticks on the strip show where something changed, and a device that went down shortly after a change on itself or on the device above it says "after: <what changed>".

## 0.4.372 — 2026-11-08

### Fixed
- **Ask: plugin answers separate old failures from current ones**: each plugin now carries whether its latest sync worked and when its last error happened, so a failure from two days ago is no longer described as an ongoing problem.
- **Ask and the change list: real totals**: "1000 changes made" was the cap of the list, not the number; the counts now come from the database.

## 0.4.371 — 2026-11-08

### Added
- **Your own certificate authorities for plugins** (Settings → Plugin manager): paste the CA certificate of your company once, and every plugin accepts devices whose certificate it issued (the host name is still checked), instead of switching "Verify TLS certificate" off per plugin.
- **A warning after "Test connection"** when a plugin sent its login over plain http.

### Changed
- The last browser pop-ups for typing (rename a remote site, customer, the access-review note, a client-certificate identity, the reason for denying an approval, the device to try a remediation rule on, copying a share link) are proper dialogs. The last inline styles became shared classes.

### Fixed
- **An outdated plugin runner is named**: when the optional plugin-runner container runs an older Netlens version than the app, plugins now say "recreate the plugin-runner container" instead of "No module named …".
- **Ask with a language model:** a model that answered with something that is not a tool name (for example a list) made the question fail with an error; the built-in logic now answers instead.

## 0.4.370 — 2026-11-08

### Fixed
- **CSV downloads of the audit log and of the access review** no longer put a stray apostrophe in front of every empty cell, and a text starting with a tab or a line break is also protected against being run as a formula by a spreadsheet (one shared rule for all CSV files).
- **Reports for business hours only** count the right hours on the two days a year the clock changes (before, the day was shifted by an hour).

## 0.4.369 — 2026-11-08

### Changed
- **Passwords are no longer typed into a browser pop-up.** "New password", "New API token" (one form instead of four questions) and "Reset 2FA" in Users & tokens use a proper dialog: password fields are masked, every field has a label, Escape cancels.
- **Every form label now points at its field** (click the label to focus it; screen readers read it), on every page.
- **Long explanations are shortened** on 10 settings pages: the first sentences stay, the rest opens under "More". Export and Roles explain what they are for; about 25 widths and margins written on single fields became shared styles.

### Fixed
- **Slow answers no longer overwrite newer ones** on Audit log, What changed, Vulnerabilities, Statistics and Scans & events (typing in a search box or switching a filter quickly could show the result of an older request).
- **The weekly clean-up of old data works in pieces of 10,000 rows**, so a long history no longer blocks other writes for minutes, and a clean-up that fails says so in the system log (before it silently did nothing).

## 0.4.366 — 2026-11-08

### Changed
- ★ **All plugins talk to their device through one shared HTTP client** (`netlens_http`, built into Netlens). The certificate and host name are checked in the same way everywhere (unless you switched "Verify TLS certificate" off, or pinned a fingerprint, which is checked before anything is sent), every call has a timeout and a size limit, proxy settings of the host are ignored, and login details are never sent on to another host in a redirect. Before, each of the 55 plugins carried its own copy of this code. The plugins have a new patch version that needs this Netlens; the plugin store offers them as updates.
- The 17 plugins that were Verified in the plugin store stay Verified in their new versions (carried over by the maintainer, not re-tested on hardware); the others are Community until they are reviewed again.
- Unraid: a redirect to another host name is no longer followed with the API key (only to the https address of the same server).
- Plugin authors: `plugin-index/tools/static_scan.py` flags plugins that switch certificate checking off themselves, open their own HTTP connection or read an answer without a limit, and `app/plugins/PLUGINS.md` describes the client.

## 0.4.365 — 2026-11-08

### Changed
- **Alerts are sent from the background.** A webhook or mail server that hangs no longer holds up the service checks, the scans and the beats (it happened exactly during an outage). One send round runs at a time; requests made meanwhile are folded into one more round.
- **Settings → Analysis reports** is a page of its own (it was at the bottom of Host probes, together with "Privacy and records").
- **Share links:** "Copy link" and "Delete" stay in the row, the rest (Open, Edit, New address) is under "⋯".
- **Uptime overview:** the little bars look at the last two days only, so the page stays fast on a big history (a device without checks for two days shows no bars).

### Fixed
- **One failing step of the hourly upkeep no longer skips the others** (before, a failing scheduled backup also skipped the CVE check and the speed test for an hour). The deletes of old results and audit lines run in a thread and have an index.
- Plugins say "cannot reach …" in every error (five said "cannot connect"), and 15 plugins now carry their homepage in the manifest.
- File and time formats in Backup, Database and Stability use the shared formatters, so sizes and durations read the same everywhere.
- Field widths in the settings follow three sizes instead of a width written on each field.

## 0.4.364 — 2026-11-07

### Fixed
- **Host probe settings are saved all or nothing.** A wrong value for the analysis summary style or the address of this Netlens now refuses the whole change instead of saving the other fields first.
- **Ask no longer fails when a port is given as text** (for example "port abc") in the device search.

## 0.4.363 — 2026-11-07

### Fixed
- **A double click or double Enter no longer saves twice** (two tokens, two groups, two shares): an identical change that is still on its way shares its request.
- **Saving the results of a big scan no longer makes the pages and background loops wait.** It runs in its own thread now.

## 0.4.362 — 2026-11-07

### Fixed
- **A recovery ends only its own problem.** When one device has several things that fail (two services, two disks), the recovery of one no longer ends the escalation or the incident of the other. Events now remember what they are about; older events behave as before.

## 0.4.360 — 2026-11-07

### Fixed
- **Restore from file and plugin upload work with the extra confirmation switched on.** They did not ask for the password or code and failed with "step up required".
- **Editing a notification channel while a send round is running is no longer undone.** The round wrote back the list it had read at its start; now it stores only how far each channel got.
- **Maintenance, Notification channels, Share links and Credentials keep what you typed** when the card redraws after another action (a password is never kept).
- **The remote-site banner no longer adds a new "site is slow" listener on every session refresh.**

### Changed
- **A scan that finds no device at all no longer marks everybody offline.** That is far more likely a problem on the scanning machine (network card, cable, firewall) than every device going dark; a warning is written to the log and the next scan decides.

## 0.4.359 — 2026-11-07

### Fixed
- **A device or item number that is far too large** (more than 63 bits, for example `/api/devices/99999999999999999999`) now answers "not found" instead of a server error (73 addresses were affected).

## 0.4.358 — 2026-11-07

### Fixed
- **Plugins that read XML from a device (Hyper-V, Palo Alto, QNAP, vSphere) refuse a document with a DOCTYPE or entities.** A device, or someone in between, could otherwise send a small document that expands to gigabytes and exhausts the memory of the plugin process.

## 0.4.357 — 2026-11-07

### Fixed
- ★ **Single sign-on: the sign-in is only accepted in the browser that started it.** A link that carried somebody else's sign-in answer could sign the person who opened it in as that other person. Netlens now remembers in the browser which sign-in it started (a cookie that lives ten minutes) and refuses an answer that comes from another browser.
- **Single sign-on: the audit log names the right person.** The line "Signed in with single sign-on" took the person of the newest session of anybody; with two sign-ins at about the same time it could name the wrong one.

## 0.4.355 — 2026-11-07

### Changed
- ★ **Plugins check the certificate of the device by default.** For 25 plugins (ASUS, Ceph, Greenbone, Hyper-V, Incus, InsightVM, Kubernetes, MikroTik, Nessus, NetApp, Omada, OpenMediaVault, OpenWrt, OPNsense, Portainer, QNAP, Redfish, Rockstor, Synology, TrueNAS, UGREEN, UniFi, Unraid, vSphere, VyOS) "Verify TLS certificate" was off when you set the plugin up; it is now on, like in the other plugins. **Plugins you have already set up keep the choice you saved.** For a new set-up with a device that has its own self-signed certificate, turn the box off (the help text says so), or give Greenbone, InsightVM and Nessus the fingerprint, which pins the exact certificate.
- **The help texts** of the box now say what it does instead of telling you to leave it off.

## 0.4.354 — 2026-11-07

### Fixed
- **Devices page:** a slow answer for an older search or filter can no longer replace the newer list, and a failed refresh keeps the list on screen instead of showing "No devices yet".
- **Links from scanners and plugins** (Smart home, Vulnerabilities) are only made clickable when they are web addresses (http or https).

## 0.4.352 — 2026-11-07

### Changed
- **Settings, On-call schedule:** the choices "Reached through" and "Who" are tick boxes now (they were list boxes that looked like grey bars), the days of a shift sit in one row, and the Remove buttons are outlines instead of large red blocks.
- **Settings, Network checks:** Save and Check now sit side by side in the usual button row.
- **Settings, Users & tokens:** a user's row shows Disable and Delete; the rarely used actions (New password, New API token, Reset 2FA, Break-glass, Certificate, Sessions, Limit to groups or sites) are behind a "⋯" menu instead of seven buttons that wrapped over three lines.

## 0.4.351 — 2026-11-07

### Fixed
- ★ **Uptime history is no longer wiped.** The hourly availability figures (kept 400 days) were deleted completely when the device with the newest checks was deleted, or when the old checks had been pruned until none were left. They now stay, and the checks that follow are counted as usual.
- **A failed scan can no longer leave itself at "running".** The scan's database connection is now released before the failure is recorded; before, it could keep the write lock, so the scan stayed "running" and the regular device checks stopped until a restart.
- **A critical alert is no longer held back in quiet hours** when more than 500 ordinary events were waiting before it.
- **The passive listener no longer stops by itself** on a busy network: the list of devices it has heard was changed from two threads at once.
- **Faster performance graphs:** the roll-up and clean-up of the stored measurements no longer read every row each time (an index on the time).

## 0.4.350 — 2026-11-07

### Fixed
- ★ **The page no longer refreshes or rebuilds while you are editing.** Netlens now notices by itself when a field has the focus or holds something you typed that is not saved yet, and then:
  - the pages that refresh on a timer (the device page, Remote sites, Health) skip that round and catch up as soon as you are done;
  - a card that is rebuilt after a save or an action (Users, Groups, DNS, Escalation, Host agents, Database, the CVE check, the speed test) keeps what you typed in its other fields;
  - signing in again after the session ran out, or switching on a second factor, no longer rebuilds a page that holds unsaved text;
  - leaving a page with unsaved changes (menu, link, back button, closing the tab) asks first.
- **The recovery codes of an authenticator app stay on the screen** until you press "I have saved them"; the page was rebuilt right after the second factor was switched on and they could disappear.
- **Menus and sections you opened stay open** when a page refreshes (the "⋯" menu on Services, the folds on Health and others), and a field you are typing in is no longer replaced.
- **Device page:** ticking only "Gentle scanning" counts as a change, and a reload after a save is no longer dropped when a timed reload was already running (the page looked as if the save was undone).
- **The CVE check** stops polling when you leave the settings page.

## 0.4.349 — 2026-11-07

### Fixed
- **Scans page: it now reacts when a scan finishes.** It listened for the "scan finished" signal in the wrong place and so only changed at its 10-second refresh.
- **Log forwarding no longer shows the word "null"** below the options when nothing has been sent yet (the same slip is fixed in the dashboard editor's choice lists).
- **HUD for viewers.** The scan glow, the time machine, the reliability figures and the traffic panel were refused for accounts that may only look (viewer role); they now load. A customer view (limited to some groups) gets the response times and the time machine of its own devices only.
- **Plugins no longer pass login details on in a redirect.** A redirect to another host drops the Authorization header, cookies and API keys, and a redirect to a file, to the cloud metadata address or from https back to http is refused. The link to a central Netlens follows no redirect at all, so its token cannot be sent anywhere else.

## 0.4.348 — 2026-11-06

### Added
- **HUD: a "T" button switches the text on the radar on or off.** It sits at the top left of the radar panel. With the text off the ring labels, the group names and the names in the constellation are gone (hovering still shows a name), and the Group view no longer keeps room for its names, so the radar gets the whole box. The choice is remembered.

## 0.4.347 — 2026-11-06

### Changed
- **HUD radar, Group view: tidier names.** The names in the corners with lines to the slices looked messy with many groups (long lines crossing each other and the radar). Each group name is now written along the rim, outside the circle, in the middle of its own slice and in its colour. There are no lines, a name only gets the width of its slice (longer names are cut with "…", hover shows the whole name), and the text follows the circle without standing on its head. The radar is a little smaller in this view only, to leave room for the names.

## 0.4.346 — 2026-11-06

### Changed
- **HUD radar, Group view: the radar stays as large as in the other views.** The group names no longer ring the circle (which made the drawing area wide and the radar small). They now sit in the four corners of the box, in the colour of their group, each joined to its slice by a thin line. A corner holds three names; a twelfth or later group is written inside its slice.

## 0.4.345 — 2026-11-06

### Changed
- **The HUD radar fills its box.** The drawing area was wider than the circle (room for the names beside it in the Group view), so in a narrow panel the radar came out small. Now the area hugs the circle in the Hash, Depth and Response views and in the time machine, and only the Group view keeps the extra room for its names.

## 0.4.344 — 2026-11-06

### Changed
- **Time machine: the same layout buttons as the radar.** Hash, Depth and Group now also arrange the blips of the time machine. Response is not offered there, because only up and down are kept of the past, not the response times.

## 0.4.343 — 2026-11-06

### Changed
- **Constellation: names only on devices that have others connected below them** (routers, switches, hosts). Every other star shows its name when you hover over it.

## 0.4.342 — 2026-11-06

### Changed
- **HUD radar panel: one compact row.** The four layout buttons (Hash, Depth, Group, Response) are back as they were, and what the panel shows is chosen with a ☰ menu next to the title: Radar (the default), Constellation or Time machine. The explanatory text under the buttons is gone, the buttons are much smaller, "Full screen" is a small icon, and on a narrow panel the title makes room. The Containers switch only appears in the constellation, which is the only place that draws containers now. In the time machine the controls are one small row, the speed reads "6 min/s", and on a short screen the incident strip and the event list are left out so the radar keeps its room. The constellation writes the names of the busiest devices only, without overlap and never over the edge.

## 0.4.341 — 2026-11-06

### Fixed
- **The HUD page is readable in the light theme.** The page was drawn for dark backgrounds, so in the light theme the panels came out grey with unreadable text and neon colours. In the light theme the panels are now light with dark text, and the radar, the gauges and the traffic graph are dark instrument screens so their colours stay clear; the event and attention lists use darker red and amber. The dark theme and the HUD look are unchanged.

## 0.4.340 — 2026-11-06

### Added
- ★ **HUD: constellation and time machine.** The radar panel has two new views next to Hash, Depth, Group and Response. **Constellation** draws every device as a star and the network links as lines; each check sends a pulse of light from the top of the network down to the device, a device that does not answer flashes red, and everything behind a broken device turns grey. **Time machine** replays the last 6 hours, 24 hours or 7 days on the radar: drag the slider or press play, blips turn red as devices fail and a ring spreads from every change, and a strip shows how many devices were online with the incidents marked. It uses the stored checks (new `GET /api/uptime/replay`, which returns only the changes), so nothing new is collected. "Unreachable" is worked out from today's network layout, and containers have no checks, so they are not part of the replay.
- ★ **HUD: full screen for the radar panel.** A "Full screen" button on the radar panel shows only that panel on the whole screen (Esc to leave), in every view.
- **HUD: show containers.** A "Containers" switch adds the containers and apps that plugins report (Docker, LXC and so on) to the radar and the constellation, as small blips that circle their host. A click opens the host. The choice is remembered.

## 0.4.339 — 2026-11-06

### Changed
- **HUD radar: the glow comes when the sweep arm passes the blip.** A blip whose device was checked no longer lights up at once; it waits and glows at the moment the turning arm of the radar reaches it, so the radar looks like it is doing the checking. Devices checked since the last turn glow as the arm sweeps by, one after the other, instead of all together.

## 0.4.338 — 2026-11-06

### Changed
- **HUD radar: a blip glows when its device is checked.** Each time a check of a device has run (the ping of a scan or of the fast beat), its blip flashes once with a ring in its own colour, green for online and red for offline. Devices that are down no longer blink all the time; they glow on every check like the others, so a steady red blip means "checked and still down". Reduced-motion settings still switch the animation off.

## 0.4.337 — 2026-11-06

### Fixed
- **A scan answer without a MAC no longer creates a second device.** When a scan could not read the MAC address of a host (for example while the program ran out of open files), the answer became a new device "without MAC" next to the real one, so the same machine appeared twice. Now an answer without a MAC is counted for the device that holds the address, when that device has a MAC and was seen in the last 7 days. A different MAC on the address is still reported as "IP reused", and a device that is only known by its address (behind a router) is left alone.

## 0.4.336 — 2026-11-06

### Added
- **Add many devices to a group at once.** Settings → Groups has a new "Add devices to a group" section: pick the group, filter the device list (by name, address or group, by default only devices without a group), tick devices or press "Select all shown", and add them in one step. The same section can take devices out of their group.

## 0.4.335 — 2026-11-03

### Fixed
- **Looking at a remote site no longer clogs up when the site answers slowly.** A page that gave up waiting (after 30 seconds) stayed in the queue, so the site still worked on it later while the pages that mattered timed out too, and a page that polls (the scan status) queued a copy of the same question every few seconds. Now the same question that is still being answered is asked once and shared, a question nobody waits for any more is dropped before the site sees it, and the remote site's relay has its own threads so the application's other work cannot hold its answers back. An answer that could not be handed over is tried twice, and the log says why. While the site is slow the banner says so, instead of leaving blank pages without a word.

## 0.4.334 — 2026-11-02

### Fixed
- **A disk or interface that is gone no longer stays a problem.** When a mount disappeared from a host (a container was stopped, a share unmounted), its last reading stayed on Health and the dashboard for ever, for example "Disk full 96%" for a mount that no longer exists. A reading that the host no longer reports is now dropped, as long as the rest of the same kind was read in that round; if the mount comes back full, it is a problem again.

## 0.4.333 — 2026-11-01

### Fixed
- ★ **The program watches itself.** On 1 November a Netlens container ran out of open files (the limit was 1024), after which every request and every background task failed with "unable to open database file" while the health check still said "healthy", so nothing restarted it. Now the limit is raised at start, the health check reports "unwell" (HTTP 503) when the database cannot be opened or 90% of the open files are in use, and after two minutes of that the process ends so the container restarts by itself. From half full onward the log says what the open files are, to find a leak.

## 0.4.332 — 2026-10-30

### Changed
- ★ **Settings are more compact.** Explanations now sit behind a "?" next to the heading or the field they belong to, instead of paragraphs between the controls. Spacing is tighter, the scan presets are one row of buttons, and the "you would not be told about" warning on Notification channels is a short line with a list you can open.

## 0.4.331 — 2026-10-30

### Added
- Two new dashboard cards: **Networks** (how many scanned networks answer, which went quiet) and **Bonded connections** (how many bonds have all their links up). They appear once you have a network or a bond; "Add all cards" includes them.

## 0.4.330 — 2026-10-30

### Added
- **Dashboard: "Add all cards".** While customizing, one button puts every available card on the dashboard so you can see everything and remove what you do not want.

## 0.4.329 — 2026-10-29

### Changed
- The manual has pages for the networks, hosts behind a router, bonded connections, link-down alerts, network cards and several addresses on one card (on the website too); the README sections were reorganised to match.

## 0.4.328 — 2026-10-29

### Added
- ★ **Why does a network not answer? A test per network.** *Settings → Networks → Test* looks at the route to the network (`ip route get`), whether its gateway answers, and whether the devices that used to be there (always-on devices, routers, switches and servers first) answer ping and TCP probes. It tells a missing route, a gateway or tunnel that is down, a firewall that blocks the probes and a VLAN that is not carried to this host apart, in plain words. It only asks; nothing is changed. The assistant has it as the MCP tool `test_network`.
- ★ **Router and DHCP clients help scans.** The client list of every router, controller or DHCP plugin (leases, connected clients: Kea, Pi-hole, OPNsense, MikroTik, UniFi, Omada and the others) now also gives the scan a MAC address for hosts it only finds by address, the same way the ARP table of a router does. And *Settings → Networks* lists the clients such a source reports in a scanned network that no scan found (asleep, switched off, or ignoring every probe), so a device that hides from probes is no longer invisible. They are only listed; devices still come from the scans.

### Changed
- **A network card you linked to its host is no longer counted as another device** in the totals, the online count, the new-device counts, the daily history and the reports (the card is still monitored by itself, and counted as a network card).

## 0.4.327 — 2026-10-29

### Changed
- ★ **Networks are the list of what is scanned; "Scan ranges" is gone.** *Settings → Networks* has a **Scan** switch per network. The networks on this host's own network cards appear by themselves and are scanned; add a VLAN or a routed network (or a network behind a VPN) with *Add a network*; untick one to leave it out (its devices and history stay). A network you added can be removed, a detected one only switched off, and `NETLENS_RANGES` puts its ranges in the list at start. The setup guide's network step uses the same list (tick the networks, add another). An installation that had its own ranges keeps scanning exactly those, the networks of its cards are listed but not ticked, so nothing changes until you decide. The web terminal is limited to the scanned networks. For scripts, `PUT /api/config/ranges` still works (exactly those networks are scanned); `/api/networks` and the MCP tools `add_network` and `update_network` are the new way.

## 0.4.326 — 2026-10-29

### Added
- ★ **Networks: the ranges you scan, with a name, a state and the devices in them.** *Settings → Networks* lists every scanned range (a VLAN, a routed network, a network behind a VPN) with a name you can give it, how many devices live in it, how many hosts the last scan found against the usual number, and how many devices have no MAC address. A scan covers all ranges in one run, so a range that becomes unreachable (a firewall rule, a VPN that went down, a routing change) never failed the scan: its devices just went offline one by one. Now a range that had hosts and has none, or far fewer, for two scans in a row raises **Network went quiet** (`network_quiet`, a dashboard problem, selectable in alert channels), and **Network answers again** when it recovers. The Devices page can be filtered by network, the device page names its network, and the assistant and MCP (`get_networks`) can answer questions about them.
- ★ **MAC addresses for hosts behind a router.** nmap sees a MAC address only on its own network segment, so a host on a routed VLAN or over a VPN was identified by its address alone: a DHCP lease that changed looked like a new device. A health monitor over SNMP on a router or layer-3 switch now reads its ARP table (both the classic and the newer IP-MIB table, every five minutes, automatically for devices typed router or switch; choose *Always* or *Never* on the monitor), and a scan gives a MAC-less host the MAC the router reports for its address. A device that was stored by address keeps its history. The scan's own MAC is never replaced, entries older than an hour are not used, and a MAC that answers for more than eight addresses (a proxy-ARP router, NAT) is ignored, so it cannot merge hosts.

## 0.4.325 — 2026-10-29

### Added
- ★ **Alert when a link goes down on a monitored host.** A new limit, **Link down** (Monitoring → Health → When to warn), warns when the network cable of an interface loses its link. It is off by default, because a switch has ports with nothing plugged in; switch it on in general, or for one host (the host's **Health monitoring** card, *Limits for this device*) and name the interfaces to watch, for example `eno1, eno2` for the cards of a bond. SSH monitors of Linux hosts now read the carrier of every interface (SNMP monitors already did). The alert is a normal health warning ("nas: the link of eno2 is down") and goes through your alert channels; a switched-off limit no longer leaves an old problem on the dashboard.
- **Network cards: two MAC addresses, one host.** A host with two network cards shows up as two devices. On either device's page, **Network cards** links them: the main device lists its cards (with their state and "2 of 2 network cards answering"), the card says whose it is, and DNS registers the host's own name only (a card with a DNS name of its own, or set to *Always register*, is still registered). Each card is still monitored by itself, so a card that stops answering is still reported.

## 0.4.324 — 2026-10-29

### Changed
- **A bonded connection now shows on the switch too.** The ports you ticked for a host's bond are marked on the switch's page: in **Switch ports** the *Connected* column names the host and the bond (also on the ports where the switch learned no MAC address), and in **Connected devices** the port shows the host with "(bond)" and says which bond it is part of.

## 0.4.323 — 2026-10-29

### Added
- ★ **Bonded connections: a lost link in a bond (NIC teaming, LACP) is reported.** A bond shows up as one network card, so a scan cannot see that one of its cables went down. On the host's page (Network tab), **Bonded connection** lets you tick the ports of a switch (one that a switch plugin reads) that carry the bond. When a member loses its link Netlens raises `link_degraded` ("TrueNAS bond: 1 of 2 links up; no link on port 4") and `link_recovered` when all are up again; the dashboard lists a bond that lost a link (a warning) or all links (a problem), the AI assistant can answer "did a bond lose a link?", and the event can be sent to an alert channel. A switch that has not reported for half an hour makes the state *unknown*: nothing is claimed.

## 0.4.322 — 2026-10-29

### Added
- ★ **Devices with several addresses.** A device that answers on two addresses with the same MAC at once (a fixed address next to a DHCP lease, a virtual or failover address) no longer makes its entry switch addresses at every scan, which filled the history with address changes and could move its DNS record back and forth. Netlens counts the addresses a MAC answers on; after three scans in a row with two or more it keeps the primary address where it is while that address still answers, and reports an address change only when the primary address really stops answering. A lease that is handed over (old and new address answering together for a scan or two) and a device that really alternates between addresses are reported exactly as before. On the device page, **Addresses** has a box "Several addresses on purpose" and a choice of the address Netlens and DNS should use; if the chosen address stops answering, Netlens follows the device and the Investigate result says so.

## 0.4.320 — 2026-10-29

### Added
- ★ **Session recording (Enterprise and the trial).** Web-terminal sessions can be recorded: what the host sends to the screen, with timing, each piece encrypted and authenticated with its position; what is typed is not recorded. The file's hash goes into the audit chain, playback says whether the recording is verified, retention deletes old ones, and watching, downloading and deleting are audit lines (and need step-up when it is on). Settings → Session recordings.
- ★ **Access review and a signed evidence pack (Enterprise and the trial).** Settings → Access review: every account with role, sign-in method, second factor, tokens and last sign-in, findings in plain words, a CSV, a signed pack whose hash is in the audit log (and a way to verify one), "mark as reviewed", and a reminder when the review is old. A custom role can be given read-only access to it.
- ★ **Group → role map for single sign-on and SCIM provisioning (Enterprise and the trial).** Map identity-provider groups to viewer, operator, admin or a custom role (the most privileged wins; the provider decides at every sign-in). SCIM 2.0 lets the provider make and deactivate accounts by itself, only its own accounts, never an administrator, never the last one; a leaver's sessions end at once. SAML is not built.

## 0.4.319 — 2026-10-29

### Added
- ★ **Built-in HTTPS (every edition).** Netlens can serve https itself: Settings → HTTPS makes a self-signed certificate or takes your own certificate and key (checked: PEM, key unencrypted and belonging to the certificate, not expired), or reads `NETLENS_TLS_CERT` / `NETLENS_TLS_KEY` files that your tooling renews. The key is kept readable by Netlens only and is never shown. A restart applies a change. The container health check follows. Security keys and passkeys need https.
- ★ **Four-eyes approval (Enterprise and the trial).** Opening a terminal, opening a remote desktop and restoring a backup can be made to need a second administrator's approval first (Settings → Sign-in security, Settings → Approvals): the person asks with a reason, another administrator approves or denies, an approval is good for one use, for that target, for a few minutes. Nobody can approve their own request; it needs at least two administrators; break-glass accounts are exempt; the access token cannot ask. An alert goes out when somebody asks, and every step is in the audit log.
- ★ **Client-certificate sign-in through a reverse proxy (Enterprise and the trial).** The proxy checks the certificate and tells Netlens who it was; Netlens believes the headers only from the proxies you list, only when verified, and only for an identity an administrator linked to a user. A user with a second factor still gives it.
- ★ **The master key in an external key service (Enterprise and the trial).** With `NETLENS_KMS=vault_transit` the key file holds only a copy wrapped by a HashiCorp Vault or OpenBao transit key; the key is unwrapped at start and kept in memory. Revoke Netlens' access and a copy of the data volume is useless; after rotating the transit key, one button wraps it again under the new version. Tested on a real OpenBao.
- **Limit where administration may be done from (Enterprise and the trial).** Administrators can sign in and work only from the networks you list; Netlens refuses a list that would lock you out; break-glass accounts are exempt; `python -m app.cli clear-admin-networks` is the console fix.

### Changed
- **Customer views (a viewer limited to some groups or remote sites) are now part of the Enterprise edition.** Existing ones keep their limits; only creating or changing them needs the edition. Operators stay in Small business.

## 0.4.318 — 2026-10-29

### Added
- ★ **Custom roles (Enterprise and the trial).** Settings → Roles: a role is a viewer or an operator plus a few read-only extras from a fixed list (the audit log and its integrity check, the reports, the backups page, vulnerabilities, storage, DNS, the inventory), for example an *auditor*. Give it to a user under Users & tokens. A custom role can never change anything or reach logins, users, remote access or settings; a test checks every capability against the real routes. The base role stays the user's role (so everything keeps denying by default), customer views and administrators cannot hold one, and without the licence the user is simply their base role again. Tokens of such a user carry the extras; a read-only token still only reads. Settings → Account shows the Audit log to a user who may read it.

## 0.4.317 — 2026-10-29

### Added
- ★ **Security keys and passkeys as a second factor (Enterprise and the trial).** A hardware key or a passkey (WebAuthn) works after the password, next to or instead of an authenticator app, and is **phishing-resistant**: it signs a message that names the website, so a look-alike page gets nothing it can use. Settings → Account lists the keys and adds or removes them; sign-in and the step-up confirmation of privileged actions use the key; the policy "require a second factor" counts it; a break-glass account may use one. Only public keys are stored; the signature counter is checked; ES256, RS256 and Ed25519. The first factor also gives ten recovery codes, which work at the code step. Keys that exist keep working when a licence ends. Needs https (browsers allow keys only there and on localhost). Tested with a software authenticator and in a real Chromium with a virtual CTAP2 authenticator (registration, sign-in and step-up).

### Changed
- The step-up status answer lists the other ways to confirm (`alternatives`), and the second-factor status says whether keys are set up.

## 0.4.316 — 2026-10-29

### Added
- ★ **A tamper-evident audit log (every edition).** Each audit line is linked to the one before it with a keyed hash (derived from the master key). Settings → Audit log shows whether the log is intact and can check it now; Netlens also checks every six hours and raises a **critical event** and a "needs attention" entry when a line was changed, inserted or removed. Once an hour an **anchor line** with the newest chain value is written; log forwarding sends it to your SIEM, which keeps a copy Netlens cannot change (this covers what a chain alone cannot: removing the newest lines, or rebuilding the chain by somebody who has the key). Retention keeps the chain valid. `GET /api/audit/integrity`.

## 0.4.315 — 2026-10-29

### Added
- ★ **SSH through a bastion or a PAM session proxy (Enterprise and the trial).** A stored login can carry a route (Settings → Credentials → Reach the host). **Jump host:** Netlens signs in to the bastion with a stored login (which can live in your PAM), then to the host through it; the host's own key is still checked, and the bastion's key can be pinned. **PAM session proxy:** Netlens connects to the proxy with a user name made from a template such as `{user}@{target}`. It applies to the web terminal, SSH monitors and remediation; the audit line of a terminal session names the bastion or proxy. Tested against real SSH servers (a bastion, a proxy and a target).

## 0.4.314 — 2026-10-29

### Added
- ★ **Delinea Secret Server and BeyondTrust Password Safe as PAM providers (Enterprise and the trial), not tested on a real system.** Both check passwords out, so a password that Netlens fetched is **held for 90 seconds** (the login attempt) and then checked in, and checked in when Netlens stops. Secret Server: application user, a comment that carries the person, purpose and correlation id, check-in when it was checked out. Password Safe: API key and run-as user, a five-minute request with the same reason, reuse of a conflicting request, check-in and sign-out. Both follow the vendors' documentation and stand-in servers; the interface and `PAM.md` say so, and list what is most likely to differ.

### Changed
- A PAM login is validated again each time it is used, so an entry changed behind Netlens' back is treated like a new one.

## 0.4.313 — 2026-10-29

### Added
- ★ **CyberArk as a PAM provider (Enterprise and the trial).** Netlens retrieves a login from the **Central Credential Provider** with an application id, a client certificate (mutual TLS) and a reason that names Netlens, the person, the purpose and the correlation id, so the CyberArk audit shows who the password was for. A password that is being changed is refused, not handed out half-way. The client key is stored encrypted and never shown. **Not tested on a real CyberArk yet:** it follows CyberArk's documentation and a stand-in server; the interface and `PAM.md` say so.

### Fixed
- A missing or refused client certificate is reported as that, not as an untrusted server certificate.
- A path or account name with a trailing line break could pass the character check; the check now covers the whole text.

## 0.4.308 — 2026-10-29

### Added
- ★ **Logins from your privileged-access system (Enterprise and the trial).** A stored login can now be of kind **PAM**: it says where the secret lives in your vault and how Netlens signs in, never the secret. When a terminal, a remote desktop, a monitor, a probe or the host set-up needs the login, Netlens fetches it, uses it and keeps no copy; if the vault says no or cannot be reached, the use does not happen (no fall-back to a stored password). First provider: **HashiCorp Vault and OpenBao** (KV version 1 and 2, AppRole or token, namespaces, a private CA, mapped field names), tested on a real OpenBao. Every check-out is one audit line with the vault's request id and a correlation id sent to the vault, never the secret; a monitor writes at most one line an hour. A login can **require a reason** (ticket number or a few words) from a person; monitors and other jobs cannot use such a login. **Try it** in Settings → Credentials checks a login without showing it. A refused login appears under "needs attention" and in the answers and reports. See `PAM.md`. CyberArk, Delinea and BeyondTrust follow on the same framework.

### Fixed
- Testing a monitor with a PAM login that the vault refused now says what the vault said, instead of "the login was refused".

### Changed
- A PAM login is fetched off the event loop, so a slow vault cannot hold up the other monitors. Monitor lists and device pages never ask the vault.

## 0.4.307 — 2026-10-28

### Added
- ★ **Sign-in security (Settings → Sign-in security).** *Small business and Enterprise (and the trial):* **require a second factor** for administrators, for administrators and operators, or for everyone, with a grace period; after it a user without a second factor can sign in but only the Account page opens (every other request, including the terminal and credential store, is refused) until it is set up. Single-sign-on users are not asked (their identity provider does it) and API tokens are not interactive. An administrator can **reset** another user's second factor after proving who they are again; their sessions end, an event is raised and the audit log records who did it.
- ★ **Step-up confirmation for privileged actions (Enterprise and the trial).** The actions that matter (a terminal or remote session, the credential store, users and tokens, single sign-on, plugins, host set-up, backups and restore, remediation rules, remote-site commands, host-agent settings, the master key) ask for a fresh confirmation (default 10 minutes): a code, the password if there is no second factor, or a fresh sign-in at the identity provider for single-sign-on users. The access token and API tokens cannot confirm and are refused for these actions. A test walks every route and fails when a sensitive route is neither on the privileged list nor on the documented exceptions.
- **Session limits (Enterprise):** sign out after N minutes without activity and N hours after signing in, keep the newest N sessions per user, and see and end other users' sessions. **Every edition:** Settings → Account lists where you are signed in and lets you end other sessions.
- **Standing logins (Enterprise):** the **access token** (`NETLENS_TOKEN`) can be switched off or limited to the local network (the dashboard says to remove it once someone has a second factor); **password sign-in can be limited to break-glass accounts** (local administrators with a second factor; each use raises a critical event) when single sign-on is on; **API tokens** can have a longest life and a list of addresses they may be used from.
- A setting stays in force when a licence ends; a lapsing licence never weakens security.
- ★ **Security review against the OWASP lists (Top 10:2021, API Security Top 10:2023, Top 10 for LLM applications) and its fixes.** *Fixed:* the remediation webhook put the device name, event and detail into the **address** unescaped, so a device that chose a name like `x/../admin?y=` could change which URL was called, and a quote in a name could break a JSON body: values are now percent-encoded in the address and escaped in a JSON body. Outbound addresses that somebody typed (notification channels, remediation webhooks, the language model, the identity provider, the secrets server, the central Netlens, a registry's token address) are now guarded against **server-side request forgery**: only http(s), no credentials in the address, and no host that is or resolves to a link-local address (the cloud metadata service), an unspecified, multicast or reserved address; every redirect is checked and the name is resolved again at the moment of use; private addresses stay allowed. **Request bodies are capped** before the framework reads them (4 MiB by default, 16 KiB for sign-in, a plugin 3 MiB, a restore 1 GiB, remote-site reports 64 MiB), also when the body arrives in chunks. XML from the network (UPnP descriptions, WinRM answers) refuses a DOCTYPE and entities. **The most used passwords** and trivial patterns are refused, a password may not be the user name, and (Enterprise) the minimum length can be raised. The `Server` header is gone. The system prompts of Ask, the digital engineer and the AI report say that names and messages from the network are data and never instructions. CI now runs `pip-audit` and a bandit high-severity scan before an image is published. The result, with what is in place and what is still open, is in `docs/OWASP-ASSESSMENT.md`.

### Changed
- Sessions now record when they were last used, from which address and with what, and how the user proved who they are (password, code, recovery code or single sign-on).

## 0.4.306 — 2026-10-28

### Added
- ★ **A second factor for local accounts (free, every edition): TOTP with the authenticator you already have.** Netlens is not a TOTP provider: it only verifies the standard codes (RFC 6238) made by Google or Microsoft Authenticator, Authy, 1Password or a hardware token. Set it up under Settings → Account → Second factor (QR code, confirmation with a first code, ten recovery codes shown once). The secret is stored encrypted; a code works once (no replay); between the password and the code there is no session, only a single-use challenge that ends after five wrong codes; wrong codes count towards the same limits and alarms as wrong passwords and a correct password does not reset them; recovery codes are stored as hashes, work once and raise an event when used. `python -m app.cli reset-totp <user>` helps a user who lost both. Single sign-on users use their identity provider's second factor. The design for what builds on it (requiring it, step-up for privileged actions, session limits, the customer's PAM) is in `docs/DESIGN-PRIVILEGED-ACCESS.md`.
- ★ **A software bill of materials (SBOM) of the installation:** Settings → About → Download SBOM, `GET /api/sbom` or `python -m app.sbom`, in CycloneDX 1.5 and SPDX 2.3, made from what is installed (Python packages with licences, vendored browser libraries with SHA-256, operating-system packages) with package URLs for vulnerability scanners. The published image carries a build-time SBOM and provenance attestation, and the build keeps both documents as an artifact. Vendored since this version: qrcode-generator 1.4.4 (MIT) for the QR code.

### Changed
- `users.login` no longer starts a session for a user who has a second factor (the sign-in goes through the challenge and the code), so no caller can skip the factor by accident.

## 0.4.304 — 2026-10-28

### Added
- ★ **A new plugin kind, `metrics`, and the Prometheus (host metrics) plugin.** A host that cannot be probed (no SSH, WinRM or SNMP, no stored login) no longer needs a second agent when the company already runs **Prometheus, VictoriaMetrics, Mimir or Thanos**: the plugin reads the processor, memory, swap, disks, network traffic, load and uptime that `node_exporter` (Linux, BSD, macOS) and `windows_exporter` already report, and Netlens records them like those of any monitored host: graphs, limits and alerts, the dashboard, reports, Ask, the assistant and MCP. Hosts are matched to devices by IP address, then MAC, then name (a name two devices share is never guessed); a device that is monitored another way (SNMP, SSH, WinRM, a host agent, another plugin) is left alone. Each sync also takes the store's own history of the last minutes, so the graphs are as dense as the store's even when Netlens syncs rarely. Read-only (`GET /api/v1/...` only), HTTPS by default with optional certificate pinning, fixed queries (a job name is the only typed part, checked character by character), no names or addresses in the diagnostic report. Tested against a real Prometheus 3.15.1 with a real node_exporter; `windows_exporter`, VictoriaMetrics, Mimir and Thanos are untested. The kind is documented for plugin authors in `PLUGINS.md` (monitoring category "Monitoring & metrics").

## 0.4.303 — 2026-10-28

### Added
- ★ **Host agents: the certificate authority can be rotated without losing a host.** Settings → Host agents → *Rotate the CA* makes a new CA. New and renewed certificates come from it; the old CA stays trusted, and keeps signing the server certificate, until every host has renewed, so no host loses contact. The renewal scripts (`contrib/netlens-renew.sh`, `.ps1`) now add the new CA to `ca.pem` when they renew. The page lists the agents that still hold a certificate from the old CA; *Finish the rotation* stops trusting the old CA (refused while an agent would be locked out, or forced, which is written to the audit log), *Cancel* goes back until the first agent has a certificate from the new CA. The CA is reported in its last year (event *Agent CA ending* and a problem on the dashboard). Tested end to end with the real renewal script and the real TLS listener. Procedure in `HOST-AGENTS.md`.

## 0.4.302 — 2026-10-28

### Added
- ★ **Host agents: monitor locked-down hosts that cannot be reached from Netlens (Enterprise edition and the free trial).** The host probes, SSH, WinRM and SNMP all connect *to* a host; a locked-down host allows only an outbound connection. A standard collector on the host, the **OpenTelemetry Collector** or **Telegraf**, now pushes its readings (processor, memory, swap, disks, network traffic, load, uptime) to Netlens over HTTPS (**Settings → Host agents**). Netlens only listens: it never sends a command, a setting or an update to a host and stores no login for it. The readings are handled like those of any monitored host: graphs, limits, alerts, dashboard, reports, Ask, the assistant and MCP. Security first: the readings port (4318) needs a **client certificate** (mutual TLS), so a connection without one ends in the handshake before anything is read; certificates come from a dedicated Netlens CA via a request made on the host (the private key never leaves it), last 30 days, belong to one agent and are revoked at once, also on open connections, or come from **your own CA**; enrolment uses a one-time token (24 hours, stored as a hash) on a separate port that is open only during a window you start; JSON only, an allow-list of numeric metrics, strict limits (size also after decompression, depth, points, rate, connections), and nothing a sender writes is stored or shown, so it cannot manipulate the screens, alerts or the AI. A **gateway** collector can report for many hosts. An agent that stops sending is **silent** (event, alert, dashboard problem, Ask: "which agents are silent?", MCP `get_agent_status`); a certificate that ends within 7 days is reported too. Setup instructions for Debian/Ubuntu, Red Hat family, SUSE, Windows Server, Telegraf, FreeBSD, AIX, Solaris and other Unix (a small shell script), containers and gateways, renewal scripts (`contrib/netlens-renew.sh`, `.ps1`), the security model and the troubleshooting table are in `HOST-AGENTS.md`. Tested with the real OpenTelemetry Collector 0.164 (also as the Debian package under systemd) and Telegraf 1.40.

### Changed
- Event kinds `agent_silent`, `agent_back`, `ingest_cert_expiring` and `ingest_enrolled` are known to the alert channels, log forwarding and the incident engine. An AI assistant token can never use `/api/ingest` (it can read `GET /api/agent-status`).

## 0.4.299 — 2026-10-28

### Added
- ★ **Two new plugins for Vates VMS and XenServer.** *XCP-ng / XenServer / Xen Orchestra* (a hypervisor plugin) shows the hosts, the virtual machines with their state and addresses, and the storage repositories of Xen pools, through a Xen Orchestra or straight from a pool master (Netlens works out which); a Xen Orchestra user with the built-in *Read only* role is enough. *Xen Orchestra backup* (a backup plugin) shows what Xen Orchestra backs up per VM, the repository space and the failed runs, on the Backups page. Both can trust a self-signed certificate by its fingerprint. Tested on a real XCP-ng 8.3 and Xen Orchestra 6; install them from the Plugin store once released.

## 0.4.295 — 2026-10-28

### Added
- ★ **Ask can read any stored reading.** A new open-ended question covers every number Netlens stores for a device: uptime and **reboots**, temperature, swap, memory, processor, load, free disk space, UPS battery, fans, traffic in and out, ping time, interface errors and link state. It ranks the devices (highest or lowest) or shows one device's minimum, average, maximum and trend over hours or days. "Which devices rebooted last week?", "How hot is my switch?" and "Which servers use swap?" now have an answer.
- **Ask about what is inside the hosts, on all hosts at once:** the host probes' findings (failed services, logins, kernel and disk errors, restarts) filtered by a topic.
- **Ask about traffic per device and per application** (from the router's traffic analyser), **the network checks** (gateway, DNS, DHCP, roughly how many addresses are free in each range) and **the last backup of each guest**.
- **Device lists can be sorted, filtered and paged in Ask:** oldest or newest device, gone the longest, not seen for N days, devices without a host name, vendor or type, and page 2 of a long list. The count is always complete.
- ★ **Insights shows the questions that got no answer** (administrators only), so you can see what people ask that Netlens cannot answer yet. Only the question's text, how often and when are kept (200 at most, 90 days, no answers, no names of who asked); a switch turns it off and one button clears it.

### Changed
- A language model that gives up with "the data does not tell" is shown the tools it has not tried and gets one more chance.
- The built-in logic suggests the closest ready-made questions when it does not understand one. The model may read up to 5000 characters per tool result (was 3500).

## 0.4.294 — 2026-10-28

### Fixed
- ★ **Sign-in: the cursor no longer jumps back to the user name while you type the password.** A background refresh that found you signed out reopened the sign-in form and put the focus on the user name each time. An open form is now left alone.

## 0.4.293 — 2026-10-28

### Fixed
- ★ **Remote access: the keyboard works in an RDP or VNC session again.** Clicking the remote screen did not give it the keyboard (the screen's own mouse handling swallowed the click), so typing went nowhere while the mouse worked. The screen now takes focus on every click or touch. The "/" and Ctrl+K shortcuts of Netlens no longer fire while you type in a remote session either.

## 0.4.292 — 2026-10-28

### Added
- ★ **Ask: "which systems have errors or dropped packets on eth0?"** now has an answer. A new question looks at the network interfaces of every host at once (host probes, switch ports and SNMP interfaces), optionally for one interface name such as eth0, and lists the ones with errors or drops, with the share of all packets. Before, only one host at a time could be looked at, so the language model found nothing and said the data does not tell.

### Changed
- The language model is told to pick a tool that covers all systems for "which systems ..." questions, to try the closest tool before giving up, and to say what it looked at when a result is empty.

## 0.4.291 — 2026-10-28

### Changed
- ★ **Every page explains itself behind a "?" next to its title.** The sentence under the page title is now a small pop-up (hover, focus or tap), so the content starts higher and all pages begin the same way. The DNS page keeps its Settings link next to the title.

## 0.4.290 — 2026-10-27

### Added
- ★ **Ask your network from any page.** A box in the top bar takes a question ("what happened last night?") and shows the answer in a small panel under it, with a button to open Insights. It uses the same engine as Insights (the built-in logic, or the language model when one is connected).
- **Map: Hierarchy is a view of the map.** Choose it in the map's view menu (and as the default under Settings → Map). The Hierarchy item is gone from the side menu; its old address opens the map in that view.
- **Full-screen button on the HUD.**
- **6 hours on Uptime and Statistics**, next to 24 hours, 7 days and 30 days.
- **Services shows the same three summary boxes as Health:** checks up, down, availability over 24 hours.
- **Remote access: the last used login.** The SSH form has a "Connect as …" button for the stored login that opened a session on that device last time, like RDP has.

### Changed
- ★ **The Map opens in the Tiers view** (bands from the gateway down, no tangle of lines). The Tree layout is gone: it was not readable. A browser that had chosen it, or a Settings → Map default of it, uses Tiers.
- **The summary boxes are low and the same height on Uptime, Health, Services, Backups, Storage and Vulnerabilities.** The explanation that was written under the number is behind a small ? next to the title.
- **Uptime opens on the always-on devices** (when some are marked), and the figures for 6 hours are shown with the others.
- **DNS: no box around the list.** The sentence about the records Netlens changes is behind a ? next to the text under the title, with the link to Settings → DNS registration beside it.
- **Remote access:** the helper's state (✓ RDP/VNC helper connected) sits next to the title; "Set up RDP & VNC" only shows while it is not set up, and the set-up guide has a Close button. The SSH login form is laid out like the RDP one, the explanation of typed logins is behind a ? next to Stored login, and "Forget the saved login" is a small × beside "Connect as …" instead of a red button of its own.
- **Reports: less empty space** between the heading and the tabs.
- **Network health: a range is "nearly full" only by the devices seen in the last 14 days.** Phones that change their Wi-Fi address (a private address) show up as a new device each time; the ones gone for weeks used to be counted and filled the range on paper. The message now says how many of the devices use a private address.

### Fixed
- **The chosen time range or filter button was unreadable in the HUD colours** (dark text on a dark button).
- **The demo's questions work:** asking is read-only and is allowed in the demo.

## 0.4.289 — 2026-10-27

### Changed
- ★ **The demo shows the newer parts of Netlens.** It now has a storage system with a pool that is filling up, a disk that is degrading and open alerts (Storage); a backup server with a failed and a late backup (Backups); vulnerability findings on cameras, the NAS and a web server (Vulnerabilities); a smart-home hub with batteries that are low (Smart home); stored logins that the health monitors use (Settings → Credentials, Hosts); two hosts with the read-only probe, one with an older script so "update available" shows; a weekly maintenance window; an on-call rota and remediation rules with a few runs. The demo runs with the features of the full version switched on, never sends mail and never acts by itself, and the data stays recent while it runs.

### Fixed
- **Vulnerabilities page: saving its layout failed.** The page asked for a layout the server did not know and got an error in the browser console.

## 0.4.288 — 2026-10-26

### Security
- **The copy of the database made before the first encryption is deleted after a week.** `netlens.db.pre-encryption` held the stored passwords as plain text, and stayed on the disk for ever. Once every secret in the database is encrypted and the copy is a week old, Netlens removes it at the next start.

## 0.4.287 — 2026-10-26

### Security
- ★ **Plugin runner: plugins can run in a container of their own.** A plugin is code from somebody else. Run inside the Netlens container it could read the encryption key, the database and the tokens, and send them anywhere. With `NETLENS_PLUGIN_RUNNER` and `NETLENS_RUNNER_TOKEN` set, plugins run in a separate runner container that holds none of that (no data volume, no key, no database). If the runner cannot be reached the plugin is not run at all, never inside the Netlens container instead. Settings → Plugins says where plugins run and warns when it is inside Netlens. See the documentation “Plugin runner”.
- **The Netlens process cannot be read by a plugin that runs next to it:** it is made non-dumpable, so `/proc/<pid>/environ` and memory are closed to other processes of the same user.
- **The encryption key can be given as a file** (`NETLENS_SECRET_KEY_FILE`, for a Docker or Kubernetes secret), and Settings → Backup warns while the key is stored next to the data.
- New file docs/SECURITY-ROADMAP.md lists what the security review found and what is still to do.

## 0.4.285 — 2026-10-26

### Security
- **Hyper-V plugin 1.2.1: plain http is refused.** The plugin documented "WinRM over https only", but an address that started with `http://` was accepted, and with the Basic login the Windows password then crossed the network unencrypted. Such an address is now refused unless *Allow plain http (not recommended)* is ticked in the plugin settings.

## 0.4.284 — 2026-10-26

### Security
- ★ **WinRM over plain http (port 5985) is switched off.** Netlens' WinRM login can only use NTLM over https; over plain http the only option is Basic, which sends the Windows password unencrypted over the network (and needs the Windows host to allow unencrypted Basic). That was only blocked for public addresses. It is now refused everywhere unless someone allows it on purpose (Settings → Hosts → "Allow WinRM over plain http", logged in the audit log, off by default). Monitors that already use port 5986 are not affected; a monitor on 5985 stops with a message that says why.
- **Settings → Hosts shows which Windows hosts only have the http port open**, and a copy-and-paste PowerShell that switches WinRM over HTTPS on (port 5986) on a host.

## 0.4.283 — 2026-10-26

### Fixed
- **Settings → Hosts: "choose the login the health monitor uses" gave no clue where to choose it.** The login list now says "Choose a login…" when a chosen host has no monitor yet, the button refuses to start until one is chosen (naming the hosts), and the message from the server says which field it means.
- **A Windows host that only has the plain WinRM port (5985) open** is now monitored on that port; before, Netlens tried 5986 and could not connect.

## 0.4.282 — 2026-10-26

### Added
- ★ **Remote access keeps your sessions while you look at another page.** An SSH or RDP/VNC session stays open when you go to, say, a statistics page to debug, and is exactly where you left it when you come back to Remote access. A reload of the browser or closing the tab still ends them. Closing a terminal tab now also ends its SSH session.
- **After a script was installed or updated, the host is looked at once**, so the version now on it is known and the "update available" mark goes away without waiting for the next scheduled look; the health monitor uses the new script immediately. The look is in the audit log like any other.

### Changed
- **Settings → Hosts: the results are a log under the apply form**, host by host, instead of lines inside the table, so a host with many steps no longer stretches the table. The table only shows Done or Failed per host.
- **The audit log says what a host set-up did**: the action (installed, updated, took off ...), the host, which monitor login and which administrator login were used (typed ones by user name only, never the password) and the steps, or why it failed.

## 0.4.281 — 2026-10-26

### Added
- ★ **Standard monitoring through the locked-down probe account.** A host that has the probe installed is now read for the health monitor (processor, memory, disks, network …) through the probe account with a one-time certificate, so no standing password or key is used for it. The stored login stays as the fallback for hosts without the probe or with an older script. Settings → Hosts shows which way each host is read. The probe script is now version 7 (it has a tenth script, "readings"): hosts with an older one are marked, and "Update the probe script" puts the new one on. The documentation explains the difference between Standard and Deep and how each logs in.

### Security
- ★ **Remote access checked and tightened.**
  - A reverse proxy that adds no `X-Forwarded-*` header (nginx by default) made a request from the internet look like a direct one from the local network. A proxy named in `NETLENS_TRUSTED_PROXIES` now always counts as a proxy.
  - `X-Real-IP` and `CF-Connecting-IP` are only believed from a named proxy.
  - Setting up monitoring, installing a probe and changing the credential store follow the same where-from rule as the terminal, and a refusal is written to the audit log.
  - A remote-desktop ticket can only be used by the person who asked for it.
  - New section "Security of remote access" in the documentation, including what these layers do not stop.

## 0.4.279 — 2026-10-26

### Added
- ★ **Credential store (Settings → Credentials).** Every login Netlens uses for a host is now stored once, encrypted, and picked by name: remote desktop (RDP/VNC), the SSH terminal, the health monitors (SSH and WinRM) and the host probes. A login is private to the administrator who made it, who can share it with other administrators; nobody can read a stored secret back, it can only be replaced or deleted. Every use is in the audit log. The logins that were saved for remote desktop and typed into the health monitors are moved in automatically (monitors with the same login share one entry, so a changed password is changed once).
- ★ **Settings → Hosts: set up or remove monitoring for many hosts in one go.** Tick hosts (or select "not monitored", "monitored", "with an old probe"), choose a level (basic monitoring; monitoring + the read-only probes; update the probe script; take the probes off; remove everything), choose the stored login, and apply. For the probes an administrator login is typed once or picked from the store; it is used for this run only. Each host gets its own result and a host that fails does not stop the others.
- The assistant and the built-in answers know the coverage ("Which hosts are not monitored yet?"), and MCP has `get_monitoring_coverage`.

### Changed
- The health monitor form, the remote desktop form and the SSH terminal have a "Stored login" choice, and can save a typed login into the store. A monitor that uses a stored login follows it when the login changes.

## 0.4.274 — 2026-10-26

### Added
- ★ **Omada plugin 1.5.0: application statistics without an Open API client.** From the diagnostic of a real controller: the web interface's own site-wide statistics (`stat/dpi/category/categoryCards`) work and list the traffic per application (BitTorrent, YouTube, Roblox …), while the per-client Open API read returned nothing. The plugin now reads those, one request per site, and the Open API read stays as the fallback. The controller gives no direction and no device in this list, so the applications show as totals. Verified on a real Omada controller.

## 0.4.272 — 2026-10-26

### Added
- ★ **Plugin manager: "Check for updates" and "Update to …" buttons.** The manager now looks in the Plugin store for newer versions of the plugins you have installed, shows an "Update to x.y.z" button on each one that has one, and has its own refresh button, so you no longer have to switch to the Plugin store.

## 0.4.270 — 2026-10-26

### Changed
- **Omada plugin 1.4.1: the diagnostic also looks at the controller's own site-wide application statistics** (`stat/dpi/overview` and `stat/dpi/category/categoryCards`). It reports only field names, sizes and application/category names, so the real statistics can be built from what the controller answers without needing an Open API client.

## 0.4.269 — 2026-10-26

### Fixed
- ★ **Storage problems now show in Monitoring → Health.** A storage system that is running out of space (a pool at 85% or more), a pool that is not healthy, a failed disk or a system that is not reachable (TrueNAS, NetApp, Dell, Pure, Ceph …) is listed under "Needs attention" and counted in its tile. Before, it only appeared on the Storage page and the dashboard.

## 0.4.268 — 2026-10-25

### Added
- ★ **Host probe reports: built-in logic or a language model, one global setting.** Settings → Host probes → "Write the short summary of a report with": built-in logic only (the default), automatic (a language model when one is connected) or language model. The findings, the cause and the chains always come from the built-in logic; a model can only add a short plain-language "In short" on top (in the report, the e-mail, the chat message and the JSON as `summary`), and file and folder names are withheld from it unless allowed.

## 0.4.267 — 2026-10-25

### Changed
- **Settings → Host probes: every section has its own box**, and "Prepare a host" is now "Prepare a host manually".

## 0.4.266 — 2026-10-25

### Fixed
- **A host check or install showed "nullnullnull" under its log.** The empty parts of the result are left out now.

## 0.4.265 — 2026-10-25

### Changed
- **Host probe setup moved to Settings → Host probes → Hosts.** Choose a host there to switch probing on, pick the probes and the login, and install, update, check or remove the script on the host. The device page (Health) now only shows what the probes found.

### Fixed
- **"Check" on the host install showed nothing and closed the settings.** The result stays on screen now and the fields stay open.

## 0.4.264 — 2026-10-25

### Fixed
- **The device page no longer refreshes while you are filling in the Host probes card.** Typing in its settings, the symptom box or the install login, or waiting for a diagnosis or install, now pauses the automatic refresh of the page, as the connection and monitor forms already do.

## 0.4.263 — 2026-10-25

### Fixed
- ★ **The Windows probes work with a plain read-only account.** Tried on a real Windows 11 host, most of them came back empty: the probe account may not use WMI/CIM (processor load, memory totals, network adapters, connections, services, firewall, disk health). They now use what such an account may use: performance counters, .NET, `netstat`, `schtasks`, the event logs (through the read-only "Event Log Readers" group) and the registry, and take seconds instead of minutes. What a limited account still cannot read (for example SMART disk health) is said in the report ("Could not read part of this: ..."), never silently left out. Windows "last result" codes that only mean "not run yet" or "running" are no longer shown as errors. A report keeps the findings that matter on a quiet host (a switched-off firewall, what could not be read) instead of dropping them.

## 0.4.260 — 2026-10-25

### Added
- ★ **Uninstallers for Linux and Windows.** Settings → Host probes → "Prepare a host" now also gives a standalone uninstaller that takes the probe off a host without Netlens (`sudo sh netlens-probe-uninstall.sh [--remove-account]`, and `Uninstall-NetlensProbe.ps1 [-RemoveAccount] [-StopSshServer]`), also downloadable at `/api/hostprobe/uninstall`. Both back up and test the SSH configuration first, remove only what Netlens installed (also the block an older Netlens wrote), and are safe to run twice. Netlens itself can still remove it ("Remove from the host").
- ★ **Windows hosts monitored over WinRM can be installed from Netlens.** The install now runs over WinRM too (the script is sent compressed in small pieces), not only over SSH. The locked-down Windows probe needs the OpenSSH server: with "also install the OpenSSH server if it is missing" Netlens installs it and restricts it to the probe account (certificates only, no passwords) and, in the firewall, to this Netlens. The probe account gets only the read-only "Event Log Readers" and "Performance Monitor Users" groups. After a successful check the probes of that device switch to the one-time certificate login; a Windows host monitored over WinRM is then probed through its OpenSSH server. (Windows refuses to install the OpenSSH server for a remote WinRM session with "Access is denied", so Netlens installs it locally as a one-time task running as SYSTEM. Found by trying it on a real Windows 11 host.) A script that stops on an error now says what the host reported.

## 0.4.259 — 2026-10-25

### Fixed
- The automatic analysis of incidents no longer goes back over everything that already happened when it starts for the first time (it made a report and an "analysis ready" event for each of the last two days' incidents). Existing incidents are history; only new incidents are analysed.

## 0.4.258 — 2026-10-25

### Added
- ★ **Different from normal.** Every host probe is compared with what the same probe saw on the same host on earlier calm days: "the processor is 98% busy; it is normally about 6%", "java holds 11.4 GB; normally 1.2 GB", a connection source or listening port never seen before, a container that started restarting, a new account that can sign in, a disk whose reallocated sectors rise, a storage jump against how it normally changes. Looks taken while a reading was over its limit do not count as normal; nothing is said before about three earlier looks exist. "It is normal" is reported too.
- ★ **Install, update, check and remove the probe from within Netlens.** Device page → Host probes → "Install or update on the host": you type an administrator login for that one action (never stored, never logged); Netlens puts the scripts, the sudo rule, the CA key and the SSH server blocks in place, backs up and tests the SSH configuration first (and puts the old one back when the test fails), leaves a host alone that already trusts another certificate authority, and then proves the chain by logging in as the probe account with a one-time certificate. The device card says when the script on the host is older. Linux is tested against a sandbox that runs the real script; Windows is written but not run on a real Windows host.
- ★ **Incident ids and analysis reports for other systems.** Every incident shows its id (INC-…), every analysis is kept under a report id (AR-…) and can be fetched later: `GET /api/analysis/{id}`, `GET /api/insights/incidents/{id}/analysis`, `GET /api/events/{event_id}/incident` (which incident an alert belongs to), and the assistant tools `get_analysis_report`, `get_incident_analysis`, `list_analysis_reports`, `get_incident_for_event`, `send_analysis`. A report is made automatically about 10 minutes after an incident starts. Information only: nothing is ever changed on a host by the probes or the engineer, so an automation system with its own rights can decide what to do.
- **Delivery.** New alert event "The digital engineer finished an analysis": e-mail gets a formatted HTML report with a plain-text part, a webhook gets the whole report as JSON (`type: netlens.analysis`), chat and push channels a short version; "Send it by e-mail / alert channels" on an incident or a diagnosis sends it at once. Every send, every fetch of a report and every install is an audit line.
- Ask: "what does INC-345 say?", "show me AR-12".

## 0.4.257 — 2026-10-25

### Added
- ★ **The digital engineer: root cause across processor, memory, network, applications and more, with read-only probes.** Storage inspection became **Host probes**: nine probes for Linux and Windows (storage, processor, memory, network, applications, recent changes, scheduled jobs, hardware health, security). Each answers one question about a host without changing anything. "Diagnose now" on the device page picks the probes a symptom calls for ("it is slow", "out of memory", "network timeouts", "keeps restarting", "the disk is full"), looks at the host and **chains what it finds**: a memory hog, the kernel killing a database, the database restarting in a loop, its log filling the disk; a scheduled scan that started just before the processor got busy; a package upgrade shortly before the trouble; a gateway that is fine while the internet is not. It also says what it ruled out.
- A reading that goes over its limit calls for the matching probes at once (memory pressure looks at memory and applications), so the picture is taken while the problem is going on; incident investigations use those snapshots. Probes also run once a day for a picture of normal.
- The same lock-down and short-lived logins as before cover all nine probes: the host gets one root-owned script and an entry script that accepts exactly the nine probe names (checked by tests that try to run anything else).
- AI: ask "why is <host> slow?", "what is using the memory/processor/network on <host>?", "why did <host> restart?"; the assistant (MCP) has `get_host_probe` and `diagnose_host`; log lines and file names stay out of what a language model sees unless allowed. Every look and every question to the engineer is in the audit log. See docs/HOST-PROBES.md. The scripts for Linux were run on a real host; the Windows ones were only syntax-checked in PowerShell 7.

## 0.4.256 — 2026-10-25

### Added
- ★ **Storage inspection finds space that no folder accounts for.** When a disk is much fuller than all its folders add up to, it says so: usually a disk mounted over a folder that still holds the old files (hidden under the mount), or deleted files a program still holds open. It is shown on the device card, in the answer to "what is using the disk space", and in the investigation. (This is what happens on lxc-docker1: a new disk was mounted over /media/torrents and about 54 GB of old downloads are still on the root disk, out of sight.)

### Fixed
- Deleted-but-open files no longer list the memory files of .NET programs (`/memfd:...`).

## 0.4.255 — 2026-10-25

### Fixed
- Storage inspection: "deleted but still open" files no longer list memory mappings of terabytes, and the file name is complete. The probe script now has a version, and the device card says when the script installed on the host is older than the one Netlens expects.

## 0.4.254 — 2026-10-25

### Added
- ★ **Storage inspection: find out what fills a disk, read-only, for Linux and Windows.** Switch it on for a device (device page → Storage inspection; it needs health monitoring over SSH or WinRM) and Netlens looks every few hours, and at once when a disk goes over its limit, at the biggest folders and files, Docker images, layers and logs, and files deleted but still open. It keeps the snapshots and says which folder grew and when. An investigation of a full disk now names the folder ("Probable cause: on lxc-docker1 the directory ... grew by 16.0 GB"); you can ask "what is using the disk space on <host>?", and the assistant (MCP) has `get_storage_breakdown`.
- **A host can be locked down for it.** Settings → Host probes generates the files for a root-owned read-only script and an account that can run nothing else, for a key or for certificates (Linux, and Windows with the OpenSSH server).
- ★ **Short-lived logins.** Netlens can be the SSH certificate authority: every look uses a new key pair and a certificate that is valid for a few minutes (the host only trusts the CA public key). A Vault or OpenBao SSH secrets engine can sign instead, and other systems plug in as credential sources.
- **Records for compliance.** Every look (also a failed one and a scheduled one) is an audit line with who started it, the kind of login, the certificate id (the one the host's sshd logs) and the outcome; creating or replacing the CA, changing the settings (field names, never values) and viewing folder and file names are audit lines too, and they are forwarded with Log forwarding. Snapshots are kept 1 to 365 days (default 30). A language model gets no file or folder names unless you allow it.
- The AI side: the "what is using the disk space" question, the MCP tool, the investigation, and a privacy setting. See docs/HOST-PROBES.md. The Windows script and Vault/OpenBao are tested against test servers only.

### Fixed
- The notification channels page did not load in 0.4.253: a quotation mark in the new "Only for always-on devices" hint broke the script. It works again.

## 0.4.253 — 2026-10-25

### Added
- **A channel can be limited to always-on devices.** Each notification channel has a new setting, "Only for always-on devices": "went offline" and "back online" are then sent only for devices marked always-on, so a phone leaving the Wi-Fi stays quiet. Disks, services, backups and the other events are not affected.

## 0.4.252 — 2026-10-25

### Fixed
- The traffic answer showed "None Mbit/s" for the current reading. It now gives the newest reading and the peak.

## 0.4.251 — 2026-10-25

### Added
- ★ **The AI can analyse far more.** "Ask your network" (with or without a language model) now also answers about vulnerabilities, traffic and bandwidth, who would be told about what (and what nobody would hear about), who is on call, the warnings and errors in Netlens' own log, and the root cause of the latest incident (or of one device's). The assistant endpoint (MCP) gained matching tools: investigate an incident, traffic, on-call, smart home, DNS, health monitors, automatic fixes and network checks.
- The incident engine now also understands critical vulnerabilities, unexpected open ports, firewall cluster and licence problems, failed DNS checks, hosts that stop answering their health check, failed plugin updates and low smart-home batteries, so they are grouped into incidents and investigated like the rest.
- A test now fails when a new kind of event is added without deciding what the AI does with it.

## 0.4.250 — 2026-10-25

### Fixed
- ★ **One list of what is wrong, used everywhere.** "What is wrong right now?" listed only offline devices and failed services. It now gives the same list as the dashboard's "needs attention": full or filling disks, hot or busy hosts, restarting containers, failed backups and plugins, certificates, remote sites and more, without what you snoozed. A disk that is not full yet but will be within two weeks is now on that list too. The dashboard, the assistant and the answers can no longer disagree.

## 0.4.249 — 2026-10-25

### Fixed
- ★ **"What is wrong right now?" now includes the machines' own alarms.** The answer only listed offline devices and failed services, so a full disk on a monitored host (and disks that will be full within two weeks) was left out. It now names every host reading past its limit (disk, memory, processor, temperature, battery) and the disks that are filling up. Readings you have snoozed stay out.

## 0.4.247 — 2026-10-25

### Changed
- **Investigate looks for the cause, not only the symptoms.** It now names what else ran on the same machine at the start (a vulnerability scan whose containers live on that host, a container that (re)started, a backup, a maintenance window), says which of a host and its guest moved first (the guest's load shows through on its host, not the other way round), includes network traffic surges, lists the service checks that failed meanwhile, leaves out devices that only flapped (with the reason, such as a maintenance window), titles the report after what happened, and puts the remark about notifications last and in one line.

## 0.4.243 — 2026-10-25

### Added
- ★ **Investigate an incident.** On the Insights page every incident has an *Investigate* button. Netlens works out what happened from the data it already holds: the timeline of each affected device (a repeating alert is one line with a count), how a reading moved (a slow climb or a sudden jump, from what to what, how fast, and whether a trend forecast could have seen it), what happened in the three hours before (a container in a restart loop is named as the probable source), how long it took before the first alert, and whether anybody was told: which channels include the alert, a minimum severity that filters it out, quiet hours that held it back. A language model, when set up, may only put the same facts into words.
- ★ **Notification coverage.** The Notifications page warns when no switched-on channel would tell you about a device offline, a service down, a health reading going warning or critical, a disk filling up, a container restarting, a failed backup or a storage problem, and offers to add them to your first channel. A channel carried over from the old e-mail setting only listened to new devices and services.

### Changed
- OpenWrt 1.1.0 and OPNsense 1.1.0 are released to the plugin store.

## 0.4.242 — 2026-10-25

### Added
- **OpenWrt 1.1.0 and OPNsense 1.1.0 report the device's own health.** Processor, memory, load, temperature and uptime, the installed version (OPNsense also a waiting update), and the interfaces as ports with link, speed and counters; the internet interface is named WAN so the HUD traffic graph draws it. Read-only, extras never fail the sync, switch *Read the health* off in the plugin settings. OpenWrt was tested on a real OpenWrt 25.12.5 (QEMU); of OPNsense only the interface list was checked on 26.7, the other readings follow the documentation. Not yet released to the plugin store.

## 0.4.240 — 2026-10-24

### Added
- ★ **Plugins for network gear now report the device's own health.** UniFi 1.1.0 (processor, memory, temperature, uptime, firmware and the waiting upgrade, ports with their counters, WAN), Omada 1.4.0 (processor, memory, uptime, firmware) and MikroTik 1.1.0 (processor, memory, temperature, uptime, firmware, ports, the internet interface; tested on RouterOS 7.12.1) join the ASUS plugin 1.5.0 (the main router and every AiMesh node). The devices get graphs, show on the Health page and raise the usual warnings. The plugin guide (plugins/README.md) says what a plugin for network gear should report.

## 0.4.237 — 2026-10-24

### Added
- ★ **Routers and access points can report their own health through a plugin.** A topology plugin may now give each node readings (processor, memory, temperature, uptime) and its firmware. Netlens records them like a monitored device: graphs, the Health page, the usual limits (processor and temperature; a router's memory figure includes its cache, so it is graphed but never raises an alert), and a *Firmware update waiting* event when a newer firmware is available. A device that has a health monitor of its own is left alone. The device page says when the health comes from a plugin.
- ★ **ASUS router plugin 1.5.0: the main router and every AiMesh node.** Processor, memory, temperature, uptime, firmware (with the update that is waiting), the physical ports (cable and speed) and the speed of the interfaces, from the router and from each node that is online. The nodes are asked with the main router's login at the address the router lists for them, so nothing has to be set up per node and a node that gets another address is still found. The new version has to be installed from the Plugin store once it is released.

## 0.4.236 — 2026-10-24

### Added
- ★ **ASUS router plugin 1.4.0: the speed of the router's interfaces.** The internet connection (WAN), the wired LAN and the Wi-Fi radios of the main router are now graphed, and the WAN line of the traffic graph on the HUD page uses them without SNMP.

## 0.4.234 — 2026-10-24

### Added
- ★ **A traffic graph on the HUD page**, under the events: the in and out bandwidth of all monitored devices combined (two lines), and the internet connection (WAN) of the router on lines of its own (dashed). Choose 1 hour, 6 hours or 24 hours. **All interfaces** adds up every interface of every monitored device; **Endpoints** leaves out switches, routers, access points and virtual interfaces so the same traffic is not counted twice (a Proxmox host counts its bridge, its guests count themselves). The WAN line needs a health monitor (SNMP or SSH) or plugin that records the router's interface speeds; pick the internet interface under **Settings → Interface**, or let Netlens find a router interface named like WAN.
- `GET /api/traffic?range=1h|6h|24h|7d&mode=all|endpoints`.

## 0.4.233 — 2026-10-24

### Added
- ★ **The HUD scanline flashes when a device goes offline or comes back.** A red pass and glow for a device that goes offline, a green one when it returns. By default it shows on the HUD page; the new **Settings → Interface** can show it on every page (while the HUD look is on), set how long it lasts (0 switches it off), limit it to always-on or critical devices, and try both flashes with a preview button.
- ★ **Settings → Interface.** The look of Netlens for everybody: the **look new users start with** (follow the device, light, dark or HUD; a user's own choice with the top-right button always wins, and the sign-in page uses it too), the flash options, and switches for the slow scanline and the fine scanline texture of the HUD look. More options will go here.
- `GET`/`PUT /api/interface`; `/api/session` carries the options; `/api/events` now tells the importance (`tier`) and `always_on` of each event's device.

## 0.4.232 — 2026-10-24

### Added
- ★ **Four views for the HUD radar.** Choose how the radar places the devices: **Hash** (the steady scatter, critical devices in the middle), **Depth** (the network as a tree: the top device in the middle, each level a ring further out, each branch its own slice), **Group** (one slice per device group) and **Response** (the distance is the response time right now on a log scale, offline devices on the rim). The blips glide to their new place, and in the Response view they move as the response times change (every five seconds). The choice is remembered in the browser.
- Everything on the HUD page opens what it shows: a blip opens its device, an event opens the device or the page of that problem, the gauges and figures open Devices, Services, Uptime, What changed or Speed tests, and the ticker opens the service checks.
- `GET /api/uptime/latest`: the response time of every device that answered a check in the last half hour.

## 0.4.231 — 2026-10-24

### Fixed
- The ticker at the bottom of the HUD page no longer runs empty for a while before it starts again: the text is repeated and loops without a gap.

## 0.4.229 — 2026-10-24

### Added
- ★ **A HUD look and a live HUD page.** The theme button now goes light, dark, HUD. The HUD look puts neon colours, cut corners, glow and scanlines on the dark theme for every page. The new HUD page (menu) fills the window without scrolling: ring gauges for devices, services and availability, a radar with every device as a blip (offline ones pulse red, critical ones sit near the centre), the events as they arrive, what needs attention, and a ticker of service response times. A switch at the top shows all devices or only the always-on ones (remembered in the browser).

### Changed
- ★ **Pages no longer flicker when they refresh.** A refresh used to empty a page and build it again, which restarted animations, repainted graphs and could lose a hovered or opened item. Now only what changed is replaced: the Dashboard, Uptime, Devices, Health, Services and Scans pages update in place, and Storage, Backups, Statistics, Smart home, Remediation, What changed, Hierarchy, Remote sites and the device page leave the screen alone when nothing changed. The radar and ticker of the HUD keep running.
- The sign-in screen asks for a user name and password first; the access token is the second choice behind a link.

## 0.4.225 — 2026-10-24

### Changed
- Health graphs no longer draw the warning and critical limits by default. A "Show limits" box on the graphs card turns the dashed lines and tinted zones on; the choice is remembered in the browser.

### Added
- ★ **Escalation follows importance.** Under Settings → Escalation a new "Speed by importance" row sets how fast each importance escalates: critical alerts by default twice as fast (50% of each level's time), normal alerts as set, low-importance alerts never. A problem on something marked critical is now always followed, even when its kind is not among the chosen events. Escalation messages for critical problems say so.
- ★ **Reliability in the e-mails.** The weekly report (7 days) and the monthly report (30 days) end with a reliability part: availability against your target, the number of outages, the average and typical time to recover, the longest outage and the quality of the alerts (noise, acknowledged, escalated). Switch it off under Reports → Include → Reliability.

## 0.4.223 — 2026-10-24

### Changed
- The documentation and the website describe the quick checks, importance, reliability and coverage, storage systems and the arrangeable pages; the roadmap lists them as done and the plugin count says 55.

## 0.4.221 — 2026-10-24

### Changed
- ★ **The AI analysis knows the newer parts of Netlens.** The AI report now has findings for storage (unhealthy systems, full pools, failed disks, open alerts), reliability against your target (outages, time to recover), always-on devices that keep going up and down (real outages, not single lost answers), failed or late backups and guests without one, exploited vulnerabilities and gaps in what is watched; an incident on a device you marked critical is strong and says so. Storage and backup problems now count as incidents too. In Insights you can ask about storage ("how is my storage doing?"), reliability ("what was the mttr?", "did we meet the target?"), coverage ("what is not monitored yet?") and flapping ("which devices keep going up and down?"), with the built-in logic and with a language model. The MCP server has four new read tools (storage, guest backups, reliability, coverage) and can set a device's importance; the assistant guide describes all of it.

## 0.4.220 — 2026-10-24

### Added
- ★ **Monitoring coverage.** Insights has a new card (and `/api/coverage`) that lists, for every device you marked always-on or critical, what is not watching it yet: a quick check, a service check, a health monitor, a backup (virtual machines and containers), or alerts for it going offline. It also warns when no alert channel is switched on at all, so a gap is found before an outage finds it.
- ★ **One cause, one problem.** When a switch or host is offline, the always-on devices behind it are no longer listed as separate outages on the dashboard: one line says that the device is not answering and how many always-on devices behind it cannot be reached. On the Uptime page such a device is marked "unreachable · behind <device>". Alert messages already grouped these; now the screens do too.

## 0.4.219 — 2026-10-24

### Added
- ★ **Reliability in numbers.** A new Reliability card on the dashboard (and `/api/reliability`) shows, for the last 30 days, the outages of the devices that matter (always-on or critical) and of your service checks, the average time to recover, the longest outage, the availability against a target you set under Settings → Reliability target, how long a problem can go unnoticed (the quick-check interval times the number of misses) and how good the alerts were: the share of outages that cleared within five minutes, how many were held back by maintenance windows, and how many escalations were acknowledged.

## 0.4.218 — 2026-10-24

### Added
- ★ **Importance for devices and services.** Every device (Settings tab of its page) and every service check can be marked Critical, Normal or Low. Critical problems lead the "Needs attention" list on the dashboard with a "Critical:" label; a low-importance problem is shown as a warning, not as an alarm. Alert channels have a new "How important" filter: every device and service, only the ones not marked low, or only the critical ones, so a critical outage can wake a phone while the rest goes to e-mail. The importance is kept with each event, so history shows what mattered at the time.

## 0.4.217 — 2026-10-24

### Changed
- ★ **Flapping detection uses the quick checks.** For a device with quick checks (the always-on devices) Netlens now counts outages, not lost packets: a run only counts once three quick checks in a row were missed (the same number that marks a device offline), a missed scan counts at once, and "flapping" means six or more up/down changes in 24 hours of such outages. One lost answer no longer makes a device look unstable, and a real on-off-on-off pattern shows within minutes. The device page's flapping analysis reads every check (scans and quick checks), so outages and their durations are accurate to the minute.

## 0.4.215 — 2026-10-24

### Added
- ★ **Quick checks between the scans.** A scan finds and describes devices (every 15 minutes by default) and used to be the only thing that said whether a device was up. Netlens now also pings the always-on devices once a minute (one nmap host discovery for all of them), records every answer, marks a device offline after three missed answers in a row (about three minutes instead of up to fifteen, and one lost packet is not an outage) and online again at the first answer. Service checks already had their own interval (60 seconds by default) and are unchanged. Set the interval, the number of misses and whether every device or only the always-on ones get the quick check under Settings → Scan schedule; 0 switches it off. The rows of quick checks are kept for three days; the hourly roll-up keeps their counts, so the uptime figures and graphs get one measurement a minute.
- ★ **Bars that show how much was missed.** A bar in the Uptime-Kuma-style strips that stands for several checks (a slice of 15 minutes, or of a day) is now coloured on a scale from green to red by how many of its checks failed: one lost check in fifteen is yellow-green, half is orange, all is red. The tooltip says "Partly down · 2 of 15 checks failed (13%)". The service bars now show the last 24 hours in 60 slices the same way.

### Changed
- Availability percentages of a single device (device page) come from the hourly roll-up like the overview already did, so they include the quick checks. Flapping, the monthly report and the scan statistics keep counting the scans only.

## 0.4.212 — 2026-10-24

### Changed
- ★ **One way to arrange cards on every page that has them.** The dashboard, the device page (each tab) and Statistics now work like the Overview beta page did: Customize opens a drawer on the right with a tick box and a small picture for every card (tick one to show it, untick to hide it), and in editing mode every card has a grip to drag it anywhere (also by touch), a ↔ button that makes it narrow, wide or full width, and a ✕ to remove it. Changes are saved on the server as you make them, per user (and per device type on the device page). Administrators can push the arrangement as the starting point for everybody (the dashboard default, or a template for a device type or all devices); everybody can still change it for themselves and go back with Reset.
- The same arrangement is on **Insights, Network health, Vulnerabilities and each Remote site page** (a Customize button in the page header).
- Device and Statistics cards are laid out in a grid of up to four columns instead of flowing columns, so the order you choose is the order you see.

## 0.4.209 — 2026-10-24

### Changed
- **The device Edit card is always open and easier to read.** Settings → Edit no longer hides behind an arrow: it is a full-width card in four groups (Identity, Monitoring and reports, Scanning, DNS registration). The network position (parent and port) is part of the same card and saved by the one Save button. Every explanation is now text under its field instead of a tooltip, every label is tied to its field for screen readers and tapping, and the fields sit in columns that fit the screen.

## 0.4.208 — 2026-10-24

### Fixed
- **Open ports on the device page** no longer runs over the card next to it: the card is full width by default and its table scrolls inside the card when it is still too wide.
- **Plugin pages have one switch.** The "Enabled" tick box next to the ON/OFF banner is gone; the banner's Turn on / Turn off button is the only way, so there is no way to get them out of step.

## 0.4.204 — 2026-10-24

### Changed
- **The AI settings are two pages**, each with one Save button: "AI language model" and "AI agents (assistant, MCP)".
- **Hierarchy starts without the containers**, so the tree shows your devices; the "Show containers" box brings them back and remembers the choice.
- **Share links**: the options of a new link sit side by side in groups; every create or add button is blue like the save buttons. Delete buttons inside a table row are outlined so a column of them does not shout.
- **Plugin manager**: the "report a plugin as a problem after N failed syncs" setting is one line, and the status of a failing plugin has room to be read. Narrow screens (iPad portrait) keep the last columns of the Services table in view.
- **Remote access** lists the devices one per line. The design rules for every page are written down in contrib/UI-RULES.md.
- **Backup list** shows the newest six, with a button for the older ones. The summary figures on pages like Smart home fit one row when they can.

### Fixed
- The audit log wrote "{0}" instead of the plugin or site name for plugin settings and remote-site commands.

## 0.4.202 — 2026-10-24

### Changed
- ★ **DNS settings moved to Settings → DNS registration.** The DNS page now only shows what Netlens would register: the state figures filter the list when you click them, and it links to the settings. The DNS conflict warning on the dashboard opens the DNS page.
- **One look for buttons.** The button that saves is always blue and first in its row, Cancel, Reset and Close are plain, and delete buttons are red and last. Settings forms put their fields side by side instead of one long column of full-width fields. The list of unacknowledged escalations shows the newest eight.

## 0.4.200 — 2026-10-24

### Changed
- **Better use of wide and ultra-wide screens.** The dashboard fills the width with up to six columns instead of four stretched ones, the device page shows three or four columns of cards, the Uptime list runs in two or three columns, Statistics cards get more room for their tables, and form fields on the Settings pages no longer stretch across the whole screen. Buttons and single-line fields in forms (plugin manager, speed test schedule and others) keep a sensible width instead of spanning the card.

## 0.4.199 — 2026-10-24

### Changed
- ★ **A dashboard that is about monitoring.** The default dashboard now starts with what needs attention, then devices online, uptime, services, health, unstable devices, your storage and backups (when you have them), vulnerabilities, recent events, the least reliable devices, the 14-day trend and the capacity forecast. The map, the internet speed and the infrastructure summary are still available as cards but are no longer there by default; a layout you arranged yourself is not touched. A new Storage card shows the health of your storage systems and links to the problems.
- **The Overview page is part of the dashboard.** All its statistics (devices by type, vendors, Wi-Fi, applications, traffic, availability, internet speed and more) are cards you can add to the dashboard with Customize, and the separate Overview page and its menu item are gone (an old link opens the dashboard).
- **Settings in one place.** The setting of the version check against the CVE list moved from the Vulnerabilities page to Settings → Version check; the Vulnerabilities page starts with the results and links to it.

### Fixed
- Long host names no longer push tables and the "What changed" list out of their frame (a sideways scroll bar on Statistics and What changed).

## 0.4.197 — 2026-10-24

### Added
- ★ **Customize the device page.** A Customize button on every device page opens a drawer where you hide cards, change their order and make them full width, per section (Overview, Health, Network, Settings). Your layout is saved on the server (so every browser and iPad shows it) per device type, so Windows devices can look different from switches. An administrator can save the current arrangement as the template for a device type, or for all devices; everybody starts from it and can still change it for themselves, with a button to go back.

## 0.4.196 — 2026-10-24

### Changed
- ★ **A problem always leads to where you can see it.** Storage problems (unhealthy systems, failed disks, filling pools, open alerts) now appear in "Needs attention" on the dashboard; they and the backup problems open the Storage or Backups page with the affected systems already expanded and scrolled into view. The problem figures at the top of those pages are clickable too and do the same.

## 0.4.195 — 2026-10-24

### Changed
- **One look for corners and spacing.** Containers (cards, tiles, dialogs, table frames) share one corner radius and controls another, instead of a mix of 4 to 14 pixel values. Tables now have the same soft frame on every page. Cards, page margins, grid gaps and the side menu are a little tighter, so more fits on the screen.

## 0.4.194 — 2026-10-24

### Changed
- ★ **The menu only shows what you use.** Backups, Storage, Smart home, Vulnerabilities, DNS and Remote sites appear in the menu once a matching plugin is switched on or the page already has data. Nobody sees empty pages for things that are not set up; an administrator gets a "+ More features" link to the Plugin store. Direct links and search keep working.

## 0.4.193 — 2026-10-24

### Changed
- ★ **Faster start, especially from the home screen of an iPad.** The scripts and style sheets of the installed app now come from the device itself instead of from the server (they never change within a version), so opening the shortcut no longer waits for dozens of requests; files of older versions are cleaned up automatically. The loading screen also shows a progress bar under the spinner while the files come in.

## 0.4.192 — 2026-10-24

### Changed
- **Storage and Backups pages: no box around the system list.** The list of systems now uses the full width of the page instead of sitting inside a framed card.

## 0.4.191 — 2026-10-24

### Changed
- **Backups page: one line per backup server.** Like the Storage page, every backup server is now one line (state, fullest store, guests backed up, failed, late, newest backup); click a line to open its stores, the backup of each guest and its recent problems. The guests without a backup and the remote sites stay as they were.

## 0.4.190 — 2026-10-24

### Changed
- **Storage page: one line per storage system.** The page now lists every system in a compact table (state, fullest pool, number of pools, volumes, disks and open alerts); click a line to open its pools, controllers, volumes, disks and alerts. The open lines are kept when the page refreshes.

## 0.4.188 — 2026-10-23

### Added
- ★ **iSCSI for Synology and NetApp ONTAP.** Synology plugin 1.2.0 lists the LUNs of SAN Manager (size, space used, volume) and links the hosts that are logged in to their target to their devices; tested on a virtual DSM 7.2 with a real iSCSI login. NetApp ONTAP plugin 1.1.0 does the same through the iSCSI sessions and LUN mappings (simulator only). QNAP is not done yet: its iSCSI calls are not documented well enough to write without a QNAP to test on.

### Fixed
- **Open alerts on the Storage page are no longer cut short or full of HTML.** Alert texts such as TrueNAS's "deprecated REST API" warning were cut at 300 characters and showed `<br>` tags. Netlens now turns the markup into plain text and keeps up to 600 characters; TrueNAS plugin 1.6.1 stops cutting the text before it arrives.

## 0.4.186 — 2026-10-23

### Added
- **TrueNAS plugin 1.6.0 shows the boot pool and unused disks.** The operating-system disks appear as the pool *boot-pool* (with its size and fill level), so they are no longer missing from the disk list, and a disk that belongs to no pool is listed as *not in a pool*.

## 0.4.184 — 2026-10-23

### Fixed
- **TrueNAS plugin 1.5.1:** the size of a file-backed iSCSI LUN is read when TrueNAS sends it as text (a LUN on a zvol was already right). Confirmed on a real TrueNAS 25.10.6: pools, disks, shares, alerts and an iSCSI LUN with the PC that is logged in to it.

## 0.4.182 — 2026-10-23

### Added
- ★ **TrueNAS plugin 1.5.0 shows iSCSI.** Every iSCSI LUN (extent) appears on the Storage page with its size, how much is used and the pool it lives in, and the hosts that are logged in to its target are linked to their devices, so a PC that boots from or uses a TrueNAS disk shows "uses iSCSI <LUN> on <NAS>" on its device page. Needs the *Run diagnostic* report from a real TrueNAS if a LUN or its client does not show: the iSCSI calls were written from the middleware's documented API.

## 0.4.180 — 2026-10-23

### Added
- ★ **NAS plugins can fill the Storage page too.** A plugin of any kind (for example a hypervisor plugin for a NAS or a hyperconverged system) may now add a `storage` part to its answer, so a NAS shows its containers and virtual machines *and* its pools, volumes, disks and shares. Updated plugins: TrueNAS 1.4.0 (pools, their disks, NFS and SMB shares, open alerts), Synology 1.1.0 (storage pools, volumes, disks, shared folders; the volumes were read from a real DSM 7.2.2), OpenMediaVault 1.1.0 (file systems, S.M.A.R.T. status, shares), Unraid 1.1.0 (array, cache, disks, shares), Rockstor 1.1.0 (Btrfs pools, disks, shares), QNAP 1.1.0 (volumes, disk health) and UGREEN 1.1.0 (volumes, disk health). Same read-only access as before. Everything but the Synology volumes was tested against simulators, so send a *Run diagnostic* report if a Storage page stays empty. The contract is described in `app/plugins/PLUGINS.md`.

## 0.4.178 — 2026-10-23

### Added
- ★ **Storage: a new plugin kind and a Storage page.** A storage plugin reports a storage system with its controllers, pools, volumes, disks and open alerts. Netlens finds the array and its controllers on the network by address or MAC, shows the pools with their fill level, and links the hosts that use a volume (NFS clients, iSCSI initiators) to their devices, so a device page tells which volumes it uses and a volume tells who depends on it. Events: a system, pool or disk becomes unhealthy or recovers, a pool passes 85 and 95 percent, a new critical alert (Storage problem, Storage recovered). The contract is in `app/plugins/PLUGINS.md` (kind `storage`).
- ★ **Three storage plugins in the Plugin store: Redfish, NetApp ONTAP and Ceph.** *Redfish* reads servers and arrays through their management controller (Dell iDRAC, HPE iLO, Lenovo XClarity, Supermicro, Cisco CIMC ...): health, power supplies, fans, drives and RAID volumes, with the BMC and the network cards matched to your devices by address and MAC; it was run against the official DMTF Redfish mockup server. *NetApp ONTAP* shows nodes, aggregates, volumes, LUNs, disks and the NFS clients of every volume (simulator only, so Community level). *Ceph* shows health and its checks, hosts, pools, OSDs, CephFS with its clients and RBD images; it was tested on a real Ceph 19.2.7 cluster. The new plugin category *Server hardware* holds Redfish.

## 0.4.177 — 2026-10-23

### Added
- ★ **Five NAS plugins in the Plugin store: OpenMediaVault, Unraid, Rockstor, QNAP and UGREEN.** Each shows the NAS as a host with its Docker containers (state, image, published ports, and the address of a container with its own IP) as guests; OpenMediaVault and Unraid also show virtual machines, QNAP its LXD containers, Rockstor the containers of its Rock-ons. Read-only. OpenMediaVault is verified on a real system (containers); the other four were written from published schemas, source code and community API notes and are tested against simulators only, so they show as Community: please send a *Run diagnostic* report from a real NAS.

## 0.4.175 — 2026-10-23

### Added
- ★ **A side menu replaces the top menu.** The pages sit in a menu at the left, grouped (Overview and Dashboard, Network, Monitoring, Analysis, Automation, Configuration); the top bar keeps the Scan menu, search, the light/dark switch and the account menu. The button at the left of the top bar folds the menu away (remembered), and on iPad and phone it slides over the page.
- ★ **Overview (beta).** A new first page in the menu with tabs of widgets: device counts, devices over time, availability, ports, Wi-Fi quality, speed tests and traffic (about 30 widgets). Use the gear to choose the widgets of a tab, drag the grip of a widget to move it, the arrow button to make it 1, 2 or 3 columns wide, and 1D / 1W / 1M for the period. You can add tabs of your own. It is a first version: the layout is kept in the browser.

## 0.4.174 — 2026-10-22

### Fixed
- **The menu button on a phone is on screen again.** The site selector pushed the burger button out of the top bar; on narrow screens the selector now sits on a row of its own under the bar.

## 0.4.167 — 2026-10-22

### Added
- **Open a remote device in the site's own interface.** On a remote site's page every device has an *Open* button (when the site allows viewing and is connected) that opens that device's page, with all its tabs, in the site view.
- **The Network tab of a device arranges its cards itself**: they flow over two columns, so the Applications card sits at the top left and short cards no longer leave holes.

## 0.4.165 — 2026-10-22

### Added
- ★ **Remote sites with the same pages as a local site.** A remote Netlens can allow the central one to show it (Settings > Report to a central Netlens > *Let the central Netlens show this site*, off by default). The central Netlens then has a site selector in the top bar: pick a site and every page shows that site's own data, live and read only (devices with their pages, graphs, ports, applications, statistics, map, uptime, events). Nothing is copied: the remote keeps one request open to the central one and answers the pages' requests from its own data, so the connection still always goes out from the remote site. Accounts, backups, the licence and other secrets are never shown. Only administrators of the central Netlens can use it; *Remote sites > Open this site* does the same.

## 0.4.161 — 2026-10-22

### Added
- ★ **Application statistics are optional and off by default** (Settings > Traffic statistics). In some countries this data may not be collected, so nothing is read from a router and nothing is stored until an administrator ticks the box; switching it off again deletes everything stored. The router plugins are told, so the ASUS router is not even asked while it is off. If you used the statistics before this version, tick the box once.
- ★ **Applications per device.** A device's Network tab has an Applications card: which applications that device used (today, 7 or 30 days) and the traffic per day. The ASUS plugin (1.3.0) reads this for the 25 busiest devices, the Omada plugin (1.3.0) for every client it reads; only administrators see it.
- ★ **Port graphs on the Network tab.** The Ports card (traffic in and out, how full the link is, errors, and a graph per port) moved from the Health tab to the Network tab of a switch, next to the Switch ports and the faceplate. Ports a plugin reads now also get a Busy figure (the busier direction against the negotiated link speed).
- Traffic figures are shown in GB and TB where they were MB.

## 0.4.159 — 2026-10-22

### Added
- ★ **Omada: application statistics.** The Omada plugin (1.2.0) can fill Statistics > Network > Applications with the controller's DPI figures. Omada only offers them through its Open API, so enter an Open API client ID and secret (Omada: Settings > Platform Integration > Open API, Client Credentials, Viewer) in the plugin's settings and switch DPI on at the gateway; leave them empty and nothing changes. The figures are read per client and added up, so Netlens shows applications and devices. Written from the API the Home Assistant Omada integration uses and tested against a simulated controller only: *Test connection* and *Run diagnostic* report whether it works on your controller.

## 0.4.154 — 2026-10-22

### Added
- ★ **Statistics > Applications**: which applications and which devices used the traffic, as the router counts it. The ASUS plugin (1.2.0) reads the router's **Traffic Analyzer** (Adaptive QoS > Traffic Analyzer; switch it on in the router, the first figures appear after about an hour): bytes up and down per application (Netflix, DNS, Claude, BitTorrent ...) and per device, per day, with the day ending at the router's own midnight. Statistics shows the top applications, the top devices and the traffic per day for the chosen period. Plugin API: a topology plugin can report `usage` (a list of days with `applications` and `clients`, each with `rx_bytes` and `tx_bytes`).
- ★ **Omada: switch ports and the port of every wired client.** The Omada plugin (1.1.0) now reads the ports of every switch (link up or down, speed, duplex, byte counters), so the switch's page gets the Switch ports card, the faceplate and traffic graphs per port, and a *link down* / *link up* event when a port changes. A wired client now shows which switch **port** it sits on. The controller's own application statistics (DPI) are not read: that part of its API is not documented.
- ★ **Version check against the CVE list** (Vulnerabilities page, a licensed feature): a light first look without a scanner. Netlens takes the product and version of every service its deep scans found (deep scans now also record the CPE name nmap derives from the banner), asks the public NVD which known vulnerabilities affect that version, keeps those whose affected range really contains the version, and lists them as findings (plugin *cvecheck*) next to those of Greenbone and the other scanners, worst first. Off by default; once a day; results cached for a week; an optional free NVD API key (stored encrypted) makes the first run fast. Only the product name and version leave Netlens, nothing is sent to your devices. It judges the version number only, so a finding on a distribution package (Debian, Ubuntu, Red Hat ...) says that it may already be patched. Set it up on the Vulnerabilities page.
- **Port byte counters in the plugin API**: a switch port can report `tx_bytes` and `rx_bytes`; they become traffic graphs in bits per second (before, only packet counters were possible).

## 0.4.152 — 2026-10-22

### Added
- ★ **Firewall plugins: Fortinet FortiGate, Palo Alto Networks and Check Point** (Community; built from the public API documentation and tested against simulated firewalls, not yet against real ones). FortiGate and Palo Alto report the firewall as the gateway with its interfaces and the devices behind it (DHCP leases, ARP, and on FortiGate its own device inventory with vendor, operating system and kind of device). Check Point reads the gateways, clusters and servers a management server manages, with version and operating system. Read-only, with a read-only token, key or session.
- ★ **Firewall card** on the device page: firmware version and serial number, high availability (which unit is primary, whether the pair is in sync), VPN tunnels up or down, and licences and support with days left. New events: *firewall failover*, *VPN down*, *VPN up* and *firewall licence ends soon*, which can go through the notification channels and the SIEM forwarding. Plugin API: a topology node can carry a `firewall` part, and a node without a MAC address can be given by its `ip`.

## 0.4.151 — 2026-10-22

### Fixed
- ★ **Insights: "Why is example.com offline?"** now finds the website (also when it is typed as "example. com" or without the word *service*) and looks at the reverse proxy: when the site is **disabled in the proxy** (nginx proxy manager), that is the answer, instead of the TLS or 502 error the check sees as a result. It also says when the proxy forwards to a device that is offline. New question tool `site`, also available to the model.

## 0.4.150 — 2026-10-22

### Changed
- When the switch already sits below a device in the network tree (the gateway, for example), connecting that device to a port now offers three choices: only record the port and leave the tree as it is, turn the tree around, or cancel. The gateway then shows on that port as *towards the gateway*, and the switch's card says which of its ports leads there.

## 0.4.149 — 2026-10-22

### Changed
- Connecting a device to a port of a switch that currently sits below that device (for example to refine "below the server" into "on port 14 of the switch") now asks first, and then turns it around in one go: the switch is no longer placed below the device, the parent you had set for it is removed, and the device is connected to the port.

### Fixed
- The device page no longer refreshes itself while you fill in the connection forms (*Connected devices* and *Network position*), so what you type is not lost.

## 0.4.148 — 2026-10-22

### Added
- ★ **Which device is behind which switch port**: the switch's page has a new *Connected devices* card with a faceplate (one block per port: link, speed and the device on it), a list of what is on the chosen port, and devices that sit below the switch with no known port. A port that leads to a second switch lists the devices behind it. The *Switch ports* table has a *Connected* column, and the map shows the port of a device's link in its tooltip and side panel.
- ★ **Set the connection by hand** for switches that cannot tell (TP-Link Easy Smart): choose the switch and the port in the *Network position* card of the device, or pick a device from the faceplate. Several devices can share a port, and a device behind a second switch is connected to that switch. The device also sits below the switch in the network map. A plugin never overwrites a connection you set; if the plugin reports something else, both are shown.
- Links from switch plugins now remember the switch as a device of its own, so the port list of an SNMP switch works without a port inventory.

### Fixed
- On a device page, the refresh every 20 seconds closed the open port graphs and could throw the page back to the top. Open ports stay open and the page keeps its scroll position while cards fill in.

## 0.4.147 — 2026-10-21

### Added
- ★ **Graphs per port for TP-Link Easy Smart switches**: every sync now records packets per second (sent and received), errors per second and the link state of each port as time series. They appear as graphs in the *Ports* card of the switch's page (click a port), with the period selector, and can be kept for as long as other measurements. A port that never had an error gets no error graph, and a port the administrator switched off is not shown as down. The *Switch ports* card keeps the link speed, errors in the last 24 hours and link changes.

## 0.4.146 — 2026-10-21

### Changed
- Documentation: the SNMP plugin's page (SNMPv3, Cisco per-VLAN tables, CDP), the plugin overview in the repository, and the README note on CDP are up to date.

## 0.4.144 — 2026-10-21

### Fixed
- ★ **Device pages did not open** ("Cannot declare a const variable twice: 'portsSlot'") since 0.4.139, when the Switch ports card reused a variable name. A new test parses every interface script with Node, so a mistake like this fails the build instead of the page.

### Added
- ★ **SNMPv3 in the SNMP switch plugin (1.3.0, in the repository, not yet released in the plugin store)**: choose *v3* and enter a user, an authentication protocol (SHA, SHA-2, MD5) and an encryption protocol (AES-128 or DES), each with a password. Version v1 and v2c work as before. The ciphers are written in plain Python because plugins cannot use packages; they match the standard test vectors and a reference implementation, and the client was tested against a real net-snmp 5.9.3 agent with every combination. A wrong password or unknown user stops the automatic syncing until you correct it, and the error says which one it is.

## 0.4.143 — 2026-10-21

### Added
- **SNMP plugin 1.2.0 (in the repository, not yet released in the plugin store)**: a Cisco Catalyst keeps one MAC address table per VLAN, so the plugin now reads every VLAN with `community@vlan` (setting *Cisco VLAN indexing*), and it uses Cisco's CDP neighbours as links between switches when LLDP is not there. Neighbours are matched to your switches by LLDP MAC, CDP management address or name. Tested against a simulated Catalyst; not yet against a real one.

## 0.4.140 — 2026-10-21

### Added
- **TP-Link Easy Smart switch plugin 1.0.0 is in the plugin store** with the *Verified* badge (tested on a real TL-SG1016PE). Needs Netlens 0.4.139 or newer.

## 0.4.139 — 2026-10-21

### Added
- ★ **TP-Link Easy Smart switch plugin** (TL-SG105E, TL-SG108E, TL-SG1016PE...): these switches have no SNMP, so the plugin reads their web pages. The switch appears as a node, with a new **Switch ports** card on its device page (link state and speed, packets per second, bad packets in 24 hours, link changes) and `link_down` / `link_up` events. Topology plugins can now report `ports` for a node (see `app/plugins/PLUGINS.md`). Tested on a real TL-SG1016PE; use *Run diagnostic* if another model does not work.

## 0.4.138 — 2026-10-21

### Changed
- ★ **Gentle scanning is chosen per kind of device**: Settings → Scan performance now shows a tick box for every kind (printers, smart devices, cameras, TVs, speakers, consoles, appliances, phones, NAS, computers, servers, network gear...). Tick only the TV if nothing else minds being probed; **Scan everything fully** restores the previous behaviour, **Recommended** the defaults of 0.4.137.

## 0.4.137 — 2026-10-21

### Fixed
- ★ **An update showed the old version** (seen with Portainer): editing or duplicating a container copies all its environment variables into the new one, including the `NETLENS_VERSION` the previous image had set, so the new image kept reporting, and serving the interface files of, the old version (the browser caches those per version). The version is now also written into the image as a file, and that file wins over the variable. A leftover variable is ignored and mentioned in the System log.

### Changed
- ★ **Gentle scanning is on by default for printers, smart devices (IoT), cameras, TVs, speakers, game consoles and appliances.** Deep scans only check which ports are open on these (no service detection, scripts or OS detection), because the probes made some printers print rubbish and can hang or reboot cheap cameras and smart plugs. Quick scans were never affected. Change the list under Settings → Scan performance → Gentle device types (empty = scan everything fully), or untick *Gentle scanning* on one device's page. Consequence: service names, versions and the OS of these devices are no longer refreshed; run a full scan on one when you want them.

## 0.4.136 — 2026-10-20

### Changed
- **Portable SQL** (preparation for running the database on its own server): the application code no longer uses SQLite-only statements. `INSERT OR REPLACE/IGNORE` became `ON CONFLICT`, new row ids come from `RETURNING id` instead of `lastrowid`, case-insensitive sorting and searching use `LOWER()` instead of `COLLATE NOCASE` and a case-sensitive `LIKE`, date arithmetic is done in Python instead of `datetime('now', ...)`, and everything that is specific to one engine (listing tables, copying the database, refreshing statistics) sits in `app/dbengine.py`. Nothing changes for you, except that the audit log clean-up and the IPv4 health event counts now use exact ISO times (they compared against a differently formatted time before).
- The device search and the audit log search ignore case explicitly (they relied on SQLite's `LIKE` doing so).

### Added
- `docs/SQL-RULES.md` (the portable SQL rules) and `tests/test_portable_sql.py`, which fails when a SQLite-only construct appears outside the few modules that are SQLite files by nature (schema, metrics store, file backup, file upkeep).

## 0.4.135 — 2026-10-20

### Changed
- ★ **Far fewer database round trips for the busy pages** (preparation for running the database on its own server): the dashboard needed 312 statements on a 500-device network and now needs 134, the statistics summary 274 → 97, the monitors page 210 → 11, the service checks list 203 → 5, and the availability report 7,716 → 94. The graphs now read the newest value of all series of all devices at once instead of one query per series, the lists look up the 24-hour uptime and device names in one statement, the availability report fetches the checks of 50 devices per statement, and a connection no longer asks the database for the name of its own file. The answers are unchanged. On the local SQLite file this is a little faster; with a database server on the network (0.5 ms per statement) the dashboard goes from about 0.36 s to 0.26 s and the availability report from 4.7 s to 0.8 s.

### Added
- **Slow-query log**: set `NETLENS_SLOW_QUERY_MS` (for example `50`) and every database statement slower than that is written to the system log (Scans & events → System log) with its duration, the place in the code and the statement. Off by default.
- **`tools/dbbench.py`**: counts the statements each page runs and shows how long it would take if every statement cost an extra 0.5 or 2 ms (a database on the same host, on a LAN, over a VPN). A new test (`tests/test_query_budget.py`) fails when a page runs more statements in a bigger network or goes over its budget, so a query inside a loop cannot come back unnoticed.

## 0.4.134 — 2026-10-20

### Added
- ★ **MCP server**: AI agents (Claude, OpenClaw, Cursor and other Model Context Protocol clients) can now use Netlens as a set of tools at `/mcp`. 40 tools look (dashboard, devices, events, what changed, remote sites and their availability, scans, logs, plugins, alert channels ...) and 42 change things (start scans, ping, scan or wake a device, edit devices and groups, service checks, snoozes, maintenance windows, notification channels, quiet hours, remote sites and their managed checks, scan ranges and intervals, retention, database maintenance, the weekly report), plus `api_request` for any other call the token may make. Every tool is one call to Netlens' own API with the agent's assistant token, so the assistant limits and the audit log apply unchanged. **Settings → AI → MCP server** switches it on (it is off by default), allows or forbids changes, sets a calls-per-minute limit, turns groups of tools off, makes a token and shows the settings for Claude Code, JSON-configured agents and `mcp-remote`.

### Fixed
- An assistant token could not end a snooze (`DELETE /api/snoozes?subject=...`), although the assistant documentation says it may; it can now.

## 0.4.133 — 2026-10-20

### Fixed
- ★ **The last administrator can no longer lock everybody out**: the web interface (and the API) refuses to change the role of, disable or delete the last enabled administrator. In Settings → Users & tokens the buttons are greyed out with the reason; create or promote another administrator first. A disabled administrator does not count.

## 0.4.131 — 2026-10-20

### Added
- ★ **Synology plugin 1.0.2** (Plugin store): tested against a real DSM 7.2.2. DSM's container list has no ports or networks, so the plugin now reads them per container: the published ports (also for a stopped container) and the address of a container on a macvlan network.
- **A README section and website page for Synology ext4 volumes**: how to recognise the aufs problem, and the two fixes (a btrfs volume, or the root work-around with `DAC_OVERRIDE`) with the full project file and what the work-around costs.

## 0.4.128 — 2026-10-20

### Fixed
- ★ **The Synology problem is explained and named**: Container Manager uses the *aufs* storage driver on ext4 volumes, and aufs drops the file capability the image puts on nmap, so scans fail with `dnet: Failed to open device`. Reproduced on a virtual DSM; btrfs volumes are not affected. The Scans page diagnosis now says "aufs" and shows the container's file system; the README gives the check (`docker info | grep 'Storage Driver'`) and the tested work-around (`user: "0:0"` plus `DAC_OVERRIDE`), or a btrfs volume.

## 0.4.126 — 2026-10-20

### Changed
- The Synology notes are now honest about what was tested: a current Synology DSM 7.2.2 with Container Manager 24.0.2 (a virtual DSM in the lab) runs Netlens with the standard compose file, and scans work. The lost-capability work-around stays documented for set-ups where `getcap` shows the capability missing, and the Troubleshooting entry says what to send when it is present and scans still fail.

## 0.4.125 — 2026-10-20

### Fixed
- ★ **Corrected the work-around for a lost nmap capability**: running the container as root with `user: "0:0"` alone stops Netlens at start-up (a root without `DAC_OVERRIDE` cannot write its data folder). The README, the compose file and the Scans page now say to add `DAC_OVERRIDE` as well, and spell out what the work-around costs (the whole app, not only nmap, then holds `NET_ADMIN`) and that it is only for a container whose nmap really lost its capability (`docker exec netlens getcap /usr/bin/nmap` prints nothing). Tested on a container with the capability removed.

## 0.4.124 — 2026-10-20

### Added
- ★ **Netlens now says why raw scans fail**: when nmap reports `dnet: Failed to open device ...` the Scans page and the container log show what Netlens found inside the container (capabilities, user, no-new-privileges, nmap's file capability, interfaces) and the most likely cause. On NAS systems that drop file capabilities (seen on a Synology) the fix is `user: "0:0"` on the netlens service; the README and the compose file explain it.

## 0.4.122 — 2026-10-20

### Fixed
- Links to the Codeshrimp website now use the public address www.codeshrimp.com.

## 0.4.121 — 2026-10-20

### Changed
- **Settings → Database uses the whole screen**: summary tiles on top, the retention and the maintenance tools side by side, and the tables in a scrolling list, instead of one narrow column.

## 0.4.120 — 2026-10-20

### Changed
- ★ **Resizable columns in every table**: drag the edge of any column heading in any table (devices, services, reports, statistics, settings ...); double-click it to go back to automatic widths. Widths are remembered per table in your browser. A table can opt out with the class `no-resize`.

## 0.4.119 — 2026-10-20

### Added
- ★ **System log** (Scans & events → System log, administrators): the application's own log, kept across restarts in a small rotating file (`/data/logs/netlens.log`), with an Errors / Warnings / Everything filter, search and download. The same lines now also reach the container log, which showed almost nothing of the application before. `NETLENS_LOG_LEVEL` sets how much is written.
- ★ **Resizable columns**: drag the edge of a column heading (double-click to reset); the widths are remembered per table in the browser. It starts on the scan list, and text such as a scan error now wraps in the space available instead of being cut off after 40 characters.

## 0.4.118 — 2026-10-20

### Fixed
- ★ **A missing NET_RAW / NET_ADMIN is now explained properly**: the scan error starts with "A container setting is missing" and says where to add the settings (compose file, Portainer tabs, Synology Project). The Scans page shows a notice with the steps instead of an error cut off after 40 characters (click an error to read all of it), and the container log gets one plain ERROR line.

### Changed
- The Portainer and Synology instructions are rewritten: where `cap_add` goes in the file (annotated example, common mistakes), the Portainer *Capabilities* tab, why a Synology needs a Project, and how to check that it worked.

### Added
- ★ **A remote site tells its own people when the central Netlens is unreachable**: after 10 minutes of failed reports it raises an alert on its own channels with the reason, and another when the link is back. A short break says nothing.
- ★ **Which devices of a remote site raise offline alerts**: per site, choose automatic (always-on devices when the site marks any), only always-on, all, or none, and *Mute* single devices.
- ★ **Retention per remote site**: keep the history of a site for 30 days to 2 years, or follow the general retention. The weekly upkeep (and Settings → Database → Remove old data) removes the older graph points and alerts of that site.

## 0.4.117 — 2026-10-20

### Added
- ★ **Settings → Database**: sizes of both database files, every table with rows and size, and the tools to keep them healthy: remove old data (with a preview), clean up leftovers, optimize, rebuild indexes, compact (VACUUM) and check integrity. A weekly run does the safe parts by itself.
- ★ **Retention for events and scans**: they used to grow for ever. Events are now kept 2 years and finished scans 1 year by default; presence checks, service check results and the audit log are configurable too. 0 keeps events and scans for ever.
- ★ **Removing a remote site cleans up after it**: its devices and checks, their graph history, its snooze, the configuration and commands waiting for it, its place in maintenance windows and customer logins (a customer login that only saw that site is disabled). You choose whether its alerts stay in the history, and Netlens says what was removed.
- ★ **Customer logins for remote sites**: a viewer can be limited to chosen remote sites and then sees only those, with their graphs, checks, events and monthly availability.
- ★ **Maintenance windows can cover remote sites**, including a site that stops reporting.
- ★ **A central Netlens with a self-signed certificate**: trust its certificate by fingerprint (Settings → Report to a central Netlens). Exactly that certificate is accepted; a replaced one is refused with a clear message.
- **Managed checks and monitors can be edited** (address, port, interval, alerts) without losing the saved login.
- Two indexes on the events table; removing a device or site no longer reads every event.

## 0.4.116 — 2026-10-20

### Added
- ★ **Monthly availability per remote site**: on the page of a site, choose a month and see the availability per device and per check, the outages and the time down, for all devices or only the always-on ones, with a CSV download. Time in which the site did not report is listed separately.
- **More of a site on its page**: the last scan, the backups, the monitored devices, and per device the address, system, open ports and first-seen date.

### Changed
- ★ **Remote sites alert only for always-on devices**: when a site marks any device as always-on, only those raise "went offline" and "back online" alerts. Sites that mark none behave as before.

## 0.4.115 — 2026-10-20

### Added
- ★ **Scan now at a remote site**: the page of a remote site has a *Scan now* button. The remote Netlens starts a quick scan with its next report (it must have *Accept configuration and commands from the central Netlens* ticked).
- ★ **Snooze a whole remote site**: for planned work at a location, *Snooze* on the site page holds back every alert of that site (devices, checks, health readings, silence) for a while. The events are still recorded and marked as snoozed.
- **Recent events on the site page**: the alerts raised about that site, newest first.
- **Clock check**: when the clock of a remote machine is more than two minutes off from the central Netlens, both sides say so (the measurements of a site with a wrong clock are shifted or not kept).

### Changed
- The tick box on the remote Netlens now reads *Accept configuration and commands from the central Netlens*.

## 0.4.114 — 2026-10-19

### Added
- **What changed can show only the always-on devices**: a tick box "Only always-on devices" leaves out what happened to phones, tablets and other devices that are not marked always-on. Changes made by people stay. The choice is remembered in your browser.

## 0.4.113 — 2026-10-19

### Changed
- **Plugins are lines in the services table**: no separate box any more; the plugins follow the service checks in the same table and the same type, under a thin "Plugins" divider.

## 0.4.112 — 2026-10-19

### Added
- ★ **Plugins are monitored like services**: the Services page has a Plugins section with a heartbeat bar of every switched-on plugin's latest syncs, the share of good syncs in 24 hours, the sync time and the last sync, and a click opens the same graph (sync success and sync time over time). It tells a slow or unreachable system from a broken plugin. Every sync is recorded (kept 30 days) and Ask your network can answer "how are the plugins doing?".

### Fixed
- **A timeout is no longer blamed on the Netlens upgrade**: the warning "Some plugins may not work with this Netlens" skipped no failure before; now an error about the network (timed out, cannot reach, connection refused, name not found ...) is not taken as a sign that the upgrade broke the plugin.

## 0.4.111 — 2026-10-19

### Changed
- **Click a line to see its graph**: on Services, clicking a line opens the same history graph as the Graph button; on Uptime, clicking a device opens its response-time and availability history under the row. Clicks on the device link, the heartbeat bar or the response line, and the buttons keep their own meaning.
- **A narrower Services table**: the Target column is gone (the target shows when you point at the name), the device name has the domain name removed when one is set in the settings, and the buttons are shorter ("Run" instead of "Run now").

## 0.4.110 — 2026-10-19

### Fixed
- **A repeated service alert in the AI report** no longer cuts the service name at its own bracket.

## 0.4.109 — 2026-10-19

### Changed
- **The AI report names services and merges repeats**: an alert about a service or a site (which has no device behind it) now carries the name the alert gave, and the same alert coming again and again is one finding that counts the times and gives the first and last time, instead of a nameless line per time.
- **Documentation**: new Insights section in the README (always-on filtering, memory predictions, weekly report summary switches); the website has pages for Insights, language model providers, the AI report, the AI assistant and free OpenRouter models.

## 0.4.108 — 2026-10-19

### Changed
- ★ **The AI report counts the devices marked always-on**: incidents, devices that keep failing and "same time every day" patterns about phones, tablets and other devices that come and go are left out, like in Ask and the Insights incidents. The tick box "Include phones, tablets and other devices that come and go" on the report (shared with the one on Insights) brings them back.

## 0.4.107 — 2026-10-19

### Fixed
- **Only devices marked always-on count in Ask and the incidents**: a VM, server or printer that is not marked always-on was still treated as important because of its type. When at least one device is marked always-on, the marking alone decides; the type is only a stand-in while nothing is marked.

## 0.4.106 — 2026-10-19

### Changed
- **The Insights settings are part of "Ask your network"**: the separate Settings card is gone; the model note, the "Check the model" button and the language-model switch sit at the bottom of the question card.
- **Insights is no longer listed under Automation** as well as Analysis.

## 0.4.105 — 2026-10-19

### Changed
- ★ **Memory is only called a leak when the history says so**: the prediction now looks at up to 60 days of daily medians. A date ("would run out in ...") is given only for a steady, straight rise over at least a week. Memory that levels off (a cache that fills), is given back now and then (restarts, clean-ups) or moves irregularly gets no date and is mentioned only when it is nearly full.
- ★ **Insights incidents and unusual readings count the devices that should always be on**: alerts of phones, tablets and other devices that come and go no longer make a week look worse than it was, and the incident text only mentions the devices that count. A tick box on the incidents (and on the question) brings them back. The weekly summary uses the same rule.
- ★ **The weekly report has its own AI switches** (Reports → Weekly report): start with a short summary, and let the language model word it. They no longer depend on the Insights page, which keeps only its own switch for answers and incident summaries.
- **The Insights settings are at the top** of the page instead of folded away at the bottom.

## 0.4.104 — 2026-10-19

### Changed
- ★ **Ask your network cares about what matters**: by default the answers are about the devices that should always be on (servers, routers, switches, NAS, cameras, printers, anything marked always-on), the services and the network problems. A phone or tablet going offline no longer shows up. A box under the question, "Include phones, tablets and other devices that come and go", brings them back; asking about a device by name always works.
- ★ **The AI report is part of Reports**: it is now a tab next to the monthly and weekly reports (Analysis → Reports → AI report), no longer a card on the Insights page.
- **Insights is under Analysis**, no longer under Automation.
- **Model name above the Load models button**, and the locked name box has the right dark colour in dark mode.

## 0.4.103 — 2026-10-19

### Changed
- **Model choice is a dropdown**: after Load models, the model is picked from a list with "Custom ..." as the last choice. The name box below it only takes typing when Custom is chosen; otherwise it is greyed out and shows the selected model. For your own server the choice starts on Custom with the box open.

## 0.4.101 — 2026-10-19

### Fixed
- **Anonymised names come back with capable models**: a model that tidies a placeholder such as `<device13>` into `device13` no longer leaves it in the answer; the real name is put back.

### Added
- ★ **Choose your AI provider**: Settings → AI → Language model has a Provider box with Anthropic (Claude), OpenAI (ChatGPT), Google (Gemini), Mistral (Le Chat), xAI (Grok), DeepSeek, Groq, OpenRouter, your own server and any OpenAI-compatible address. Picking one fills in the address, and **Load models** shows the models your key can use. Anthropic is called through its own API. A saved key is forgotten when you switch to another provider, so it is never sent to the wrong company.
- A refusal from a provider now says why when it explains itself (for example an unsupported setting), instead of only "HTTP 400".

## 0.4.99 — 2026-10-19

### Changed
- **AI report is clearer**: findings now name the devices and the time, minor one-off outages of phones and the like rank last, a device that keeps failing is told once ("12 times in 24 hours") instead of as many single events, and the same switch behind several incidents is one finding. A finding about a service no longer starts with an empty name. The first request to a language model that must still be loaded into memory may take a few minutes; the report now waits for it.

## 0.4.98 — 2026-10-19

### Added
- ★ **AI report**: Insights → AI report tells what happened in the last 6 hours, 24 hours, 3 days or 7 days and how it connects. Netlens finds the connections itself (alerts of one incident, devices behind the same switch, changes made shortly before a problem, problems that keep coming back at the same hour) and numbers them as findings; a language model, when set up, writes the report from them. Every sentence must name its findings, and anything it makes up (an unknown finding, a number that is not in the findings) is removed, so even a small model cannot invent a cause. Without a model you get the findings themselves.

## 0.4.97 — 2026-10-19

### Changed
- **One AI page**: the language model and the AI assistant are now two parts of a single page, Settings → AI, with a short menu entry. The old address of the assistant page still works.

### Fixed
- **A refused API key is no longer a "poor" model**: when OpenRouter refuses the key, asks for credit, or no exam gets any answer, the model is reported as "could not be tested" and nothing is saved. A refused key now says so ("refused the API key") instead of only "HTTP 401".

## 0.4.96 — 2026-10-19

### Changed
- **Clearer AI settings**: the settings menu has a new group **AI** with two cards. **Language model** (before: Digital engineer) is the model Netlens itself uses for the digital engineer and for Insights, including the free OpenRouter models. **AI assistant** is for an outside assistant that calls Netlens to help you set it up or find a problem. The two cards say how they differ.

## 0.4.95 — 2026-10-19

### Fixed
- **The model exams were too harsh on free models**: a model that first answers in plain text now gets the same one-time reminder to answer in JSON that the real questions give, and a busy OpenRouter (HTTP 429, free allowance used up) is waited for. If it is still busy, the model is reported as "could not be tested" and nothing is saved, instead of being marked poor.

## 0.4.94 — 2026-10-19

### Added
- ★ **AI assistant**: Settings → AI assistant makes a token and ready-made instructions for an AI assistant (Claude, ChatGPT, a local model) that helps you set up Netlens, change it later or find out why something is red. It reads a guide written for language models (`/api/assistant/guide`) and works through the API, one change at a time, with every change in the audit log. A read-only token can look; a token that may change settings still cannot reach users, passwords, backups, sharing, single sign-on, remote sessions, remediation rules or updates.
- ★ **Free language models on OpenRouter**: Settings → Digital engineer lists the free models OpenRouter offers right now, lets you test each with Netlens's own exams and use one with a click. Free models change often, so the list is read live and Netlens checks once a day that your model is still offered and free; if not, you get a warning, a dashboard item and an event.
- A language model that answers HTTP 404 or 429 now says what that means (the model has gone, or today's free allowance is used up).

## 0.4.93 — 2026-10-19

### Added
- **Choose how many failed syncs make a plugin a problem**: Settings → Plugin manager has a field for it (1 to 48, default 3).

## 0.4.92 — 2026-10-19

### Changed
- ★ **A plugin must fail a few times in a row before it counts as a problem**: a timeout or a busy server (a reverse proxy that now and then does not answer) no longer turns the dashboard and the problem count red after one missed sync. A plugin is flagged after 3 failed syncs in a row, about 45 minutes with the usual scan interval, and the plugin card says "Failure 1 of 3" while it is retrying. A refused login is still reported at once. The number can be changed with the setting `plugins.failure_grace` (1 to 48).

## 0.4.91 — 2026-10-19

### Added
- ★ **Share links you can shape**: choose exactly what a link shows (counts, services, availability history, map, devices, recent events), which device columns and services are included, whether names are hidden, and add a message and a title for your visitors. A link can have a PIN, start at a chosen moment, use a light or dark theme, and show only the devices of some groups; your own brand name and colour can replace Netlens.
- **Edit a share link** without changing its address, and **New address** to replace a link that got into the wrong hands (the old address stops working at once).
- A share page marks devices in planned maintenance, and the events list shows only that a device went offline or came back, never addresses or details.

## 0.4.90 — 2026-10-19

### Changed
- **Editions**: the Supporter key is now a yearly key (30 days of grace, like the business editions) and takes in 3 remote sites. Single sign-on, log forwarding, operators and customer views, and on-call schedules are part of the Small business and Enterprise editions (and the free trial); Supporter keeps auto-remediation, Insights, the digital engineer, escalation and the vulnerability scanners. Escalation and on-call schedules are separate switches now.

## 0.4.89 — 2026-10-19

### Changed
- **Operators and customer views are business features**: creating or changing an operator, or limiting a viewer to some groups, needs a licence or the free trial (Settings → Licence), like escalation and single sign-on. Administrators and viewers stay free. Nothing is removed when there is no licence: an operator acts as a viewer until a licence is applied, and a limited viewer keeps the limit.

## 0.4.88 — 2026-10-19

### Added
- **Benchmark and API reference tools** in the repository: `tools/bench.py` measures Netlens on a made-up network of any size, `tools/api_reference.py` writes the API reference from the application's own description.

## 0.4.87 — 2026-10-19

### Changed
- ★ **Much quicker on big networks**: the statistics, dashboard, uptime page, summary, Prometheus numbers and the weekly and monthly reports no longer add up every check ever made. An hourly roll-up of the uptime history gives the same numbers from thousands of rows instead of millions (it is built in the background after this update; until then everything works the slower way). With 2,000 devices and a week of history the dashboard opens in 0.8 s instead of 3.2 s and the statistics in 1.2 s instead of 3.1 s; with 10,000 devices the hierarchy page opens in 0.2 s instead of 11 s and saving a scan takes 6 s instead of 17 s. Measured numbers for 500, 2,000 and 10,000 devices are in the README.
- A page that is a little out of date (under two minutes) is shown at once while a fresh one is made in the background.
- Saving a scan commits every 250 devices instead of for every device (about four times faster on a big network; progress is still saved in steps).
- The flapping count looks at the changes inside the last 24 hours (a change between the last check before that window and the first one in it is no longer counted).

## 0.4.86 — 2026-10-19

### Added
- ★ **On-call schedules** (Settings → On-call schedule): who is notified, by day and hour. People with their channels, shifts (days, hours, taking turns weekly or daily), overrides for swaps and holidays, and a fallback. Choose **Whoever is on call** in a level of the escalation policy and the alert goes to the people on call at that moment. The card shows who is on call now and the coming week. When nobody is on call, the alert stays open and is retried.
- ★ **Quiet hours per person**: a channel can have its own quiet hours (channel form → *Own quiet hours*) that replace the general ones for that channel only.

## 0.4.85 — 2026-10-19

### Added
- ★ **Operator role**: a user who looks and acts. An operator can scan, test, send Wake-on-LAN, acknowledge and snooze alerts, plan maintenance, approve or decline fixes and edit a device's name, type and group, but cannot reach settings, users, credentials, backups, plugins, the terminal or remote access, and cannot delete anything. Single sign-on can use it as the default role.
- ★ **Customer view**: a viewer can be limited to some groups (Settings → Users & tokens → *Limit to groups*). That user sees only the devices of those groups, their pages, history and events, and the Uptime page; the interface offers nothing else and the server refuses everything else. API tokens of such a user keep the limit.

### Changed
- The Users page lists the three roles, shows which viewers are limited, and the Scan button is also shown to operators. Existing users and tokens are kept (the users table is rebuilt once at the update).

## 0.4.84 — 2026-10-19

### Added
- ★ **SNMP traps and syslog from devices**: Settings → Device messages. A switch that loses a link, a UPS that goes on battery or a router that logs an error now shows up as an event on that device, in your alert channels and in log forwarding. SNMP v1 and v2c traps and informs (UDP 1162, community names you list) and RFC 3164 / 5424 syslog (UDP 1514, from known devices, at or above the severity you choose). Both are off until you switch them on; a sender is limited to 60 events a minute. New events: link down, link up, device restarted, SNMP trap, device log.
- ★ **Fan and power-supply health**: the SNMP health monitor has a *Hardware sensors* group (the standard sensor table of switches, routers, NAS boxes and servers): temperatures, fan speeds, voltages, and a *Fan or power supply problem* alert when a fan stops or a sensor reports a failure. Also in Prometheus (`netlens_host_fan_speed_rpm`, `netlens_host_voltage_volts`, `netlens_host_sensor_fault`).
- **Vendor-specific readings**: a *Vendor-specific readings* group adds APC UPS (battery, runtime, temperature, load) and MikroTik (voltage, board and CPU temperature, fans). Written from the vendor MIB documentation and tested against simulated devices only.
- **UPS load** as a reading with its own limit (warning 80 %, critical 95 %).

## 0.4.83 — 2026-10-19

### Added
- **Read-only API tokens**: when you create an API token (Settings → Users & tokens) you can make it read-only. It then only reads, even when its user is an administrator, which is what Prometheus, Grafana and dashboards need.
- **Per-interface metrics in Prometheus**: `netlens_host_interface_up`, `netlens_host_interface_utilization_ratio` and `netlens_host_interface_errors_per_second` next to the traffic numbers, per interface, for devices with an SNMP or SSH health monitor.
- **Grafana dashboard**: the ready-made dashboard gets sections for interface traffic, utilisation, errors and link state, and for the processor, memory, disk and temperature of monitored devices, with a Device drop-down.
- **API reference**: every endpoint listed and grouped in the documentation, generated from the application's own API description.

## 0.4.82 — 2026-10-19

### Added
- **Explanations on the Analysis page**: every card now has a small **?** next to its title. Hover it, tap it or focus it with the keyboard to see in a sentence or two what the card shows, for example what "Most active devices" or "Flapping" means.

## 0.4.81 — 2026-10-18

### Fixed
- **Preview of a report in the installed app**: the network documentation preview opened in a new window, and an installed app (PWA) has no browser buttons to leave it again. The preview now opens full screen inside Netlens with its own **Back**, **Print** and **Download** buttons; the phone's back gesture and the Esc key close it too. The same goes for the documentation of a remote site.

## 0.4.80 — 2026-10-18

### Fixed
- **Greenbone plugin 1.0.1**: a Greenbone user only sees the scan tasks that are shared with it, so the Netlens user must be added under *Observers* in every task. The plugin now says so when its user sees no tasks, and the README and the plugin's set-up text explain it.

## 0.4.79 — 2026-10-18

### Added
- **Greenbone (OpenVAS) plugin in the Plugin store**: shows what a Greenbone scanner found on your devices (needs Netlens 0.4.73 or newer). Tested against a real Greenbone Community 22.7, so it is listed as *verified*.

## 0.4.78 — 2026-10-18

### Added
- **Vulnerability scanner plugins in the Plugin store**: **Tenable Nessus** and **Rapid7 InsightVM** show what the scanner found on your devices (needs Netlens 0.4.73 or newer). Both were written from the vendors' API documentation and tested against a simulated server only, so they are listed as *reviewed*, not *verified*: use *Run diagnostic* on the plugin's page and send the report if a real installation answers differently.

## 0.4.77 — 2026-10-18

### Added
- ★ **Vulnerabilities of remote sites**: a remote Netlens with a vulnerability scanner now tells the central Netlens the counts, the devices at risk and its few critical findings (no addresses). The central shows them on the site card and the site page, adds the number of critical vulnerabilities to the totals of a customer, puts them under Needs attention on the dashboard, announces a site whose critical count grows as a *New vulnerability* event, and includes them in the documentation of that site.

## 0.4.76 — 2026-10-18

### Added
- ★ **Customers for remote sites**: give a remote site a customer (when you add it, or with *Set customer* on its page). The Remote sites page then groups the sites by customer, with one line of totals per customer (sites, devices online, checks down, health problems), and alerts name the customer ("Bakery Janssens / Shop: printer went offline"). Useful when you look after the networks of several customers.
- **Documentation per remote site**: the page of a remote site has a *Documentation* button that makes the network documentation of that site (devices, monitored services and open points) from what the site reports, under its customer's name and with your logo.

## 0.4.75 — 2026-10-18

### Added
- ★ **Network documentation** (Analysis → Reports → Network documentation): one page about the network, ready to hand to a customer or to keep for yourself. It lists the devices (address, MAC, vendor, type, system, group, notes), the subnets, the monitored services, the certificates, the backups, the vulnerabilities and the open points of the network health checks, with your own logo, colour, company, contact and footer. Preview it, or download it as one file without scripts or external files; it prints to PDF from the browser. Made from what Netlens knows at that moment, and left out for devices marked *Leave out of reports*.

## 0.4.74 — 2026-10-18

### Added
- **Known exploited vulnerabilities**: when a vulnerability scanner is connected, Netlens fetches the public CISA list of vulnerabilities that attackers are using, once a day, and marks every finding that has one of those CVE numbers as *known to be exploited*. Nothing about your network is sent, and nothing is fetched while no scanner is connected.

## 0.4.73 — 2026-10-18

### Added
- ★ **Vulnerabilities** (Analysis → Vulnerabilities): a new kind of plugin for vulnerability scanners. A scanner plugin reports what it found per host; Netlens matches each finding to a device and shows them worst first, with the CVE numbers, a score, whether the vulnerability is known to be exploited, and what to do about it. A device page shows its own findings, the dashboard has a Vulnerabilities card, critical findings (and high ones that are known to be exploited) appear under Needs attention, and a **New vulnerability** event can be sent through your alert channels, grouped per device so a fresh scan does not flood anyone. What was already there when a scanner is first connected is not announced. The scanner plugins follow.

## 0.4.72 — 2026-10-18

### Added
- ★ **Alerts from Network health**: every half hour Netlens repeats the IPv4 and IPv6 checks and raises an event when a problem is still there on the next round (one blip of the internet is not an alert): *Network problem* (no gateway, the gateway does not answer, two devices with one address, an unapproved DHCP server, a range nearly full, the internet or names not working, ...), *Network warning* (a second router, a range filling up, devices in another subnet, ...) and *Network problem resolved* when it is gone. Each is announced once, and a warning that becomes a problem is announced again. Choose them under Settings → Alert channels → Tell me when (the problem is on by default); problems also show under Needs attention on the dashboard and go to log forwarding with the right severity.

## 0.4.71 — 2026-10-18

### Added
- ★ **Network health** (Analysis → Network health) has an **IPv4** tab next to the IPv6 one (which moved here from Network). It says in plain words whether the network is in good order: whether this computer has a proper address, the gateway and whether it answers, whether the internet and name lookups work, how full each scanned range is, two devices using the same address, devices that gave themselves a 169.254 address, addresses that keep moving between devices, and the DHCP servers (an unapproved one, two at once, or one that offers another gateway). Problems come first in both tabs.

### Changed
- The IPv6 health page is now the IPv6 tab of Network health; the old address still works.

## 0.4.70 — 2026-10-18

### Added
- ★ **IPv6 health** (Analysis → Network health): says in plain words whether IPv6 on your network works as it should. It shows where the addresses come from (your provider's range handed out by the router), the subnets in use, which devices announce themselves as routers, whether the internet and name lookups work over IPv6, and, with IPv6 discovery on, which devices have an address, which are in another subnet than this computer and which do not answer a ping. Every finding explains what it means, and a short guide explains the words (prefix, router advertisement, link-local, unique-local, global).

## 0.4.69 — 2026-10-18

### Added
- **Search** finds the devices of your remote sites too (by name, address, MAC or vendor) and opens the page of that site.

### Changed
- **Remote site page**: "Managed from here" is folded away until something is set up in it, so the devices come first, and the health tile says "1 warning" instead of "0 critical".

### Fixed
- A service check at a remote site that is already **down when it first appears** (for example one you just set up from the central Netlens) now raises the "service down" alert. Before, only a change from up to down did.

## 0.4.68 — 2026-10-18

### Fixed
- **Search** finds the places added or moved lately: n8n, OpenClaw, webhook and "forward events" lead to the alert channels, and IPv6, single sign-on, escalation, log forwarding, Digital engineer, Licence, the setup guide and the Settings page are searchable. Every installed plugin is found by its name and opens its own settings.

## 0.4.67 — 2026-10-18

### Added
- **OpenClaw**: a webhook channel can send in OpenClaw's own shapes: *wake* (`/hooks/wake`: `{text, mode, agentId}`) or *agent turn* (`/hooks/agent`: `{message, name, agentId, deliver}`), with the hook token as bearer token and a choice of agent.

## 0.4.66 — 2026-10-18

### Added
- ★ **Forward events to n8n, OpenClaw and other automation tools**: a webhook channel can now send **one message per event** (`{source, event: {kind, severity, label, name, ip, detail, group, ...}}`), which starts one run per event, and every webhook message carries a `severity`, a readable `label` and a `text`. Besides a bearer token it accepts an **extra header** (for example `X-API-Key: ...`). A failed delivery is retried from the event that failed, so nothing is lost or repeated.
- **Only when**: every notification channel can be narrowed to a **minimum severity** (everything, warnings and up, serious only) and to **chosen groups and devices**, on top of the events it asked for.

## 0.4.65 — 2026-10-18

### Changed
- **Map toolbar**: search, type, status, group and layout stay in the bar; links, labels, colours and containers are in a **View** menu and Add link, Delete link and Reset layout in an **Edit** menu.
- **Reports** has two tabs (monthly availability first, weekly report second), and a long month shows the ten worst devices and services with "Show all".
- Services, Health and Remote sites explain what to do when empty, with a button, like Backups and Smart home. Remote access no longer opens the long RDP/VNC setup guide by itself.

### Fixed
- The Infrastructure card showed the Sites line in red because a site was down, next to a certificate that still had weeks left. Sites and the next certificate are now separate lines, each coloured for its own reason.

## 0.4.64 — 2026-10-17

### Changed
- **What changed** shows a device that kept going up and down as one line a day ("went offline 3 times, back online now") and says in words what happened when no detail was kept.
- Forms and plugin pages put their buttons side by side (Save, Test, Sync now) instead of one wide bar each; the weekly report text scrolls instead of filling the page.

## 0.4.63 — 2026-10-17

### Changed
- ★ **A new look, the same everywhere**: every page now starts the same way (a title, one line of help, the page's actions on the right), cards, summary tiles, tables and empty states share one style, and event names read the same on every page ("Went offline", not `device_offline`).
- ★ **A new dashboard first view**: one line says whether everything is running normally or what needs attention, with the numbers that matter beside it (devices online, services up, uptime, last scan). The default cards are fewer and sharper: the four key figures, what needs attention, health, a new **Infrastructure** card (containers, virtual machines, sites and certificates, plugins, backups), disks running out, recent events and the map. The cards that left the default are still there under Customize. Dashboards you arranged yourself stay as they are.
- **New menus**: Network (Map, Devices, Hierarchy, DNS, Remote sites, Remote access), Monitoring (Uptime, Health, Services, Backups, Smart home), Analysis (Statistics, Reports, What changed, Speed tests, Scans & events) and Automation (Insights, Remediation, administrators only). Settings is grouped as Scanning, Display, Access, Notifications, Integrations, Connections, Data and System.
- **DNS has its own page** (Network → DNS): what Netlens would register, with what is already right out of the way and the settings folded away. The old address still works.
- **Statistics in tabs** (Overview, Network, Services & infrastructure, Scans & events, System) instead of one page with forty cards; rows of zeros are left out.
- **Scans & events** shows events first, with the device name and readable event names, and the scans on a second tab. **Speed tests** has tabs for the internet, your own network and all results. **Insights** puts the question box first and folds the long incident list and the settings. **Health** folds the warning limits. **Uptime** shows one compact line per device, least reliable first (response-time graphs are a tick box). **Services** keeps Run now and Graph on each row and moves Edit, Pause and Delete into a menu. A device page folds "Why this type?" while the answer is clear.

## 0.4.62 — 2026-10-17

### Fixed
- **Insights and the version question**: when "check for updates" is switched off (or has not worked for days), the answer no longer says "no update available" from an old cached answer; it says that checking is off or out of date and when the last answer was.

## 0.4.59 — 2026-10-17

### Added
- **Many more questions** on the Insights page, answered by the built-in logic and by a language model alike: devices by kind, manufacturer, operating system, group, tag or open port ("which devices have SSH open?", "which Apple devices are offline?", "how many devices per type?"), virtual machines and containers ("which are stopped?"), backups, certificates, speed tests, remote sites, smart home (batteries, unavailable devices), security (rogue DHCP, failed logins, unexpected ports), who changed which settings, what a device is connected to and what depends on it, Wi-Fi signal, maintenance windows, versions and updates, IPv6.
- **Choose how a question is answered**: Automatic, Built-in logic or Language model (a switch on the Ask card). The instructions to the language model were extended with an example for each kind of question.

## 0.4.58 — 2026-10-17

### Added
- **Current readings as a question**: "which machines are low on RAM?", the busiest processors, the fullest disks, temperatures and UPS batteries are answered from the newest readings of the monitored hosts. The language model had no tool for them and used the forecast of disks instead; the instructions now keep the two apart and the model check has an exam for it.

## 0.4.56 — 2026-10-17

### Added
- **Check the model** (Monitoring → Insights): six small exams with made-up data show whether the connected language model follows the instructions, copies names and numbers exactly, leaves nothing out of a list and does not invent what the data cannot tell. "What a trustworthy model needs" is listed in Settings → Digital engineer.
- **More ready-made questions**: service checks, and a kind of device ("how reliable are the printers?").

### Changed
- The instructions to the language model are stricter and have examples; a model that does not answer in the expected format, or answers without looking at the data, is told once before the plain answer takes over.

## 0.4.55 — 2026-10-17

### Fixed
- **Insights without a language model**: a question the ready-made answers do not cover (for example "which device has the highest average response time?") got the status overview as its answer. Response times are now a ready-made question, and an unrecognised question says that it cannot be answered without a model instead of answering something else.

## 0.4.54 — 2026-10-17

### Added
- ★ **Insights** (Monitoring → Insights): ask your network a question ("what happened last night?", "which devices were least available?"), see grouped alerts as one **incident** with a probable cause, see readings that are **unusual** for that device at that time of day (processor, memory, response times; raises an "Unusual reading" alert after two rounds), **predictions** (disks and memory use that keeps rising), and a **suggestion for devices without a type** with the reasons. Everything works from Netlens's own numbers; a language model (Settings → Digital engineer) is optional and only words the answers, chooses among read-only questions, or adds its opinion on a device. Names and addresses are anonymised before they reach it.
- **Weekly report summary**: the weekly report can start with two or three sentences about the week (switch off on the Insights page).
- **Look back** (Monitoring → Remediation, on every run): did the automatic fix work, and does the same problem keep coming back?

## 0.4.50 — 2026-10-17

### Added
- ★ **Restart a virtual machine** (Monitoring → Remediation, "Do this"): a rule can hard-reset, restart, shut down or start the virtual machine a device is, through the hypervisor plugin that reported it (Proxmox first; the plugin's token needs the VM.PowerMgmt privilege). Meant for a guest that freezes while it still answers ping: a service check notices, the rule resets it, with the usual cooldown and daily limit. Works with the Proxmox, Docker, Portainer, Incus, vSphere and Hyper-V plugins (update them in the Plugin store).

### Fixed
- **Proxmox and the ASUS router after the move to plugins**: an installation that had used the built-in version of Proxmox (a single address and login) lost those settings when the plugin was installed again. They are kept now. If you were affected, enter the server again under Settings → Integrations → Proxmox VE.

## 0.4.49 — 2026-10-17

### Fixed
- **Digital engineer with a thinking model**: a language model that reasons before it answers could run out of room and return nothing; it now gets far more room, and an empty answer is reported clearly.

## 0.4.48 — 2026-10-17

### Added
- ★ **Auto-remediation** (Monitoring → Remediation): rules say "when this event happens, do that": wake a device, call a web address (a Home Assistant webhook, n8n ...) or run one command over the device's SSH monitor login. Each rule can only suggest, ask for approval (it shows as an alert and on the dashboard), act at once, or leave the decision to the digital engineer. A cooldown, a daily and an hourly limit, maintenance windows and snoozes, and a pause switch keep it safe; every run, its result and whether the problem went away afterwards are listed.
- ★ **Digital engineer** (Settings → Digital engineer): connect any OpenAI-compatible language model (a local one or a hosted one). It reads an incident and recommends which of your rules would fix it; it never runs anything itself and never sees the commands. What is sent can be made anonymous.
- ★ **Single sign-on** (Settings → Single sign-on): sign in with your company account through any OpenID Connect provider (Entra ID, Keycloak, Authentik, Google, Okta ...). People are recognised by the provider's own id, never by their name; the first sign-in creates the Netlens user and the role follows the provider's groups at every sign-in.
- ★ **Log forwarding** (Settings → Log forwarding): events and the audit log are sent to a syslog server or SIEM (Graylog, Splunk, Wazuh, Elastic ...) as RFC 5424 over UDP or TCP; Netlens remembers what it has sent, so a server that is down only delays delivery.
- ★ **Escalation** (Settings → Escalation): an alert that nobody acknowledges is sent on to other channels after the time you set, in up to four levels, until somebody acknowledges it or the problem has gone.

## 0.4.47 — 2026-10-17

### Fixed
- Proxmox and the ASUS router are reinstalled from the Plugin store right after the upgrade even when Netlens still holds an older copy of the plugin list (it asks for a fresh one when the plugin is not in it).

## 0.4.46 — 2026-10-17

### Added
- ★ **Tiers view of the map**: a new choice next to the other layouts. The network is read top to bottom in bands (gateway, switches and access points, servers and storage, virtual machines and containers, everything else); every device is a tile with its status, and pointing at one lights up what it hangs on and what hangs on it, with the links drawn only for that device. Bands can be folded, and the view has the same search and online/offline filter.
- **IPv6 addresses can be hidden**: Settings → IPv6 has a switch for showing them; when on they also appear in the device list and the device search finds them.

## 0.4.44 — 2026-10-17

### Added
- ★ **Home Assistant plugin and a new plugin type, "inventory"**: the plugin reads the device registry of Home Assistant (manufacturer, model, area, firmware, protocol, battery, available or not, and for Zigbee the device it is paired through). Devices with a MAC address are matched to the devices Netlens found, and get a Smart home card on their page; all devices are listed on the new Smart home page (Monitoring menu), with events for devices that become unavailable and for low batteries, and a line in the dashboard's attention list.

### Changed
- ★ **Proxmox VE and the ASUS router are ordinary plugins now**: nothing is built into Netlens any more. If you used one of them, Netlens installs it from the Plugin store by itself after the upgrade, with your settings, and keeps it switched on (an event tells you; when the store cannot be reached it tries again every hour). New installations install them from the Plugin store like every other plugin.

## 0.4.43 — 2026-10-17

### Added
- ★ **IPv6 addresses (optional)**: Settings → IPv6. After a scan Netlens sends one multicast echo on the connected networks, reads which IPv6 addresses answer and attaches them to the devices it already knows (matched by MAC address). The device page lists them as global, private (ULA) or link-local. Off by default; devices that only have IPv6 are not added yet.

## 0.4.42 — 2026-10-17

### Added
- ★ **Backups of all remote sites in one table**: a remote site that has a backup plugin now reports its backup state (counts, filling stores, the backups that failed or are late), and the Backups page of the central Netlens lists every site with a link to it. A failed or late backup at a site also shows on the dashboard.
- The backup events (backup failed, late, recovered) can now be chosen as alert channel events.

## 0.4.38 — 2026-10-17

### Fixed
- **The spinner now shows right away on the first visit after an update**: the stylesheets used to hold back the first paint, so the screen stayed black until all of them had arrived. They now load below the spinner, which is shown until they are in.

## 0.4.37 — 2026-10-16

### Changed
- **A loading indicator**: the first visit after an update fetches the whole new version, which showed an empty (black) screen. The page now paints a spinner with "Loading Netlens…" at once (in the dark or light colours of your theme, with a note if it takes more than a few seconds), and every page shows a small spinner until its data is there.

## 0.4.36 — 2026-10-16

### Added
- **Leave a device out of the reports**: a tick box on the device's edit form. The weekly and monthly reports then neither count its outages nor name it as a new device.
- **Business hours and planned maintenance in the reports**: both reports can count only the business hours (days and hours you set, on the server's clock) and can leave out the time that falls in a planned maintenance window of the device. The monthly report page has both as switches; the weekly report and the monthly mail use the saved choice.
- **Monthly report by mail**: the availability of the last full month, in plain language, goes to the notification channels that tick the new *Monthly report* event, on the day and hour you choose, with an optional availability target. *Send it now* tries it out.
- **How many items the weekly text lists** (outages, disks, problems) is a setting (1 to 30; it was always 5).

## 0.4.35 — 2026-10-16

### Changed
- **Reports can be limited and tuned**: both reports can now cover **only the always-on devices** instead of every device. The weekly report has a *Covers* choice (all devices or always-on only) and tick boxes for its parts (service checks, new devices, health readings past a limit, disks filling up, remote sites), saved on the server and used for what is sent. The monthly availability report has a filter bar (always-on devices only, services on or off, one device group, only what had an outage, and an availability **target** in percent that marks everything below it); the choice is remembered in the browser, and the CSV download follows it.

## 0.4.34 — 2026-10-16

### Fixed
- **Containers reported the temperature of their host**: an LXC or Docker container sees the sensors of the machine it runs on, so every container monitored over SSH raised the same temperature warning as its host (for example `lxc-docker1: temperature on x86_pkg_temp is 84°C`). Netlens now notices that the target is a container and does not read temperatures there; an old temperature warning of such a guest clears by itself at the next read. Read the temperature on the host (or the Proxmox node), where it belongs.

## 0.4.31 — 2026-10-16

### Added
- ★ **Backups**: a new plugin kind, `backup`, and a first plugin for **Proxmox Backup Server**. The new *Backups* page (Monitoring) shows for every VM, container and host the newest backup, its age, the copies, the size and whether the last backup worked and was verified, the usage of each datastore with the date it is expected to be full, the results of the garbage collection, prune, verify and sync jobs, recent problems, and the **guests that have no backup**. Each backup is tied to its guest (by type and Proxmox VM id): the guest's device page gets a *Backup* card, the dashboard gets a *Guest backups* card and attention items, and Netlens raises events when a backup fails, when a guest is not backed up on time (more than 2.5 times its usual interval) and when a datastore is on course to fill up. `/metrics` carries `netlens_backup_*`.

## 0.4.29 — 2026-10-16

### Changed
- **Faster page loads over the internet** (behind a reverse proxy): the interface files are now served under an address with the version in it (`v/<version>/js/...`) and cached for a year, so a second visit fetches almost nothing but the data, and a new version still shows up at once. The page lists the scripts it needs up front, so the browser no longer finds them one import at a time. The dashboard asks for its data at the same time instead of one after another, and the "What's new" check no longer downloads the whole changelog on every page load. On a simulated internet connection (80 ms, 20 Mbit/s) the dashboard went from 2.1 s to 1.5 s on a first visit and to 1.0 s on a return visit.

## 0.4.28 — 2026-10-16

### Changed
- **Faster**: pages and lists are sent compressed (gzip, about a quarter of the size); the availability report and the weekly summary are about seven and three times faster (they parsed every check's timestamp); the uptime figures of the dashboard, statistics and `/metrics` read a covering index (about twice as fast, the old time index is replaced by it on the first start); open pages no longer refresh while their browser tab is hidden; SQLite refreshes its query statistics once an hour.

## 0.4.27 — 2026-10-16

### Added
- ★ **Auto-update for plugins**: a tick box *Auto-update* per plugin in the *Plugin manager* (off by default). Once an hour Netlens installs a newer version of that plugin by itself, but only when the release is *Reviewed* or *Verified*, never a *Community* one, never a version you rolled back from, and never over a plugin you uploaded by hand. Settings and the on/off state are kept; each update, refusal or failure is an event (*Plugin updated*, *Plugin update held back*, *Plugin update failed*).
- ★ **Warning when a Netlens update may have broken plugins**: after Netlens is upgraded, the *Plugin manager* (and the dashboard) list plugins that cannot be loaded, that the index says only support an older Netlens, or that started failing after the upgrade. Each has an *Update* button when a newer version supports this Netlens, and the text says how to go back to the earlier Netlens image. Plugin releases in the index may now name `max_netlens`, the last Netlens version they are known to work with.

## 0.4.25 — 2026-10-16

### Fixed
- **Plugin diagnostic reports no longer contain server addresses**: *Run diagnostic* is meant to be pasted into public issues, but the error text of a failed step could still contain a bare `host:port`, an IP address or a host name. All 28 older plugins strip them now (new versions: pihole, adguard, powerdns, bind, portainer, swarm, kubernetes, nomad, incus, vsphere, traefik, caddy, kong, haproxy, openwrt, mikrotik, opnsense, vyos, netbox, docker, hyperv, npm, omada, snmp, synology, technitium, truenas, unifi). Update them in *Plugin manager*; the plugin index lists the new versions as *Reviewed*.

## 0.4.23 — 2026-10-16

### Added
- ★ **Seven more plugins**, each tried against the real software on a lab machine (install them from *Plugin store*): **Kea DHCP** (leases and reservations give devices their names), **LibreNMS** (devices, LLDP/CDP links and switch tables as the hierarchy, with the port every device sits on), **Envoy** and **Apache APISIX** (the sites a gateway publishes; APISIX also reports certificate expiry), **HashiCorp Consul** (nodes and service instances with their health), **Pi-hole clients** (the network table: names and manufacturers) and **AdGuard Home clients** (DHCP leases and named clients with their device type).

## 0.4.21 — 2026-10-16

### Changed
- **Containers & guests card**: the dashboard card now counts containers and virtual machines / LXCs separately (the big number is the running containers, a line below gives the VMs and LXCs) instead of one combined total.
- **Windows monitoring guide**: new `WINDOWS-MONITORING.md` explains how to monitor Windows with a low-privilege `netlens` account: WinRM over HTTPS, the groups *Remote Management Users* and *Performance Monitor Users*, the WMI rights on `Root\CIMV2`, and what each Test message means.

## 0.4.20 — 2026-10-16

### Changed
- **Plugin manager and Plugin store**: *Plugins* is now **Plugin manager** and *Browse plugins* is now **Plugin store**. In the Plugin manager each row shows the plugin's last sync, a green **Running**, a red **Failing** or a red **Off** before the Turn on / Turn off button; the on/off and "built in" tags next to the names are gone. The Settings menu no longer lists the categories and the individual plugins: open a plugin from the Plugin manager (its page has a link back).

## 0.4.18 — 2026-10-16

### Changed
- ★ **Plugin lists grouped by category**: with dozens of plugins the lists became long, so **Browse plugins**, the **Plugins** page, the **Settings menu** and the dashboard's *Cards from your plugins* are now organised in six categories (Virtualization & containers, Network devices, DNS, Reverse proxies, Storage & NAS, Documentation). Browse plugins shows one compact line per plugin under collapsible headings (a closed heading lists the plugin names, and opens by itself for updates and search results), with filters for *Installed*, *Updates* and *Verified* and a category selector; the search also finds a plugin by the devices it supports. In the Settings menu the installed plugins sit under category sub-headings (the one with the current page is open), and the Plugins page shows a status dot per plugin and opens the category that has a failing plugin. A plugin index entry may name its `category` (optional).

## 0.4.13 — 2026-10-16

### Added
- ★ **Nineteen new plugins** (Settings → Integrations → Browse plugins), each tested against the real software in a lab where that was possible. Everything is read-only unless it is a DNS plugin (which writes only after you approve) and every plugin has a *Run diagnostic* button.
- ★ **DNS registration** now also works with **Pi-hole** (v6 Local DNS), **AdGuard Home** (DNS rewrites), **PowerDNS Authoritative** (record sets marked with a comment) and **BIND 9** (zone transfer plus signed dynamic updates; every change is guarded by a prerequisite that the server checks, so a record that changed meanwhile is never overwritten). Records on Pi-hole, AdGuard Home and BIND cannot carry a marker, so Netlens only changes records it remembers writing.
- ★ **Hypervisor plugins**: **Portainer** (every Docker environment it manages), **Docker Swarm** (nodes and tasks), **Kubernetes** (nodes and pods, tested on k3s), **HashiCorp Nomad**, **Incus / LXD** (client-certificate login) and **VMware ESXi / vCenter** (tested against the vcsim simulator only). Podman needs no new plugin: the Docker plugin works with Podman's API, see its README.
- ★ **Reverse-proxy plugins**: **Traefik**, **Caddy**, **Kong Gateway** and **HAProxy** show the sites they publish and tie each one to the device or container behind it (HAProxy's statistics have no host names, so you can list them per backend).
- ★ **Topology plugins**: **OpenWrt** (router and access point over ubus, with Wi-Fi stations, band and signal), **MikroTik RouterOS** (bridge hosts with their port, DHCP, ARP, Wi-Fi, MikroTik neighbours), **OPNsense** (ARP and DHCP clients under the firewall), **VyOS** and **NetBox** (your documented devices and cables become the hierarchy). The Wi-Fi parts of OpenWrt and MikroTik, MikroTik neighbours, OPNsense DHCP lists and VyOS DHCP leases follow the vendors' documentation and are covered by simulated answers only: a *Run diagnostic* report is welcome.

## 0.4.12 — 2026-10-15

### Added
- ★ **Search**: press `/` or Ctrl+K (or use the magnifier in the top bar, or *Search settings…* in the Settings menu) to find pages, settings and devices by name, address, manufacturer or a related word ("smtp", "retention", "winrm"). A setting is opened, scrolled to and highlighted.
- ★ **What changed** (Monitoring menu): one timeline of what happened in the last 6 hours up to 30 days: new and removed devices, up and down, alerts, address and port changes, and (for administrators) the changes people made. Filter by kind; entries since your last visit are marked *new*.
- ★ **Stopped Windows services**: an automatic service that stopped with an error (a crash, not a normal stop) is a warning, read over WinRM or SSH together with the other Windows readings, and announced again as running when it is back.
- **Certificates, renewal style**: a certificate check now knows whether the certificate renews itself. *auto* (the default for Let's Encrypt, ZeroSSL and similar, as renewed by Nginx Proxy Manager) goes down below 14 days left, because the renewal should have happened by then; *manual* gives 30 days of notice; or enter a number of days.

### Changed
- **WinRM without administrator rights**: when Windows refuses WMI ("Access denied"), the readings fall back to .NET and performance counters, which an ordinary account in *Remote Management Users* and *Performance Monitor Users* may use. The setup notes say which groups to use.
- The scan progress bar floats at the bottom of the window instead of pushing the page down.

## 0.4.11 — 2026-10-15

### Fixed
- **A refresh no longer disturbs what you are doing**: on a device page the automatic refresh used to rebuild the page, which scrolled it back to the top while you looked at the graphs, and could close an SSH session. The scroll position is now kept, and a console that is open is carried over to the refreshed page as it is. The scan progress bar no longer pushes the page down when a scan starts: it floats at the bottom of the window.

## 0.4.10 — 2026-10-15

### Added
- ★ **Storage health**: a degraded or failed disk set is now an alert, the most expensive failure of a small office. Netlens reads Linux software RAID (`/proc/mdstat`) and ZFS pools (`zpool`) over SSH, the physical disks of Windows (over WinRM or SSH), and the RAID groups and disks of a **Synology** through its SNMP MIB (including disk temperatures). A degraded or rebuilding set raises a warning, a failed one a critical alert, and the device's Health tab shows a *Storage* tile. Smart (SMART) values are not read: they need root on the host.
- ★ **Acknowledge and snooze**: next to a problem on the dashboard and on the Health page there is a *Snooze…* menu (1 hour, 4 hours, 24 hours, 7 days). A snoozed problem is moved to a *Snoozed* list, no longer counts as "needs attention" and its notifications are held back. It ends by itself when the problem is over, and when the time is up a problem that is still there is announced once more. *Wake* ends a snooze by hand.

- ★ **Audit log**: Settings → Audit log lists who changed what and when (settings, devices, users, monitors, backups, snoozes) and every sign-in, failed sign-in and sign-out, with the address it came from. Passwords and request contents are never stored; entries are kept for a year, can be searched and filtered by user, and downloaded as CSV.

### Fixed
- **WinRM**: PowerShell's own progress messages ("Preparing modules for first use") were shown as the error when a reading failed, hiding the real reason. They are suppressed, each part of the Windows script reports its own failure (for example "Access denied" on WMI), and the message says what came back.

## 0.4.9 — 2026-10-15

### Added
- ★ **WinRM for Windows**: health monitoring can read a Windows computer over WinRM (Windows Remote Management, built in) instead of installing anything: processor, memory, swap, disks, traffic per adapter and uptime, plus process and service checks. Choose *WinRM* in the monitoring form; it uses HTTPS (port 5986) with an NTLM login (or Basic), runs one fixed read-only PowerShell script, and the form shows the lines that switch WinRM over HTTPS on. Plain http (port 5985) is only accepted for addresses on your own network.

## 0.4.7 — 2026-10-15

### Added
- ★ **Start page**: under Settings → Account every user (viewers too) can choose the page Netlens opens on: the map, Health, Devices, Reports and others instead of the dashboard. It is kept per user on the server, and only applies when Netlens is opened without a link to a page.
- ★ **Synology plugin** (Settings → Integrations → Browse plugins): a Synology NAS (DSM 7) as a host with its Container Manager containers, Virtual Machine Manager machines and installed packages as guests, matched to your devices by IP or MAC. Read-only; it needs a dedicated administrator account because DSM has no read-only API role, and the plugin's page says how to limit it. Tested against a simulated DSM only: a Run diagnostic report from a real DS923+ is welcome.

## 0.4.6 — 2026-10-15

### Added
- ★ **SNMPv3**: health monitoring can use SNMPv3 with a user name, authentication (MD5, SHA, SHA-256, SHA-512) and encryption (AES or DES). Choose version 3 in the monitoring form. Passwords are at least 8 characters and stored encrypted; the clocks of the device and Netlens are synchronised automatically.
- ★ **Windows over SSH**: a Windows computer with the OpenSSH server can be monitored like a Linux host (processor, memory, swap, disks, traffic per adapter, uptime, and process checks). The form has a *System* choice (detected automatically); one read-only PowerShell command is sent as an encoded command and nothing is installed.
- ★ **Ports of a switch**: a *Ports* table on the Health tab shows the link state, traffic in and out, how full the link is and errors of every port, with the graphs of a port one click away. New limits *Port busy* and *Port errors*. A port without a cable shows as down without an alarm; a port that was switched off on purpose is left out.
- ★ **Manage a remote site from the central Netlens**: the page of a remote site has a *Managed from here* card to set up service checks and health monitors that run at the remote location. The remote Netlens must tick *Accept configuration from the central Netlens*; managed items cannot be edited there, logins are stored encrypted.
- **Home Assistant**: the summary that the integration polls now carries health and remote site numbers (netlens-ha 0.13.0 adds sensors for them, and Health, Processor, Memory, Fullest disk, Temperature and UPS battery sensors for tracked devices).

## 0.4.5 — 2026-10-15

### Added
- ★ **Running out soon**: a new dashboard card and an alert for disks that are filling up. From the growth of the last weeks Netlens works out the day a monitored disk will be full ("Backup server /mnt/datastore: full in about 13 days, around 28 October"). A disk that is steady or shrinking gets no date, one big file does not count as a trend, and a disk needs a few days of history first. A notification is sent when a disk is on course to fill within 14 days (a critical one within 3 days); it is raised once, not on every round, and not for a disk that already has a critical reading of its own.
- ★ **Limits per device**: on a device's Health tab, "Limits for this device" sets other warning and critical limits for that device alone (a NAS that runs at 90% by design, a database server that should warn earlier). Empty boxes follow the general limits. The warnings, the lines in the graphs and the dashboard tiles use them.
- ★ **The history is in the backups**: a backup now carries a trimmed copy of the measurement history (the last day in full, 14 days at 5 minutes, and all the hourly values), and a restore brings it back. Before, losing the data folder lost the graphs and the growth trend.

- ★ **Reports**: new page Monitoring → Reports. The **weekly report** summarises the last seven days in plain language (what was down and for how long, health readings past a limit, disks filling up, new devices, silent remote sites). Turn it on there and choose the day and hour, then tick "Weekly report" on the notification channels that should get it; "Send it now" tries it. The **monthly availability report** shows every device and service for a calendar month with availability, number of outages, longest outage and time down; it can be printed or downloaded as a CSV file for a spreadsheet.

### Changed
- The Health card on the dashboard stays readable with many devices: above 24 monitored devices only the devices that need a look are shown as tiles, and the healthy ones shrink to one small square each (a button shows them as tiles again).

### Fixed
- Graphs of 30 days and longer were nearly empty after an update: the history that was copied in once (and the demo's) stayed in the fine tier, which is trimmed after a week. It is folded into the long tiers now, and an installation that already ran the copy does it once more.

## 0.4.4 — 2026-10-15

### Added
- ★ **Health on the dashboard**: a new Health card shows a heat-map with one tile per monitored device, coloured by its worst level, with three bars for processor, memory and the fullest disk (each in its own level colour). Above it a sentence says how many devices need attention; below it are the readings past a limit, worst first, and when nothing is wrong the busiest device per reading. A tile opens that device on its Health section. It is on the default dashboard; if you arranged your own, add it with Customize.

## 0.4.3 — 2026-10-15

### Fixed
- **Behind Cloudflare**: the interface files now carry a `Cloudflare-CDN-Cache-Control: no-store` header, so Cloudflare no longer serves an old copy of the scripts and styles for hours after an update. If a Cloudflare cache rule overrides the origin's headers, purge the cache once after updating.

## 0.4.2 — 2026-10-15

### Changed
- ★ **A device page with sections**: the page of a device is split into Overview, Health, Network, Console and Settings behind a tab bar that stays in view, so the graphs and the health set-up are one click away instead of far down the page. A row with the headline readings (processor, memory, disk, temperature, traffic, battery), coloured by level, is shown on every section and opens the health graphs when clicked. The chosen section stays when the page refreshes itself.
- The page no longer refreshes itself while the health monitoring form is open, so what you typed is not lost. After saving, the graphs appear straight away.

## 0.4.1 — 2026-10-14

### Changed
- **Graphs in colour**: performance graphs are now coloured by what the value means. A line is green while it is within its limits, amber past the warning limit and red past the critical limit, with the warning and critical parts of the scale tinted and the newest value shown in the colour of its level. Availability is a strip that is green while up and red where it was down. Batteries and printer supplies, where low is bad, are coloured the other way round. Graphs without limits (response time, traffic) are blue.

## 0.4.0 — 2026-10-14

### Added
- ★ **Netlens 0.4: performance, health and remote sites**. This release gathers the monitoring work of 0.3.177 to 0.3.179: **performance graphs** of response time and availability for up to a year, **health monitoring** of switches, NAS boxes, printers, UPS units and servers over SNMP or SSH (processor, memory, disks, traffic, temperature, supplies, battery) with warnings that need a few readings in a row, **certificate and process checks**, alerts **grouped by cause** ("the garden switch is offline, 4 devices behind it cannot be reached"), and **remote sites**: a Netlens at another location reports to this one, which shows its devices, checks, health and history and tells you when the site stops reporting. New pages are Monitoring → Health and Monitoring → Remote sites; Settings has "Report to a central Netlens".

### Changed
- The version number is now `<major.minor>.<commits since VERSION last changed>` (`contrib/version.sh`), so this release is 0.4.0 and the number after it counts from here.

## 0.3.179 — 2026-10-14

### Added
- ★ **Remote sites**: one Netlens can now watch several locations. Install Netlens at the other location (a branch office, a second home, a customer), then on the main one open **Monitoring → Remote sites → Add a remote site** to get a token, and on the remote one enter the address and token under **Settings → Report to a central Netlens**. The remote Netlens keeps scanning and checking its own network as before and sends a report every minute; the connection always goes out from the remote site, so nothing there has to be reachable from the internet, and the token is stored hashed on the main side and encrypted on the remote side. The main Netlens shows each site with its devices, service checks and health problems, graphs of their history, and raises alerts: a device or service going down, a health problem, a new device, and **a site that stops reporting** (its devices are then shown as not watched instead of all going offline). New events for the notification channels, the dashboard "Needs attention" list and Prometheus (`netlens_remote_site_*`) include the sites.

## 0.3.178 — 2026-10-14

### Added
- ★ **Health monitoring**: Netlens can now read the health of a device over **SNMP** (switches, routers, NAS boxes, printers, UPS units, Windows with the SNMP service) or **SSH** (Linux): processor, memory, swap, disks (used and free), network traffic per interface, temperatures, uptime, printer supplies and UPS battery. Nothing is installed on the device and only read requests are sent. Set it up on a device's page (Health monitoring card: Test shows what was found, then Save); the login is stored encrypted. The readings are graphed in the device's Performance card and listed on the new **Monitoring → Health** page, which shows what is past a limit.
- **Warnings that mean something**: a reading has to stay past its limit for a few rounds in a row (so a short peak is not an alarm). Defaults: processor 90 / 98 %, memory 90 / 97 %, disk 85 / 95 % full, temperature 80 / 90 °C, supplies below 15 / 5 %, UPS battery below 50 / 25 % and a UPS running on battery. The limits can be changed on the Health page. New events Health warning, Health critical and Health normal go through the notification channels (critical breaks through quiet hours), respect maintenance windows, and appear on the dashboard under "Needs attention".
- Prometheus (`/metrics`) now carries the readings of monitored devices (`netlens_host_cpu_ratio`, `netlens_host_disk_used_ratio` ...).
- ★ **Certificate and process checks**: two new kinds of service check. *Certificate* reads what a TLS service presents (a web site, a mail server, an RDP host) and goes down when fewer than the chosen number of days are left (default 14) or the certificate has ended; the days left are graphed. *Process* asks a device that has health monitoring whether a program or service runs (SNMP: the list of running programs, Windows services included; SSH: `pgrep` or `systemctl`), for example `nginx`, `sshd` or `sqlservr`.
- ★ **Alerts grouped by cause**: when a switch or a host goes offline, the notification says "sw-garden is offline, so 4 devices behind it cannot be reached: ..." instead of listing five offline devices. This uses the network hierarchy (which device depends on which). Only the messages are grouped: every event is still recorded and Home Assistant and Prometheus see the individual devices. It can be switched off next to the quiet hours (Group alerts by cause).

## 0.3.177 — 2026-10-14

### Added
- ★ **Performance graphs**: Netlens now keeps a time series of what it measures (response time and availability of every device, response time and state of every service check) in its own small database file, `metrics.db`, next to the main one, with full detail for 7 days, 5-minute values for 90 days and hourly values for 2 years. Graphs show the lowest, average and highest value, read-outs under the pointer and ranges from 6 hours to 1 year. The Services page has a Graph button per check; a device page gets a Performance card as soon as it has measurements beyond what the Uptime card shows. The first start after the update fills the graphs from the uptime history Netlens already holds. This is the foundation for the host and probe monitoring of the 0.4 series.

## 0.3.176 — 2026-10-14

### Added
- ★ **Remote access**: a new page under Network lists the devices that have SSH, Telnet, RDP or VNC open, with the sessions on the right in tabs. SSH and Telnet use the existing web terminal. **RDP (Windows) and VNC** are drawn in the browser through an optional helper container (guacd from Apache Guacamole); the page explains how to add it, with lines to copy, and checks that it is reachable. Clipboard works both ways, the screen follows the window size, and a login can be remembered (stored encrypted). Same rules as the terminal: administrators on a direct local connection only, and only devices with that port seen open. Device pages get RDP and VNC buttons.

## 0.3.175 — 2026-10-14

### Changed
- ★ **Stored passwords are encrypted**: plugin credentials (Proxmox, ASUS, TrueNAS, Technitium, NPM, Hyper-V ...) and notification channel secrets (SMTP password, ntfy, Telegram, Discord, Pushover and webhook tokens) were stored in the database as plain text and are now encrypted with AES-256-GCM. The key is created as `secret.key` in the data folder, or taken from `NETLENS_SECRET_KEY`. Existing values are encrypted on the first start (a copy of the database is kept as `netlens.db.pre-encryption`). Backups hold the encrypted values only; Settings → Backup & restore shows the key so you can keep a copy and put it back after a restore, and the dashboard warns when stored passwords cannot be read.
- A **recovery passphrase** (Settings → Backup & restore) puts the key into every backup wrapped with that passphrase, so a restore on a new machine can unlock the passwords by entering it. The leftover plain-text copy of the old e-mail setup is removed.

## 0.3.174 — 2026-10-14

### Changed
- The address check in Investigate no longer assumes TrueNAS. It names the virtualisation product from the MAC prefix (VMware, Hyper-V, Proxmox, QEMU/KVM, VirtualBox, Docker, Incus/TrueNAS) or from a hypervisor plugin (the host it runs on), says where to look for that product, and for a physical device lists the usual causes (a fixed address plus a DHCP lease, extra addresses on one card, a device that answers for others). It also gives the Windows command next to the Linux one.

## 0.3.173 — 2026-10-14

### Changed
- The address check in Investigate explains the 10:66:6a MAC prefix in plain words (TrueNAS and Incus virtual machines and containers) and reads better for two addresses.

## 0.3.172 — 2026-10-14

### Added
- ★ **Investigate checks the address**: the Stability section of a device now also looks at its address history. A device that answers on two addresses at the same time with the same MAC (for example a fixed address plus a DHCP lease from the router, as with a container or VM that is configured twice) is flagged with the addresses involved and what to look for, and so is a device whose address keeps changing. Before, this only showed up as hundreds of "IP changed" events and was invisible in the uptime analysis.

## 0.3.171 — 2026-10-14

### Added
- ★ **Compact map layout**: the dashboard's mini-map view is now available on the Map page as *Compact layout*: small dots in columns from left to right with curved links, nothing folded, a one-line name under each dot. Pick it in the map's own layout menu, or make it the default under Settings → Map.

## 0.3.170 — 2026-10-14

### Changed
- The dashboard card button *Share with everyone* is now simply *Share*.

## 0.3.169 — 2026-10-14

### Fixed
- A custom card that was already on the dashboard did not show under *Your own cards*, so it could not be shared. Own cards are now always listed there (marked "On your dashboard"), and every own card has a share button (⇪) in Customize mode. Shared cards stay listed for the administrator, so they can be changed or unshared.

## 0.3.168 — 2026-10-14

### Added
- ★ **Share dashboard cards with everyone**: an administrator can press **Share with everyone** on a card of their own (Customize → Your own cards). The card then appears under **Shared by your administrator** in every user's card pool, where they add it like any built-in card. The administrator can change it (for everybody), stop sharing it (it goes back to their own cards) or delete it.

## 0.3.167 — 2026-10-14

### Changed
- ★ **A simpler setup guide**: the guide no longer shows the full settings pages. Each step is now a short, plain question with the recommended answer filled in: your network, device names, always-on devices, how to reach you (e-mail, phone notification, Telegram or Discord, with a test message and a choice between "only important things" and "everything"), and the safety checks. Moving on saves the step, and each step links to the full settings page for more options. The last step shows what is set up. While the guide is unfinished, Settings shows a "Back to the setup guide" button.

## 0.3.166 — 2026-10-14

### Changed
- ★ **E-mail is now a notification channel**: the separate *E-mail notifications* page is gone. Under Settings → Alert channels & quiet hours you add an **E-mail (SMTP)** channel the same way as ntfy or Telegram, with its own events, *Send test* button, status line and quiet hours, and you can have several. An existing e-mail setup is converted automatically (same server, password, recipients and events, and it carries on from where it was, so nothing is mailed twice). The old page address opens the channels page.

## 0.3.165 — 2026-10-14

### Added
- ★ **Setup guide**: a step-by-step guide through the settings that matter most on a new install: networks and schedule, better names (passive discovery, DNS), always-on devices, alerts (add a channel right there), network checks, plugins, and users and backups. Every step can be skipped and changes are saved straight away. A fresh install opens it right after the first account is made. Existing installs get a short "Finish setting up" bar on the dashboard (with "Not now"), and everybody can open it again under Settings → System → Setup guide.

## 0.3.164 — 2026-10-13

### Fixed
- The dashboard card *DNS & network checks* always said "DHCP servers: not checked", even though the rogue DHCP check is on by default. It now shows the number of DHCP servers found (and how many you do not trust), "not checked yet" until the first check has run, or "check is off" when you switched it off under Settings → Network checks. Statistics and Home Assistant read the same flag, so their "Last DHCP check" line is right too.

## 0.3.163 — 2026-10-13

### Changed
- The demo now has always-on devices: 20 of its devices (network gear, servers and cameras) are marked, so the Always-on view, the dashboard Uptime card and Statistics show the difference to the phones and tablets, and the chooser suggests a few more.

## 0.3.162 — 2026-10-13

### Added
- ★ **Always-on devices**: mark the devices that should be online all the time (router, switches, servers, NAS, cameras) with *Always-on device* on a device's Edit panel, or in bulk with **Choose always-on devices** on the Uptime page, where Netlens also suggests the ones that have been up 99% of the last 30 days. The availability of phones and tablets that come and go no longer drags your uptime down: the Uptime page has an **All devices / Always-on** switch, the dashboard Uptime card shows the always-on figure and the all-devices figure together, and Statistics, Prometheus (`netlens_core_*`) and Home Assistant (integration 0.12.0) get the always-on figures next to the existing ones.
- ★ **Unstable devices split**: the dashboard card and the attention list now count always-on devices that keep going up and down apart from the others (a phone flapping is only a note), and an always-on device that is not answering is listed as needing attention.

## 0.3.161 — 2026-10-13

### Changed
- ★ **A new Uptime page**: choose **24 hours, 7 days or 30 days** (your choice is remembered), see at a glance how many devices are online, the average availability, how many devices missed a check and the average response time, and read each device on its own row with the Uptime-Kuma style availability bar **and a response-time line** next to it, plus its 24 h, 7 day and 30 day uptime. You can filter, sort by least reliable or slowest, and show only devices with a problem.
- ★ **Point at a bar or the line to see the details**: every uptime graph (Uptime page, a device's Uptime card and the service-check history) now shows an infobox with the time of the measurement, up or down, and the response time. When one bar covers several checks (a longer period) it says how many there were, how many failed and the average and highest response time.
- ★ **The Uptime card of a device** has the same 24 hours / 7 days / 30 days choice and a response-time line with its highest and average value; its 24 h, 7 day and 30 day figures show at once. The Uptime card on the dashboard now shows 24 hours, 7 days and 30 days together.

## 0.3.160 — 2026-10-13

### Changed
- ★ **The dashboard map uses the horizontal layout**: the small map now draws the network left to right like the *Horizontal layout* on the Map page (the top device on the left, every level a column to its right), packed to fill its card.

### Fixed
- The README now explains the Portainer setup step by step, including where to switch on the `NET_RAW` and `NET_ADMIN` capabilities and the host network when you create the container by hand.

## 0.3.158 — 2026-10-13

### Added
- ★ **A starting dashboard for everyone**: an administrator arranges the dashboard (cards, order, even cards of their own) and presses **Use as default for everyone** under *Customize*. Everybody who has not arranged their own dashboard then starts with it, and a notice says so; pressing *Customize* makes it their own, and **Back to the default** returns to it. **Remove the default** goes back to the built-in cards. Viewers can see it but not change it.
- ★ **Dashboard cards for more plugins**: Docker (1.5.0: running, stopped, restarting and paused containers), Nginx Proxy Manager (1.1.0: sites, switched off, proxy hosts, redirections, streams, 404 hosts), TrueNAS (1.3.0: running and stopped apps, containers and VMs) and Hyper-V (1.1.0: running, stopped and paused machines) now offer their own card under *Customize*, next to the status card every plugin has.

## 0.3.157 — 2026-10-13

### Added
- ★ **Make your own dashboard cards**: under *Customize* press **Create a card**. Pick **a value from your data** (search any number Netlens knows, such as uptime, internet speed or unhealthy containers, show it as a big number, a gauge bar or a status light, and set the warning and problem limits that colour it), **a device** (up or down, since when, address, uptime), **a group** of devices (how many are online and which are not), **a service check**, or **notes and links** (text plus shortcuts to Grafana, Portainer, your router and so on). A live preview shows the card while you make it. Your cards are saved with your dashboard, so they follow you to every browser, and every user has their own.
- ★ **Cards from plugins**: every enabled plugin now offers a status card (working or failing, last sync, guests or sites it reported) under *Customize*, and a plugin can declare more cards in its `plugin.json` (`dashboard`, see the plugin guide); a plugin runs no code for a card. The built-in Proxmox plugin (now 1.4.0) offers a *Proxmox guests* card with running, stopped, virtual machines and containers.

## 0.3.156 — 2026-10-12

### Changed
- ★ **Your dashboard follows you**: the cards you choose and their order are now saved per user on the server instead of in the browser, so the same dashboard shows on every browser and device you sign in on. The layout you already made in this browser is moved to your account the first time you open the dashboard. Every user, viewers included, arranges their own; *Reset to default* clears yours. (In the demo, where nothing can be saved on the server, the layout stays in the browser.)

## 0.3.155 — 2026-10-12

### Added
- ★ **Internet speed on the dashboard, in Statistics, Home Assistant and Prometheus**: the dashboard has an *Internet speed* card (download, upload, ping and when it was measured; on by default for new layouts, and under *Customize → Add a card* for an existing one). Statistics has a *Speed tests* section with the internet speed over the chosen period, the lowest, average and highest values, and the latest iperf3 and browser tests. The statistics summary (`/api/stats/summary`) has a new `speed` block, which the Home Assistant integration 0.11.0 turns into *Internet download speed*, *upload speed* and *ping* sensors (plus jitter and last test time, disabled by default). `/metrics` has `netlens_speedtest_download_bits_per_second`, `_upload_bits_per_second`, `_latency_seconds`, `_jitter_seconds`, `_timestamp_seconds`, `_last_ok`, `_failures_24h` and `netlens_iperf_last_bits_per_second`, and the Grafana dashboard has two new panels. These show the latest scheduled or manual internet test, so switch on the automatic test under Network → Speed tests to keep them current.

## 0.3.154 — 2026-10-12

### Added
- ★ **Speed tests** (Network → Speed tests): three kinds of test on one page, with a history of every result.
  - **Internet speed**: delay, jitter, download and upload against Cloudflare's nearest test server (about 20 seconds, no account or extra program). Run it by hand or let Netlens test every 1, 3, 6, 12 or 24 hours (off by default); the history chart shows the trend, and a *Internet speed* card can be added to the dashboard.
  - **iperf3 server inside Netlens**: switch it on (port 5201 by default) and the page shows the exact `iperf3 -c <address>` line to run on any other computer; every test that connects is added to the results. It stays on after a restart and is off until you switch it on.
  - **iperf3 client**: pick a device or type an address and Netlens tests against an iperf3 server there, in one or both directions.
  - **Test from this device**: any browser (a phone, tablet or PC, no installation) measures download, upload and delay between itself and Netlens, and can be saved with a label such as "Wi-Fi in the kitchen". Viewers can do this too.
  The Docker image now includes iperf3. See the README.

## 0.3.152 — 2026-10-12

### Added
- ★ **Dashboard start page**: Netlens now opens on a dashboard of cards: devices online, uptime, unstable devices, services, containers and guests, sites and certificates, plugins, backup and scans, DNS and network checks, security, a *Needs attention* list, the recent events and a small map of the network (click it to open the full map). Press **Customize** to reorder the cards (drag them, or use the arrows), remove them, or add more: least reliable devices, 14-day trend, events per day, device types, groups, Wi-Fi, new devices, certificates, available updates and quick scan buttons. The layout is remembered per user in the browser. Everything refreshes every 30 seconds. Viewers see it too.

### Changed
- ★ **A tidier top bar**: the page links are grouped into **Dashboard**, **Network** (Map, Devices, Hierarchy), **Monitoring** (Uptime, Services, Statistics, Scans & events) and **Settings**, so the bar no longer overflows on a small screen such as an older iPad. The *Buy me a coffee* button shows in the bar only on wide screens (it is always in the account menu), and the light/dark switch stays in the bar on every screen size, right of the Scan button. On a narrow screen the menu lists the groups under headings.

### Fixed
- **Settings menu works again from the dashboard**: after opening a Settings page (for example from a dashboard card), the Settings menu and the page links stopped reacting. The new grouped top bar shared a name with the Settings menu.


## 0.3.149 — 2026-10-12

### Added
- ★ **Demo mode**: start the same image with `NETLENS_DEMO=on` to get a made-up network of 46 devices with a month of history (outages, flaky devices, a power cut), fictional DNS registration, plugins, reverse-proxy sites and service checks, kept moving by a small simulator. Visitors can look at every page but change nothing, and the data starts over hourly or daily (`NETLENS_DEMO_RESET`). Nothing real is scanned or sent. See `docker-compose.demo.yml` and the README.


## 0.3.147 — 2026-10-12

### Fixed
- ★ **Share links work again after a scheduled backup**: once a scheduled backup had run, the share page said "The page could not be loaded" and the statistics summary and `/metrics` failed, because the backup time was stored in a format those pages could not read. The time is now stored in the standard format and older values are read as well.


## 0.3.143 — 2026-10-12

### Changed
- ★ **New license: PolyForm Noncommercial 1.0.0**: from version 0.3.143 Netlens is free for noncommercial use (home, hobby, study, research, charity) and needs a commercial license for anything commercial. Versions 0.3.142 and earlier stay available under the MIT License. See the *License* section of the README for how to ask for a commercial license.


## 0.3.129 — 2026-10-12

### Fixed
- **"Latest published" is fresh after an update**: Settings → About → Updates could show an older latest version than the one you run (the answer was cached for a day). Netlens now looks for the newest version right after it starts, and asks again when the cached answer was made by a different version than the one running or is older than it.
- ★ **Hyper-V plugin works for a normal user (1.0.2)**: tested on a real Windows 11 host. Windows refuses `Get-VM` for an account that is not an administrator, so the plugin now reads the VMs through Hyper-V's management data (CIM), which a member of *Hyper-V Administrators* may read. The setup lines also let *Remote Management Users* open a remote shell (WinRM only admits administrators by default), give the groups by their fixed ids (so they work on Windows in any language) and print the members to check. Update it under Settings → Plugins → Browse.
- ★ **Backups include the plugins**: a backup now contains the installed plugins (their code) next to their settings, so restoring into a fresh container brings everything back as it was, with the plugins switched on as before. Older backups restore as they did; for plugins with saved settings but no files, the Plugins page lists them with an *Install again from the index* button, and installing keeps their settings (a plugin whose code differs from the saved one starts off).

### Added
- **Buy me a coffee**: a yellow coffee button at the top of every page (just the cup on narrow screens), plus links in the account menu and Settings → About, for anyone who wants to support the project. Nothing is hidden or limited without it.
- ★ **Vertical map layout**: next to the horizontal layout the map can now be arranged top to bottom, with the router at the top, one row per level and a card per device. Folding clients, *Fit* and the right-angle links work as in the horizontal layout. Pick it in the map's layout menu, or as the default under Settings → Map.
- ★ **Service check from an open port**: the Open ports table on a device page has a Check column. **Add check** creates a service check for that port in one click (a web check for ports 80, 443, 8080 and 8443, a plain port check for the rest), pre-filled with the device and its address. Once a check exists the column shows its status dot and a **Remove check** button.

### Changed
- **Settings menu tidied**: *Plugins* and *Browse plugins* now sit together, and the Plugins page has a *Browse plugins* button next to *Upload plugin*. *DNS registration*, *Ignored devices*, *Users & tokens* and *Web terminal* moved to General. The plugin guide is no longer in the menu; it is linked from the Plugins page.
- **The unused SNMP line is gone from About**: Settings → About showed "SNMP disabled" and `NETLENS_SNMP_COMMUNITY` existed from before there were plugins, but nothing ever used it. SNMP switches (MAC table and LLDP) are handled by the SNMP plugin under Settings → Plugins. An old `NETLENS_SNMP_COMMUNITY` in a compose file is simply ignored.
- **Update instructions in About, and the manufacturer database moved**: Settings → About → Updates now explains how to update (Netlens cannot update itself from the inside; you pull the newest image and recreate the container, your data stays) with the commands for compose, Portainer, Synology and docker run. The *Update now* button of the manufacturer (vendor) database was just above the Updates section and looked like a Netlens update button; it now has its own card under Settings → Scan performance.
- ★ **Simpler install and update**: `docker-compose.yml` now pulls the published image instead of compiling the source, keeps its data in a Docker volume and no longer needs `DOCKERDIR` or a `.env` file; `docker-compose.image.yml` is gone (use `docker-compose.simple.yml` or paste the service into your own compose file or Portainer stack, see the README). Update with `docker compose pull && docker compose up -d`; pin a version with `NETLENS_IMAGE_TAG`; keep a host folder with `NETLENS_DATA`. If you used the old `DOCKERDIR` files, set `NETLENS_DATA=<DOCKERDIR>/appdata/netlens` to keep your data. Developers build from source with the new `docker-compose.build.yml` override.

## 0.3.121 — 2026-10-11

### Added
- ★ **Failed-login alert**: when an address enters five wrong passwords or tokens within a minute, or a user name collects 20 wrong passwords within 15 minutes, Netlens logs a *Failed logins* event (with the address and the last user name tried) once per burst. It is on for new notification channels; for an existing channel tick **Failed logins** in its event list.

## 0.3.120 — 2026-10-11

### Changed
- ★ **Safer when Netlens is reachable from the internet**: found by a security review of the public address. (1) Behind a reverse proxy every visitor looked like the proxy, so the login throttle was shared: a stranger's wrong guesses blocked you too. Set `NETLENS_TRUSTED_PROXIES` to the proxy's address and the throttle (5 wrong attempts a minute) counts each real visitor; the limit per user name is now 20 in 15 minutes so a stranger typing your name cannot lock you out. (2) The API documentation pages (`/docs`, `/redoc`, `/openapi.json`) are off unless `NETLENS_API_DOCS=on`. (3) The version number is only shown to logged-in visitors. (4) Over HTTPS Netlens now sends `Strict-Transport-Security`.

## 0.3.119 — 2026-10-11

### Added
- ★ **Newer-image check for Docker containers**: switch on *Check for newer images* in the Docker plugin (the socket proxy needs `IMAGES: 1`) and Netlens asks the registry of each image (Docker Hub, ghcr.io, your own) every few hours which image the tag points to now. Containers that run an older one are marked *newer image available* on the host's page and under *Needs attention* in Statistics, and you get an *An update becomes available* event (the first result after switching it on is not reported). Only image names are sent; images pulled by digest, built locally or from a registry that needs a login are skipped. Off by default.
- ★ **Reverse proxy sites and certificates in the summary and Prometheus**: `GET /api/stats/summary` has a `sites` block (sites, not tied to a device, down, certificates, expiring, expired, days to the next expiry) and `/metrics` has `netlens_sites`, `netlens_sites_unmatched`, `netlens_sites_down`, `netlens_certificate_days_left`, `netlens_certificate_expires_timestamp_seconds` and `netlens_containers_image_updates`. The Grafana dashboard has panels for certificates and sites, and `contrib/prometheus` has alert rule examples.
- The summary's `guests` block has `image_updates` (containers with a newer image).

## 0.3.118 — 2026-10-11

### Added
- ★ **Containers in the hierarchy**: the Network hierarchy page now lists the containers and apps that plugins report (for example from Docker) below the host they run on, with their state and an *unhealthy* mark. A container that is a device of its own (macvlan) already appears as one. The "N below" counts include them, the name leads to the host's page, and **Show containers** above the tree switches them off (remembered per browser). The API has `GET /api/hierarchy?guests=true`.

## 0.3.117 — 2026-10-11

### Changed
- **A calmer Browse plugins page**: every plugin is one short line (name, type, review badge, version) with its first sentence and the Install button; the full description, what it works with, who reviewed it, what's new and the not-reviewed warning are under **Details**, and the explanation of the badges is a collapsed note at the top.

## 0.3.116 — 2026-10-11

### Added
- ★ **Reverse proxy plugins, with Nginx Proxy Manager as the first**: a new kind of plugin (`proxy`) reports the sites a reverse proxy publishes. The **Nginx Proxy Manager** plugin (needs Netlens 0.3.116 or newer; install it from Settings → Integrations → Browse plugins) reads the proxy hosts, redirections, streams and 404 hosts with their certificates through a view-only user. Netlens ties every site to the device or Docker container behind it, using the upstream address and port (a container that publishes that port, a container with that name on the proxy's Docker network, a macvlan container's own address, or a device with that address or name): the device page gets a *Published through the proxy* card, the proxy's page lists *Sites served*, and sites Netlens cannot place are flagged *not found*. The plugin also warns about an account that sees only its own items or can change things.
- ★ **Certificate expiry events**: a certificate that a site uses gives a *certificate expiring* event 14 days before it ends (you can change the number of days), again at 7, 3 and 1 days and when it has expired. It goes to your notification channels like other events.
- **A check for every site**: the plugin can keep one HTTPS (or HTTP) check per enabled site under Services. The check asks the proxy for the site's domain (it does not depend on DNS), counts any answer below 500 as up and reports a server error such as 502 as *service down*. Checks come and go with the proxy's list; you can still change their interval or turn one off. A service check now understands `alive` (any answer below 500) as its expected result.
- **DNS names for the sites**: *Give the sites of a reverse proxy a name* in Settings → DNS registration makes a CNAME to the proxy's host for every domain that falls inside one of your zones. It is off by default, goes through the same preview and approval as other DNS changes, and never touches a name that already exists.

## 0.3.115 — 2026-10-11

### Added
- **Setup help in a plugin's settings**: a plugin can show a collapsed box with the text and the code to copy that it needs set up elsewhere. The Docker plugin (1.3.0, needs Netlens 0.3.115 or newer) uses it to show the docker-compose lines for the read-only socket proxy that every Docker host needs.

## 0.3.114 — 2026-10-11

### Added
- ★ **Maintenance windows** (Settings → Notifications → Maintenance windows): tell Netlens when devices are expected to be unreachable, for example a mesh node that reboots on Monday, Wednesday and in the weekend at 3 a.m. A window covers everything, groups or chosen devices (and optionally the devices behind them) and runs weekly on the days you choose (also past midnight) or once; it follows your time zone, and the times can be changed at any time. While a device is covered, its offline, online and service down/up events are still recorded but marked *maintenance* and are not sent to e-mail or notification channels; if the device is still offline when the window ends, the normal offline message follows then. Devices show an *In maintenance* badge on their page and the map, and every device page has a **Maintenance…** menu to start a window of 30 minutes to 24 hours right now. The events list and the API show which window held an event back (`maintenance`).

## 0.3.113 — 2026-10-11

### Fixed
- **Containers on the map in the horizontal layout**: the map failed to draw (an error about a missing address) and showed no links; containers have no address and are labelled by name now. When containers are shown, the map also fits the whole picture on the screen once.

## 0.3.112 — 2026-10-11

### Changed
- **Scan schedule and web terminal are separate settings pages**: *Scan schedule* (General) and *Web terminal* (System), each saving and resetting only its own part.

## 0.3.109 — 2026-10-11

### Added
- ★ **One way to enter servers in every plugin**: Technitium, Docker, TrueNAS, Proxmox and SNMP now have a list with one line per server (its address and its own key or token), a **Test** button on every line that tests just that server, a **+ Add server** button for another line and a **−** button to remove one, and **Test all connections** at the bottom tests every line and shows each answer on its own line. TrueNAS and Proxmox can now read several systems (VMs numbered the same on two clusters are kept apart). Existing settings are carried over automatically; nothing to re-enter. Plugin versions: Technitium 1.2.0, Docker 1.2.0, TrueNAS 1.2.0, Proxmox 1.3.0, SNMP 1.1.0 (these need Netlens 0.3.109 or newer).
- ★ **Containers on the map**: Settings → Map has *Show containers and apps under their host* (off by default), and the map's own menu has *Show / Hide containers* for one browser. Running containers and apps that are not a device themselves are drawn as small dashed dots under the host they run on (unhealthy ones outlined in red); click one for its status, image and a link to the host. Virtual machines are devices and stay on the map as before.

## 0.3.0 — 2026-10-11

### Added
- ★ **Netlens 0.3: Docker, and one view of everything that runs on your hosts.** The new Docker plugin shows your Docker hosts with their containers (state, health, restarts, image and its age, compose project, published ports; macvlan and ipvlan containers are matched to the devices your scans found), Proxmox, TrueNAS and Docker now report the same guest details, and Statistics, the events, Prometheus and Home Assistant follow. Containers can get DNS names, the app is readable on a phone, and this window and the changelog in Settings → About tell you what changed after every update. The details are in the releases below (0.2.100 to 0.2.106).

## 0.2.106 — 2026-10-11

### Added
- ★ **Proxmox, TrueNAS and Docker report the same things now**: every guest can carry resources (CPU, memory, disk), system, tags, start time, start at boot, and an app's version with *update available*; Docker also reports how old a container's image is (with `IMAGES=1` on the socket proxy; images older than a year are flagged), and TrueNAS apps report the ports they publish, so the host's *Open ports* table names the app behind a port. Proxmox plugin 1.2.0, TrueNAS plugin 1.1.0, Docker plugin 1.1.0. New events for every guest that is not a container: `guest_stopped`, `guest_started` and `guest_update_available` (off by default in notification channels). Statistics has one section, **Virtual machines, containers & apps**, with counts per kind, updates available, old images and a *Needs attention* list; the summary API has `guests`, Prometheus has `netlens_guests{kind,state}`, `netlens_guests_update_available` and `netlens_containers_old_images`, and Home Assistant (0.9.0) has *Guests running* and *Guest updates available*.
- **DNS names for containers that share their host's address** (Settings → DNS registration, off by default): a running Docker container on a bridge or host network that publishes a port gets a CNAME to its host (`web.home.example.com` pointing to the host), following the host if its name changes. Never over an existing name, never for a host Netlens does not register itself. The Technitium plugin handles CNAME records (1.1.0).

## 0.2.105 — 2026-10-11

### Added
- ★ **Container health everywhere**: a container whose health check starts failing, that keeps restarting, or that crashes raises an event (`container_unhealthy`, `container_restarting`, `container_stopped`) that your notification channels can send, once per change. Statistics has a **Containers** section (running, stopped, restarting, unhealthy, published on all interfaces, and the containers with a problem), the summary API carries `containers` (additive), Prometheus has `netlens_containers{state}`, `netlens_containers_unhealthy`, `netlens_containers_exposed` and `netlens_container_hosts` (a Grafana panel and an alert example are included), and the Home Assistant integration (0.9.0) has *Containers running*, *Unhealthy containers* and *Restarting containers* sensors. Unhealthy or restarting containers count as a problem.
- **Container names for devices**: a macvlan / ipvlan container that Netlens matched to a device gives that device its container name (as a name, and as its host name when it had none), so it is shown and registered in DNS under that name instead of its address.

## 0.2.103 — 2026-10-10

### Added
- ★ **Docker plugin** (`plugins/docker`): shows your Docker hosts with their containers (state, health, restarts, image, compose project, published ports). Containers on a macvlan / ipvlan network are matched to the device their scans found, bridge containers are listed under their host, and the host's *Open ports* table names the container behind each port. Read-only, through a read-only socket proxy (the README has the recipe; the Docker API itself gives full control of a host). Plugins can now report extra details about a guest (schema version 17).

## 0.2.102 — 2026-10-10

### Changed
- ★ **Easier to read on a phone**: nothing is wider than the screen any more (the uptime, scans and device pages used to scroll sideways), the device list is a list of two-line rows with a *Sort* menu instead of a ten-column table, the filters of the Devices and Map pages fold behind a *Filters* button, and spacing and sizes are tighter. Screens wider than 700 px (computers, iPad) look exactly as before.
- **The version in the account menu is a link** to Settings → About (and its changelog).

## 0.2.100 — 2026-10-10

### Added
- ★ **What's new after an update, and a changelog in the app**: after the container is updated, a window lists the notable changes since the version you last saw (once per browser, never on a first visit), and Settings → About → Changelog keeps every release readable, with a switch for notable changes only.

### Changed
- **Technitium plugin 1.0.1** (verified on real Technitium 15.5.1 servers, primary and secondary): a PTR delete that finds nothing left counts as done, because Technitium removes the PTR together with its A record.

## 0.2.96 — 2026-10-10 and earlier 0.2 builds

### Added
- ★ **Second look before marking a device offline** (Settings → Scan performance, on by default): a previously online device that the sweep did not see is asked for once more on its own (`nmap -sn`, 4 retries) before it is marked offline. A switch whose management processor answers ARP late was missed by the big sweep in most scans while it answered 8 of 8 when asked alone; such devices no longer flap. The live test of the Stability card also runs a real quick scan of the single device.
- ★ **Flapping investigation**: the Uptime card on the device page has a collapsible **Stability** section (administrators; the page stops refreshing while it is open). *Investigate* analyses the scan history (gaps, whether the devices behind it stayed up, whether the whole network missed the same scans, periodicity, time of day, slow answers before a gap) and lists findings; *Run live test* asks the device 8 times by ARP, ping and TCP.

### Added
- ★ **DNS registration** with a new plugin kind `dns` and a **Technitium DNS** plugin: Netlens registers the devices it knows (A and reverse records) and follows address changes, after a preview and your approval (or automatically after every scan). It only changes records it created (comment marker plus its own memory), never records made by anything else such as Windows machines that register themselves, waits a grace period before registering, registers only known devices, names nameless devices (`tv-samsung-a1b2`) with a DNS name you can override, and supports a primary and secondary server as well as a Technitium cluster. Per-device *Automatic / Always / Never*, zones per network, DNS events for the notification channels. Schema version 16. Tested against a simulated Technitium server only.
- ★ **SNMP switches plugin** (`plugins/snmp`, in the plugin index as *Community*): reads managed switches over SNMP v1 / v2c (MAC address table, LLDP) and shows **Connected to: <switch> · port <name>** on the device page, and puts the switches and the devices behind them in the hierarchy. A topology plugin can now report a client's `port` (new contract field); Netlens stores where each client is connected (schema version 15) for every topology plugin, so the ASUS, Omada and UniFi plugins also fill *Connected to* with their node. Tested against simulated switches only.

### Changed
- ★ **Top bar**: one slim row (52 px; it was two rows on a desktop and up to five on a phone). Quick scan, Deep scan and Scan settings are in a **Scan** menu; the moon / sun switch stays in the bar; the version, update notice (with a dot on the menu button) and Log out are in the account menu. Below 1040 px the pages and the account menu move into one menu behind a burger button, and on a phone the bar slides away while scrolling down and returns on scrolling up. The Statistics section bar and the Settings side menu follow the bar's real height, the Settings page list folds into one button naming the current page on a phone, and the map legend no longer widens the page on a phone.
- ★ **Statistics page**: a sticky row of buttons jumps to every group and highlights the one in view, the page keeps your scroll position when it refreshes, and there are new groups: *How well Netlens knows its devices* (unknown type, private address, no manufacturer / name / OS, set by hand, gentle, passive listening) and cards for devices by group, backups, DHCP servers, database schema and the manufacturer registry. The summary API (`/api/stats/summary`, still `api: 1`, additive) carries `devices.flapping`, `identification`, `backup`, `netchecks` and `passive`, a failed backup counts as a problem, and Prometheus has new metrics (`netlens_devices_flapping`, `_devices_by_type`, `_devices_by_group`, `_identification_devices`, `_backup_*`, `_dhcp_servers`, `_passive_*`, `_scans_failed_24h`, `_database_size_bytes`, `_vendor_registry_entries`, `_database_rows`) with matching panels in the Grafana dashboard and alert examples.
- **Device page layout**: uptime and service checks come first in the right column, the Edit card is collapsed by default (and compact when open) and now contains *Network position*, and the console is the last card of the left column.

### Added
- ★ **Web terminal: safer and easier to reach**: it now works only on a direct connection from the local network; requests through a reverse proxy / HTTPS address are refused unless `NETLENS_TERMINAL_REMOTE` is `lan` or `any` (environment only, so nobody connecting from outside can open it up), and the terminal switch in Settings can only be changed from the local network. The console moved to the left column under the details (with a *Wide view* button), the device page has an **SSH** (and Telnet) button at the top that jumps to it and focuses the username, Enter connects, and the page's automatic refresh no longer wipes the connection form.
- ★ **Gentle scanning** (device page): a device marked gentle is only checked for open ports; scans never connect to them to identify the service, and skip scripts, OS detection and traceroute for it. Stops devices such as Samsung TVs from asking "a smart device wants to connect" after every deep scan. Schema version 14. Samsung devices with ports 8001 and 8002 open are now recognised as TVs.
- ★ **Installable app (PWA)**: over HTTPS (or on localhost) the browser offers to install Netlens as an app with its own icon and window, and it opens faster. A small service worker caches only the public interface files, network first, so an update shows at once; the API, share links and metrics are never cached or intercepted, so no data is stored on the device and everything still needs a login. Works behind a reverse proxy under a sub-path too.
- **Clear plugin on/off**: a plugin's page starts with a green *ON* or orange *OFF* banner with a *Turn on / Turn off* button (an installed plugin does nothing until it is on), and the plugin list tags every plugin *on* or *off*.
- ★ **Identification, second batch**: the device page has a **Why this type?** card listing every clue with its weight; **identification scripts** (opt-in under Scan performance) add nmap's `http-title`, `ssl-cert`, `nbstat`, `smb-os-discovery`, `upnp-info` and `banner` to deep scans (exact Windows version and computer name, certificate owner, page title, UPnP model); topology plugins may report a client's `vendor`, `os`, `model` and `device_type` (the ASUS plugin now passes the DHCP vendor class and printer flag); **passive listening** reads DHCP requests (name, vendor class, option 55 fingerprint), mDNS and UPnP announcements through a kernel-filtered raw socket (needs `NET_RAW`; switch under Scan performance) and names and types devices that use a private Wi-Fi address; and manual types teach Netlens: two or more devices of a manufacturer set to the same type make that the guess for its other devices.
- ★ **Better device identification**: the vendor now comes from the IEEE registry when nmap's older table does not know it (a copy ships with Netlens, refreshed monthly, with an *Update now* button under Settings → About), virtual-machine and container prefixes (Proxmox, Incus, LXD, Docker, QEMU, VMware...) are recognised, and private (randomized) Wi-Fi addresses are labelled *Private address* instead of *Unknown*. The type is decided by weighing all the evidence (names, mDNS/UPnP hints, nmap's device class and OS name, manufacturer, ports, OS family) instead of the first matching rule, nmap's device class is kept between scans, and there are five new types: tablet, TV / media, speaker, game console, appliance. Known devices are re-classified at startup. Schema version 13.
- **Diagnostics for every plugin**: the built-in Proxmox and ASUS plugins (1.1.0), UniFi (1.0.1) and TrueNAS (1.0.1) now have the **Run diagnostic** button too, the plugin guide (`PLUGINS.md`) tells authors to include `diagnose(config)` (with a copy-paste helper), the plugin template and the downloadable example plugin contain one, and `check_plugin.py` notes a plugin that has none.
- **Plugin diagnostics**: a plugin can offer `diagnose(config)` (`"diagnose": true` in `plugin.json`). Its settings page then has a **Run diagnostic** button that runs it in the isolated process with the form's values, removes the plugin's own settings and every MAC address from the report, and shows it to copy or download, so testers who cannot run scripts can send the plugin's author a report of what their device answered. The Omada plugin (1.0.2) is the first; `check_plugin.py` runs it too.
- ★ **TrueNAS plugin** (`plugins/truenas`, in the plugin index as *Community*): shows a TrueNAS Community Edition (25.04 or newer) as a host with its containers, VMs and apps as guests, over the JSON-RPC WebSocket API with a read-only API key (always over TLS: TrueNAS revokes keys used over plain http). The device page labels app and VM guests.
- ★ **Network checks** (Settings → Network checks): a periodic DHCP discover lists every DHCP server on the network and raises **Rogue DHCP?** for a new, untrusted one; **Gateway changed** when the MAC address behind the default gateway changes. Both break through quiet hours; schema version 11.
- ★ **Groups** (rooms, floors, owners): Settings → Groups, a group per device (device page, Devices page filter, column and bulk *Set group*), *Colour by group* and a group filter on the map, `group` in the summary API and as the suggested area in Home Assistant; schema version 12.
- **HTTPS guidance** in the README: reverse proxy recipes for Synology, Caddy, nginx, Nginx Proxy Manager and Traefik, with the WebSocket and `Host` details the terminal needs.

### Changed
- **Simpler install**: `docker-compose.simple.yml` runs the pre-built image with a Docker volume, needing no `.env` file, no `DOCKERDIR` folder (and no `chown`) and no token; the README has short recipes for Docker, Portainer (for example on DietPi) and Synology Container Manager. The earlier files stay as the *advanced* routes (host folder, build from source).
- **`NETLENS_TOKEN` is optional.** A new install shows a **first-start wizard** (administrator account, networks to scan, first scan); installs that already set the token keep working unchanged with no wizard, and the Users page suggests moving to a user account. `python -m app.cli reset-password | create-admin | list-users` recovers a forgotten password from inside the container. Prometheus and Home Assistant should use an API token from Settings → Users & tokens.

### Added
- ★ **Omada and UniFi plugins** (in `plugins/`, listed in the plugin index as *Community*): **TP-Link Omada** (controller 5.1 or newer) and **Ubiquiti UniFi** (UniFi OS consoles and classic controllers) read which switch or access point every client and device is connected to, with Wi-Fi signal, band and link rate. Read-only, one login per sync. They were written from the public APIs and tested against simulated controllers only, so they are marked *not yet tested on hardware*; each has a tester checklist and a `diagnose.py` that writes an anonymised description of what the controller answers. `plugins/build_zip.py` builds the release zip.
- **Logo and favicon**: a Netlens mark in the top bar, the browser tab, the Apple touch icon, the README and the Home Assistant integration.
- **Domain suffix and map labels**: Settings → Map takes a domain suffix to hide (`blueiris.home.example.com` is shown as `blueiris` everywhere; the full name stays in the database, in tooltips and on the device page), and the map toolbar chooses what is written under each device: name and IP, IP only, or name only (the IP when a device has no name).
- **Scheduled backups**: Settings → Backup & restore makes a consistent copy of the database every 6 hours to every week, keeps the newest 1-60 in `<data>/backups` (private files), lists them with download, restore and delete, and raises a *backup failed* event (also sent to the notification channels) when one fails.
- **Port baselines**: accept a device's current open ports as normal (device page, or *Set baselines* on the Devices page). A port outside the baseline then logs `port_unexpected`, a baseline port that disappears logs `port_missing`, and a port that closes on any device logs `port_closed` (deep scans). The Devices page can filter on changed ports. Schema version 8.
- **Wake-on-LAN, ping and traceroute** buttons on the device page (`POST /api/devices/{id}/wake|ping|trace`); a wake logs a `wake_sent` event.
- **Multiple users**: Settings → Users & tokens adds users with the role *administrator* or *viewer* (read-only: the map, devices, statistics and services, no settings, secrets, exports, backups or terminal). Passwords are stored as scrypt hashes, logins are server-side sessions that end at logout, password change, disable or delete, and login attempts are rate-limited per address and per user name. **API tokens** per user (shown once) work as Bearer tokens with the user's role, so Home Assistant or Prometheus can use a read-only viewer token. `NETLENS_TOKEN` keeps working as a built-in administrator. Schema version 9.
- **Share links**: Settings → Share links makes a secret read-only address that shows the map and device list, or only a status page, without a login. IP and MAC addresses are hidden unless chosen, links can expire and are revoked by deleting them. Schema version 10.
- **Uptime history** (Uptime Kuma style): heartbeat bar per device, 24 h / 7 d / 30 d uptime, response times, an Uptime overview page, and an uptime card on every device page. Kept for 90 days.
- **E-mail notifications** for new and offline devices (one digest per scan), SMTP settings and a test button in Settings, and a per-device switch for offline mails.
- **Proxmox connector**: read-only sync of VMs and containers, matching to devices by MAC/IP, exact `host-of` links on the map, and Proxmox details on the device pages. API token or password login.
- **Plugin index**: *Settings → Browse plugins* lists community plugins from `plugin-index/index.json` in this repository, with review levels (Verified / Reviewed / Community), install with a pinned SHA-256, update notices, rollback to the previous version and a custom or switched-off index. The repository holds the submission process (`plugin-index/README.md`), a plugin template, a local checker (`tools/check_plugin.py`) and CI that verifies every download, scans the code, keeps published versions immutable and limits review records to trusted reviewers (`REVIEWERS`, `CODEOWNERS`). The built-in Proxmox and ASUS plugins and an `example-router` plugin are the first entries.
- **Netlens update notice**: a badge and an Updates card when a newer image has been published (checked once a day, can be switched off); `GET /api/update`; `update` in the statistics summary and `netlens_update_available` in the metrics.
- **Known / unknown devices** (existing devices are all known after the upgrade; new ones start unknown), an *Unknown only* filter, *Trust all unknown*, an **IP reused** event; schema version 7.
- **Better identification**: UPnP descriptions and mDNS service types and friendly names as discovery hints (kept per device), names from the router, and word rules on device names; an SSDP product token is no longer used as a hostname.
- **Wi-Fi details**: signal, node, band and link rate per client from topology plugins (new optional client fields `rssi`, `tx_mbps`, `rx_mbps`), a Wi-Fi card with history and roaming events on the device page, a Wi-Fi group in the statistics.
- **Service checks** (HTTP, TCP, DNS) with history, events and a Services page.
- **Notification channels** (ntfy, Telegram, Discord, Pushover, webhook) with per-channel events, a test button and **quiet hours**; e-mail also reports service changes.
- **Prometheus `/metrics`** and a Grafana dashboard under `contrib/`.
- **Statistics page** with groups for history, composition, availability, ports and services (counts only), network structure, scans, events and system, with 24 h / 7 d / 30 d / 90 d periods; `GET /api/stats`, a small versioned `GET /api/stats/summary` for integrations, and `since_id` on `GET /api/events`. A daily snapshot table (schema version 6) keeps the long-term history.
- **Plugins**: the Proxmox and ASUS connectors are now plugins of two kinds (`hypervisor`, `topology`) that only fetch data in a fixed, validated format; Netlens does the matching and linking. Each plugin can be turned on or off, has a settings page generated from its `plugin.json`, runs in its own isolated process with a time limit, and a failing or invalid plugin keeps its last good links without disturbing the others. **Upload your own plugins** (zip) under Settings → Plugins; the plugin guide (`app/plugins/PLUGINS.md`, also in the app) documents the package and the exact output, and an example plugin can be downloaded. API: `/api/plugins` (replaces `/api/proxmox` and `/api/asus`). Database schema version 5 migrates the old settings, guests and links automatically; the hierarchy source `proxmox` is now `hypervisor`, and the device page's Proxmox box is *Virtualization*.
- **Settings pages**: every entry of the Settings menu is its own page with its own address, grouped under General / Notifications / Integrations / Data / System (the long single page and its scroll-spy are gone; the old `#/settings/proxmox` and `#/settings/asus` addresses still work).
- **ASUS router / AiMesh connector** (Settings → ASUS router): reads which device is connected to which mesh node and adds `uplink` links, so the hierarchy and the map show the real network position of every wired and Wi-Fi client (and the mesh nodes below the main router). Read-only, over the router's HTTPS web interface: one login, two reads and a logout per sync, never SSH, so no sessions stay open on the router. A refused login pauses automatic syncing so the router does not lock the account.
- **Horizontal map layout** (Omada style): left-to-right columns, a card per device with its name and address, right-angle parent links, and busy branches folded into `▸ N more` (double-click or the details panel to open them, plus Collapse clients / Expand all / Fit). **Settings → Map** chooses the layout the map opens with (`GET/PUT /api/map-settings`); a layout picked in the map itself is remembered per browser and wins.
- **Backup and restore** of the whole database from Settings.
- **Live scan progress** (current nmap step, percentage, hosts found) with elapsed time and the typical (median) duration of recent scans of the same type, shown in a strip under the header while a scan runs.
- **Scan performance settings** (Settings → Scan performance): nmap timing, number of top ports or a custom port list for quick and deep scans, version detection (full/light/off), OS detection, traceroute, reverse DNS and a per-host timeout, with Default/Fast/Fastest presets, the resulting command lines and the duration of the last scans. A **Scan settings** button next to the scan buttons opens it.
- **Dark / light mode** switch at the right of the top bar (remembered per browser, follows the system until you choose); the map canvas follows the theme. Dark mode was tuned for legibility and is verified by measured contrast: links use one themed blue, every text meets 4.5:1, map device colours and link colours meet 3:1 against the canvas, map labels have a halo, offline devices have a dashed outline, and the map legend shows the real colour and line style of each link type.
- **Delete a device** from its page, optionally ignoring it in future scans; **Settings → Ignored devices** lists them and lets you undo. Database schema version 4.
- **Full scan of a single host** (all TCP ports, versions, OS, traceroute) from the device page, with progress, cancel and a `full <ip>` entry in the scan history.
- **Network hierarchy**: every device gets a parent (manual choice, Proxmox host, traceroute, default gateway), shown on a new **Hierarchy** page, as a *Hierarchy links* view and *Tree layout* on the map (Proxmox guests now hang under their host), and editable per device under **Network position**. Loops are impossible. API: `GET /api/hierarchy`, `parent_mode`/`parent_device_id` on devices. Database schema version 3 (migrates automatically).
- **Host timeouts** for scans (default 120 s for quick and 900 s for deep scans, editable under Scan performance): nmap gives up on a host that takes too long, so one slow device can no longer hold a scan up for an hour. A timed-out host stays online, keeps its known ports, and logs a "Host timeout" event.
- **Cancel scan** button in the scan strip (and `POST /api/scans/cancel`): kills nmap, marks the scan `cancelled`, saves nothing.
- **Settings menu**: a sticky index on the left of the Settings page links to every section and follows your scrolling; sections can be deep-linked (`#/settings/proxmox`).
- **Settings in the browser** for scan ranges, quick/deep scan interval and the web terminal switch (no restart needed).
- Friendly scan error messages (missing capabilities, nmap missing, timeout, no ranges).
- Version shown in the UI and API; the version rises with every build. LICENSE (MIT).
- CI runs the test suite before the Docker image is published.
- Static test that every browser module only imports helpers that exist and are imported.

### Changed
- Scan options: the single host timeout became separate quick and deep timeouts (settings saved by earlier builds still load).
- Static files are served with `Cache-Control: no-cache` so an update is picked up immediately.
- The web terminal is switched on and off at runtime instead of at startup.
- Database schema version 2 (migrates automatically; existing data is kept).

### Fixed
- Settings menu and deep links: a section scrolled to the top is no longer hidden behind the sticky top bar (also on narrow screens, where the bar wraps).
- Dragging a node on the map now opens its details panel.
- Device page: duplicated content, repeated "Failed to load device" toasts and a false "Save failed" message.
- Map: error on open/refresh, filters that never worked, and the empty details panel after clicking a device.
- nmap capability mismatch that stopped scans from starting in the container.

## 0.1.0 — first builds

### Added
- First release: scanning, device inventory, classification, network map, web terminal, Docker image.

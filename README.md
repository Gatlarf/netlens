<p align="center"><img src="app/static/img/logo.png" alt="Netlens" width="360"></p>

# Netlens

Self-hosted LAN scanner and network map. Runs as a single Docker container.

<p align="center"><a href="https://buymeacoffee.com/codeshrimp"><img src="https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20coffee&emoji=%E2%98%95&slug=codeshrimp&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff" alt="Buy me a coffee" height="44"></a></p>

## Contents

- [Overview](#overview)
- [Features](#features)
- [Install](#install)
  - [Docker Compose (any Linux device with Docker)](#docker-compose-any-linux-device-with-docker)
  - [Docker without Compose](#docker-without-compose)
  - [Where do `NET_RAW` and `NET_ADMIN` go?](#where-do-net_raw-and-net_admin-go)
  - [Portainer (for example on DietPi or any other device)](#portainer-for-example-on-dietpi-or-any-other-device)
  - [Synology NAS (DSM 7.2 or newer, Container Manager)](#synology-nas-dsm-72-or-newer-container-manager)
  - [Synology: scans fail on an ext4 volume (aufs)](#synology-scans-fail-on-an-ext4-volume-aufs)
  - [First start](#first-start)
  - [HTTPS](#https)
  - [Advanced: a host folder, building from source, an existing compose stack](#advanced-a-host-folder-building-from-source-an-existing-compose-stack)
  - [Operating it](#operating-it)
- [Updating to a new version](#updating-to-a-new-version)
  - [Rolling back](#rolling-back)
- [Configuration](#configuration)
  - [Choosing what to scan](#choosing-what-to-scan)
- [Settings in the web interface](#settings-in-the-web-interface)
  - [Making scans faster](#making-scans-faster)
  - [Cancelling a scan](#cancelling-a-scan)
  - [Version](#version)
  - [Uptime history](#uptime-history)
  - [Quick checks between scans](#quick-checks-between-scans)
  - [Importance: critical, normal or low](#importance-critical-normal-or-low)
  - [Reliability and monitoring coverage](#reliability-and-monitoring-coverage)
  - [Storage systems](#storage-systems)
  - [Arranging the pages](#arranging-the-pages)
  - [E-mail notifications](#e-mail-notifications)
  - [Known and unknown devices](#known-and-unknown-devices)
  - [Device identification](#device-identification)
  - [Installing Netlens as an app](#installing-netlens-as-an-app)
  - [Wi-Fi details](#wi-fi-details)
  - [Service checks](#service-checks)
  - [Performance graphs and health monitoring](#performance-graphs-and-health-monitoring)
  - [Remote sites](#remote-sites)
  - [Maintenance windows](#maintenance-windows)
  - [Notification channels and quiet hours](#notification-channels-and-quiet-hours)
  - [Prometheus and Grafana](#prometheus-and-grafana)
  - [Statistics](#statistics)
  - [Scheduled backups](#scheduled-backups)
  - [Port baselines](#port-baselines)
  - [Wake-on-LAN, ping and traceroute](#wake-on-lan-ping-and-traceroute)
  - [Users and API tokens](#users-and-api-tokens)
  - [Share links](#share-links)
  - [Insights](#insights)
  - [Language model providers](#language-model-providers)
  - [AI report](#ai-report)
  - [AI assistant](#ai-assistant)
  - [MCP server](#mcp-server)
  - [Free language models on OpenRouter](#free-language-models-on-openrouter)
  - [Network checks](#network-checks)
  - [Groups](#groups)
  - [Update notice](#update-notice)
  - [Vulnerabilities and the version check](#vulnerabilities-and-the-version-check)
  - [Plugins](#plugins)
  - [Network hierarchy](#network-hierarchy)
  - [Interface settings](#interface-settings)
  - [Dark mode](#dark-mode-and-the-hud-look)
  - [Deleting a device and ignoring devices](#deleting-a-device-and-ignoring-devices)
  - [Full scan of a single host](#full-scan-of-a-single-host)
  - [Backup and restore](#backup-and-restore)
  - [Scan progress](#scan-progress)
- [How it works](#how-it-works)
  - [Quick scans](#quick-scans)
  - [Deep scans](#deep-scans)
  - [Name resolution](#name-resolution)
  - [MAC vendor](#mac-vendor)
  - [Device classification](#device-classification)
  - [Events](#events)
  - [Offline marking](#offline-marking)
- [Map and relations](#map-and-relations)
  - [Edge kinds](#edge-kinds)
  - [Map features](#map-features)
- [Web terminal](#web-terminal)
- [Remote access](#remote-access)
- [Speed tests](#speed-tests)
- [Demo mode](#demo-mode)
- [Security notes](#security-notes)
- [Not implemented / limitations](#not-implemented--limitations)
- [Development](#development)
  - [Project layout](#project-layout)
- [Troubleshooting](#troubleshooting)
- [License](#license)
- [Support](#support)
- [Third-party](#third-party)

## Overview

> [!WARNING]
> **Netlens is in active development and is not ready for production use.** Features, configuration and the data format may change without notice, there are known bugs, and it has had limited testing on real networks. It includes a web terminal that can reach your devices, so only run it on a trusted private network, and never expose it to the internet.

Netlens is a self-hosted LAN scanner and network map for home labs and small networks. It periodically scans your private network ranges with nmap, discovers devices, works out what they are (router, server, printer, VM, ...), tracks when they appear, disappear or change, and draws the result as an interactive map. From any discovered device you can open an SSH or Telnet session straight in the browser.

Beyond discovery it keeps watch: **performance graphs** of response time and availability up to a year back, **health monitoring** of switches, NAS boxes, printers, UPS units and servers (processor, memory, disks, traffic, temperature, supplies, battery) over SNMP or SSH, certificate and process checks, alerts that name the one cause behind many ("the garden switch is offline, 4 devices behind it cannot be reached"), and **remote sites**: other Netlens installations that report to this one, so a few locations show up in one overview.

It is a single Docker container (FastAPI backend, SQLite storage, vanilla JavaScript UI) with no external services and no cloud component. Everything stays on your network.

## Features

- Quick and deep network scans using nmap
- Device discovery via ARP, ping, and TCP port scanning
- Service version detection and OS fingerprinting
- Reverse DNS, mDNS, and SSDP name resolution
- MAC vendor lookup from nmap's OUI table
- Device type classification by rules (vendor, OS, ports, hostnames)
- Network map with gateway, route, host-of, and manual edges
- Web terminal (SSH and Telnet) via xterm.js, and remote desktop (RDP and VNC) in the browser through an optional helper container (Network → Remote access)
- Networks (Settings → Networks): choose which networks are scanned, add VLANs and routed networks, see which one stops answering, no restart needed
- CSV and JSON export of devices
- PNG export of the network map
- Event logging (device_new, device_online, device_offline, ip_changed, port_opened, os_changed)
- A **setup guide** that walks a new install through the settings that matter (networks, names, always-on devices, alerts, checks, plugins, backups); reopen it any time under Settings → System → Setup guide
- **Performance graphs** (response time and availability for up to a year) and **health monitoring** of switches, NAS boxes, printers, UPS units, Windows (SNMP) and Linux (SSH): processor, memory, disks, traffic, temperature, supplies and battery, with limits that raise warnings
- **Router exposure check (optional, off by default)**: Settings → Network checks. Netlens connects to a few ports on the gateway and asks it for its UPnP port mappings, and reports provider remote management (TR-069), Telnet, SSH, FTP, Winbox, an admin page without HTTPS and UPnP, each with the evidence and steps to fix it. It only reads, never logs in or tries a password, is audited, and raises *Router exposes something new* when a finding appears that was not there before.
- **Configuration recommendations**: from the settings the ASUS, UniFi and Omada plugins report (opt-in per plugin), Netlens checks DNS servers, remote administration, Telnet/SSH, UPnP, WPS, the firewall, Wi-Fi security, port forwards and firewall rules, shows the findings with steps to fix on the device, the dashboard, Ask and MCP, and lets an administrator accept a finding with a reason. An optional review by the language model (anonymised, advice only) covers what the rules do not.
- **IPv6 (optional)**: the IPv6 addresses of your devices, found without sweeping, shown on the device page; **Network health** (Analysis) says in plain words whether IPv4 and IPv6 work: gateway, DNS, DHCP, duplicate addresses, full ranges, prefixes, router, internet, which devices answer
- **Remote sites**: several locations in one overview; a Netlens at each location reports to a central one (outgoing connection only), with devices, checks, health, graphs and alerts per site
- Quick checks every minute between the scans for the always-on devices, so an outage shows in about three minutes; bars that turn from green to red by how much of their time was missed; importance (critical, normal, low) for devices and services; reliability figures (outages, time to recover, availability against a target) and a monitoring coverage report; storage systems (NAS, SAN, Ceph, server hardware) from plugins; every page of cards can be arranged and given templates.
- Uptime history like Uptime Kuma: heartbeat bars with a response-time line, 24 h / 7 d / 30 d, hover details, and **always-on (core) devices** whose availability is shown apart from phones and tablets
- Alerts by e-mail, ntfy, Telegram, Discord, Pushover or webhook, each channel with its own events and an on/off switch per device
- Plugins for hypervisors and routers, each switchable on and off, with an upload for your own: nothing is built in: Proxmox VE, ASUS AiMesh, Home Assistant, TP-Link Omada, UniFi and many more are installed from the plugin store (which VM runs on which host, which device is connected to which mesh node, which smart-home devices exist)
- Known and unknown devices, better device identification (router names, mDNS and UPnP details, name hints), Wi-Fi signal history and roaming, service checks (HTTP, TCP, DNS), more notification channels (ntfy, Telegram, Discord, Pushover, webhook) with quiet hours, and Prometheus metrics with a Grafana dashboard
- Statistics page: devices by type/vendor/OS, uptime and reliability, flapping devices, ports and services, scan performance, event history, hierarchy and plugin health, with 24 h to 90 day periods; a compact `/api/stats/summary` for integrations such as Home Assistant
- Network hierarchy: which device depends on which (gateway, then Proxmox host, then its guests), as a view of the map (Hierarchy, a list you can fold), and a parent you can set per device
- Live scan progress in the header
- Light, dark and **HUD** looks, switchable with the button at the top right (moon, sun, ◈). The HUD look is a futuristic skin on the dark theme: neon colours, cut corners, glow and scanlines. Its page (**HUD** in the menu) fills the window without scrolling: gauges for devices, services and availability, a radar with every device as a blip (four views: **Hash**, **Depth** for the network tree, **Group** and **Response**, where the distance from the centre is the response time right now and the blips move as it changes; the ☰ menu next to the title switches the panel to the **Constellation**, where devices are stars joined by the network links, every check sends a pulse of light down to the device and a **Containers** switch adds the containers and apps that plugins report around their host, or to the **Time machine**, which replays the last 6 hours, 24 hours or 7 days from the stored checks, `GET /api/uptime/replay`; the full-screen icon shows only this panel on the whole screen), the live event stream, what needs attention and a **traffic graph** under the events (in and out of all monitored devices combined, either every interface or the endpoints only, and the router's WAN interface on its own dashed line; it needs health monitoring on the devices and, for the WAN line, on the router, with the internet interface chosen under Settings → Interface; `GET /api/traffic`) and a ticker of service response times. Everything on it is clickable: blips, events, gauges and figures open the device or page they show
- A **dashboard** as the start page: cards for devices online, uptime, unstable devices, services, containers and guests, sites and certificates, plugins, backup and scans, DNS, security, what needs attention, recent events and a small map. **Customize** lets you drag, remove and add cards (also least reliable devices, 14-day trend, device types, Wi-Fi, certificates, available updates, quick scan buttons), make **cards of your own** (any value from your data with colour limits, a device, a group, a service check, notes and links) and add the cards your plugins offer; the layout is saved per user on the server, so every browser and device shows the same dashboard
- **Overview (beta)**, the first page in the side menu, is a workspace of tabs (Summary, Network, Wireless, Applications, and tabs of your own) that hold **widgets**: device counts, devices over time, availability, ports, Wi-Fi quality, speed tests, traffic. The **gear** opens a drawer to tick the widgets of a tab, a widget is moved by dragging its grip and made 1, 2 or 3 columns wide with the arrow button, and the period buttons (1D, 1W, 1M) set the range. It is under development: the layout is kept in the browser for now, and the plan is to offer the same widgets on other pages.
- A **side menu** with the pages grouped (**Overview (beta)** and **Dashboard**, then **Network**, **Monitoring**, **Analysis**, **Automation** and **Configuration**), and a slim top bar with a **Scan** menu (quick scan, deep scan and scan settings), an account menu (version, update notice, a coffee link and log out) and a moon / sun button for light / dark mode. The button at the left of the top bar folds the side menu away (remembered per browser); on iPad and phone the side menu slides over the page, and on a phone the top bar slides away while you scroll down. The Settings pages fold into one button on a phone
- Delete a device (optionally ignoring it in future scans), and a full scan of a single host from its page
- Backup and restore of everything from the Settings page, with scheduled backups and retention
- Port baselines (alert when a port opens that is not normal for the device), Wake-on-LAN, ping and traceroute from the device page
- Several users (administrator, operator or read-only viewer, optionally limited to some groups) with API tokens, and read-only share links for the map or a status page
- Every setting you need day to day (ranges, schedule, terminal, mail, plugins) is editable in the browser

## Install

Netlens runs as one container. It needs to see your network, so it uses the host's network: install it **on a device that is connected to the
network you want to scan** (a NAS, a mini PC, a Raspberry Pi, a server), not on Docker Desktop for Mac or Windows. It needs **no `.env` file, no
folders to create and no token**. The image is published for 64-bit Intel/AMD (amd64) and 64-bit ARM (arm64, for example a Raspberry Pi 3/4/5
running a 64-bit OS) at `ghcr.io/codeshrimp-dev/netlens`; no account is needed to pull it.

### Add it to your existing docker-compose.yml (easiest if you already run other containers)

If you already keep your containers in one `docker-compose.yml`, paste this service under `services:` and add `netlens-data:` under the `volumes:` list at the bottom
of the same file (create a `volumes:` list if there is none). Nothing else is needed: no extra variables, no folders.

```yaml
  netlens:
    image: ghcr.io/codeshrimp-dev/netlens:latest
    container_name: netlens
    restart: unless-stopped
    network_mode: host          # required to see the devices on your network (ARP, mDNS, SSDP)
    cap_drop:
      - ALL
    cap_add:
      - NET_RAW
      - NET_ADMIN
    read_only: true
    tmpfs:
      - /tmp
    volumes:
      - netlens-data:/data
    environment:
      - TZ=Europe/Brussels      # your time zone
```

```yaml
volumes:
  netlens-data:
```

Then run `docker compose up -d netlens` and open `http://<this-device>:8080`. To update later: `docker compose pull netlens && docker compose up -d netlens`.
Your own data folder instead of a Docker volume: replace `netlens-data:/data` with `/path/to/netlens:/data` and run `sudo chown 10001:10001 /path/to/netlens` once.

### Where do `NET_RAW` and `NET_ADMIN` go?

Netlens needs three settings that most container tools do not set for you. They belong to the **Netlens container** (not to the host, not to Docker itself, not to Netlens' own settings):

| Setting | What it does | In a compose file or stack | In a container form (Portainer, Synology wizard) |
|---|---|---|---|
| **Host network** | lets it see the devices on your LAN | `network_mode: host` | Network = **host** |
| **`NET_RAW`** | raw packets: ARP, ping and nmap scans, listening for DHCP | `cap_add:` list | Capabilities → **NET_RAW** on |
| **`NET_ADMIN`** | network configuration used by the scanner | `cap_add:` list | Capabilities → **NET_ADMIN** on |

In a compose file `cap_add:` is a line **of the `netlens:` service itself**: the same indentation as `image:` and `network_mode:`, and its two entries are a list below it. This is the part that goes wrong most often, so here is the whole service with the right places marked:

```yaml
services:                       # the top of the file
  netlens:                      # the name of this container (2 spaces in)
    image: ghcr.io/codeshrimp-dev/netlens:latest
    container_name: netlens
    restart: unless-stopped
    network_mode: host          # <- same level as "image:"
    cap_drop:                   # <- same level as "image:"
      - ALL
    cap_add:                    # <- same level as "image:": NOT under "environment:", NOT under "volumes:"
      - NET_RAW                 #    4 spaces for "cap_add", 6 spaces for each "- NAME"
      - NET_ADMIN
    read_only: true
    tmpfs:
      - /tmp
    volumes:
      - netlens-data:/data
    environment:
      - TZ=Europe/Brussels

volumes:                        # the top level again (no indentation)
  netlens-data:
```

Common mistakes:

- `cap_add:` **at the top level** (no indentation) or **under `environment:`**: the container starts, but without the capabilities. Compose may also refuse the file ("additional properties not allowed").
- `NET_RAW` and `NET_ADMIN` **written in the environment** (`- NET_RAW=true`): they are not variables.
- Tabs instead of spaces: YAML only accepts spaces.
- `privileged: true` instead: it also works for scanning, but gives the container the whole host. Use the two capabilities.
- `security_opt: no-new-privileges:true`: it stops the scanner from using the capabilities. Leave it out.

**How do I know it worked?** Press *Scan* in Netlens: it finds your devices. If it finds nothing, or *Settings → Scan performance → Passive listening* says "Not running" and mentions `NET_RAW`, the container is missing the host network or one of the two capabilities. To check from a terminal: `docker inspect netlens --format '{{.HostConfig.NetworkMode}} {{.HostConfig.CapAdd}}'` should print `host [NET_RAW NET_ADMIN]` (the order may differ).

**Both are in the file, but scans still fail with `dnet: Failed to open device ...` (or nmap says "Couldn't open a raw socket")?** Then the container has the capabilities, but nmap, which runs as a normal user, does not get them. **Cause, reproduced on a virtual Synology DSM 7.2.2:** on a Synology, Container Manager stores its containers with the *btrfs* driver when the volume is formatted as btrfs (the capability survives and the standard file works) and with the **aufs** driver when the volume is formatted as **ext4**, and aufs drops the file capability the image puts on nmap. Check which one you have: `sudo docker info | grep 'Storage Driver'`. First confirm it: `sudo docker exec netlens getcap /usr/bin/nmap` should print `cap_net_admin,cap_net_raw=eip`; empty output means it was lost (the Scans page also says so under *What Netlens found inside the container*). Only then use the workaround under Troubleshooting, and read what it costs: it is a **weaker** set-up than the default.

### Portainer (for example on DietPi or any other device)

There are two ways: a **stack** (recommended, because the settings are written down in the file) and a single **container form**. If you change the settings of a container that is already running, Portainer has to re-create it; your data survives because it lives in the volume.

**Option 1: a stack (recommended)**

1. In Portainer choose your environment (usually *local*), then **Stacks → Add stack**.
2. **Name**: `netlens`. **Build method**: **Web editor**.
3. Paste the whole compose file from the box above (or the contents of [`docker-compose.simple.yml`](docker-compose.simple.yml)) into the editor. `network_mode: host` and the `cap_add:` list are already in it; there is nothing else to tick.
4. Optional: under **Environment variables** add `TZ` with your time zone (for example `Europe/Brussels`). Leave everything else as it is.
5. Press **Deploy the stack**, wait for it to turn green, and open `http://<this-device>:8080`.

Already have a stack for your other containers? Open that stack, press **Editor**, paste only the `netlens:` service under `services:` (keep the indentation: `netlens:` lines up with your other services), add `netlens-data:` under `volumes:` at the bottom, and press **Update the stack**.

To update Netlens later: open the stack, press **Editor** and then **Update the stack** with **Re-pull image and redeploy** switched on.

**Option 2: one container by hand (Containers → Add container)**

Portainer spreads the settings over several tabs under **Advanced container settings** (below the Image field). The capabilities have their **own tab**, called *Capabilities*; it is not part of *Runtime & Resources*.

| Where in Portainer | What to set |
|---|---|
| **Name** | `netlens` |
| **Image** | `ghcr.io/codeshrimp-dev/netlens:latest` (no registry login needed; leave *Always pull the image* on) |
| **Network ports configuration** | leave empty: with the host network the page is on port 8080 of the device itself |
| **Advanced container settings → Network** tab → *Network* | **host** |
| **Advanced container settings → Capabilities** tab | a list of switches: turn **NET_RAW** and **NET_ADMIN** to **On**; leave all the others as they are |
| **Advanced container settings → Volumes** tab → *map additional volume* | *container* `/data`, *volume* a new volume (for example `netlens-data`), *Writable* |
| **Advanced container settings → Restart policy** tab | **Unless stopped** |
| **Advanced container settings → Env** tab (optional) | *add environment variable*: `TZ` = your time zone, for example `Europe/Brussels` |
| **Advanced container settings → Runtime & Resources** tab | leave **Privileged mode** off |

Then press **Deploy the container** and open `http://<this-device>:8080`. Do not add `no-new-privileges` under *Security*.

**Already running without the capabilities?** Capabilities cannot be changed on a running container. Open the container in Portainer, press **Duplicate/Edit**, set the *Network* and *Capabilities* tabs as in the table (keep the same volume at `/data`: all your data stays), and press **Deploy the container**; Portainer asks to replace the old one. With a stack, add the lines to the stack in the editor and press **Update the stack**.

### Docker Compose with a separate file (any Linux device with Docker)

```bash
mkdir netlens && cd netlens
curl -O https://raw.githubusercontent.com/codeshrimp-dev/netlens/main/docker-compose.simple.yml
docker compose -f docker-compose.simple.yml up -d
```

Open `http://<this-device>:8080` and follow [First start](#first-start). Your data lives in the Docker volume `netlens-data`, which survives updates and
re-creating the container. Set `TZ` (for example `TZ=Europe/Brussels` in the environment or a `.env` file) to have times in your own time zone.

### Docker without Compose

```bash
docker run -d --name netlens --restart unless-stopped --network host \
  --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN --read-only --tmpfs /tmp \
  -e TZ=Europe/Brussels -v netlens-data:/data ghcr.io/codeshrimp-dev/netlens:latest
```

### Synology NAS (DSM 7.2 or newer, Container Manager)

On a Synology use a **Project** (that is Container Manager's name for a compose file). The graphical "Create container" wizard of Container Manager does not let you choose individual capabilities (it only has an all-or-nothing *high privilege* switch, which gives the container far more rights than Netlens needs). In a Project the two capabilities are simply lines in the file.

1. Open **Container Manager → Project → Create**.
2. **Project name**: `netlens`. **Path**: press *Set path* and pick or create a shared folder for it (for example `docker/netlens`); this only holds the compose file.
3. **Source**: choose **Create docker-compose.yml**. An editor opens.
4. Paste the complete file from [Where do `NET_RAW` and `NET_ADMIN` go?](#where-do-net_raw-and-net_admin-go) (or the contents of [`docker-compose.simple.yml`](docker-compose.simple.yml)). `network_mode: host` and the `cap_add:` list are already in it. Set `TZ` to your time zone if you like.
5. Press **Next**. The *Web portal settings* page can be skipped: Netlens does not need DSM's reverse proxy. Press **Next**, then **Done**. Container Manager downloads the image and starts the container.
6. Open `http://<nas-address>:8080`.

Good to know on a Synology:

- **Port 8080 busy?** DSM itself uses 5000 and 5001. If another package already uses 8080, add `NETLENS_BIND=0.0.0.0:8081` to the `environment:` list and open that port instead. With the host network there is no port mapping to set.
- **The data** lives in a Docker volume (`netlens-data`), so there are no folder permissions to set up. If you prefer a shared folder, replace `netlens-data:/data` with `/volume1/docker/netlens-data:/data` and give the user `10001` read and write permission on that folder (File Station → folder → Properties → Permission), otherwise Netlens cannot save its data.
- **Firewall:** if the DSM firewall is on, allow TCP 8080 from your LAN.
- **To check the settings:** Container Manager → **Container** → `netlens` → **Details** shows the network (*host*); the capabilities are in the project file. Or from SSH: `sudo docker inspect netlens --format '{{.HostConfig.NetworkMode}} {{.HostConfig.CapAdd}}'`.
- **To update later:** **Project → netlens → Action → Build** (it pulls the newest image), then start it again.
- **To change the file:** **Project → netlens → Action → Stop**, then **Edit** the compose file (the capabilities are the `cap_add:` lines), save and **Build** again. A container that already runs never picks up new capabilities until it is re-created like this.
- **Scans fail with `dnet: Failed to open device`?** That is the ext4 volume case: see [Synology: scans fail on an ext4 volume (aufs)](#synology-scans-fail-on-an-ext4-volume-aufs).
- **Older DSM with the *Docker* package:** if it has *Project*, use the same file. Without it, the container wizard's *Enable high privilege* switch is the only way to get raw network access; it works, but prefer upgrading to Container Manager.

### Synology: scans fail on an ext4 volume (aufs)

**Symptom:** the Scans page says *A container setting is missing* (or the container log says `dnet: Failed to open device eth1`, `eth0` ... or nmap says *Couldn't open a raw socket*), although `network_mode: host` and `cap_add: [NET_RAW, NET_ADMIN]` are in the project file and the container was re-created.

**Cause:** this is a limit of the Synology Docker set-up, not a mistake in your file. Netlens runs nmap as an ordinary user and gives it its two network capabilities as *file capabilities* on the nmap program. Container Manager stores containers with the **btrfs** driver on a volume formatted as btrfs, and the capability survives. On a volume formatted as **ext4** it uses the **aufs** driver (DSM's own kernel has no overlay driver), and aufs silently drops file capabilities, so nmap has no rights even though the container has them. We reproduced it on a virtual DSM 7.2.2: btrfs works with the standard file, ext4 with aufs fails exactly like this.

**Check it (SSH to the NAS):**

```bash
sudo docker info | grep 'Storage Driver'          # aufs = this problem, btrfs = something else
sudo docker exec netlens getcap /usr/bin/nmap      # prints nothing = the capability is gone
```

The Scans page says the same under *What Netlens found inside the container* (`container file system: aufs`, `nmap file capability: MISSING`).

**Fix 1 (recommended): use a btrfs volume.** Nothing in Netlens changes. DSM cannot convert an ext4 volume to btrfs in place: create a new storage pool and volume formatted as **btrfs** (Storage Manager → Storage Pool → Create, then Volume), then install **Container Manager on that volume** (Package Center asks which volume to use; if it is already installed on the ext4 volume, back up your projects and the data of your containers, uninstall it, and install it again on the btrfs volume). The standard compose file then works as it is.

**Fix 2: run the container as root with one more capability.** Use this only if you cannot use a btrfs volume. It is a weaker set-up than the default, so read the cost below. Edit the project (Container Manager → Project → `netlens` → Action → Stop → Edit) and make the service look like this:

```yaml
services:
  netlens:
    image: ghcr.io/codeshrimp-dev/netlens:latest
    container_name: netlens
    restart: unless-stopped
    network_mode: host
    user: "0:0"                 # run as root inside the container (this is the workaround)
    cap_drop:
      - ALL
    cap_add:
      - NET_RAW
      - NET_ADMIN
      - DAC_OVERRIDE            # needed: without it root cannot write the data folder and Netlens stops at start-up
    read_only: true
    tmpfs:
      - /tmp
    volumes:
      - netlens-data:/data
    environment:
      - TZ=Europe/Brussels
volumes:
  netlens-data:
```

Then **Build** the project again (a running container never picks up new capabilities or a new user). Verified on a virtual DSM with an ext4 volume: scans work and the data folder is writable.

**What Fix 2 costs.** "Root" inside the container is not root on your NAS: the container is not privileged, keeps `cap_drop: ALL` apart from the three capabilities, has a read-only file system and sees only its own data volume, so it cannot touch the rest of the NAS's files. But: (1) with the host network, `NET_ADMIN` lets a process change the NAS's network settings (routes, firewall rules), and now the whole Netlens process (web server, plugins, web terminal) holds it, not only nmap; (2) `DAC_OVERRIDE` lets that process ignore file permissions inside the container (only `/data` and `/tmp` are writable); (3) a flaw in Netlens would run as root in the container. Keep port 8080 off the internet, only use it on a network you trust, and switch the web terminal off (`NETLENS_TERMINAL=off`) if you do not use it. The standard image is not changed for this: it stays an unprivileged user with exactly two capabilities.

### First start

The first time you open Netlens it asks you to **create the administrator account** and to confirm **which networks to scan** (it suggests the ones the device is
connected to), then starts the first scan. After that, everyone signs in with a user name and password; add more users, read-only viewers and API tokens under
**Settings → Users & tokens**.

Until you have created the account, anyone who can open the page can create it, so do this step right after starting the container.

**Forgot the password?** Create a new administrator (or reset a password) from the device that runs Netlens:

```bash
docker exec -it netlens python -m app.cli list-users
docker exec -it netlens python -m app.cli reset-password <user>
docker exec -it netlens python -m app.cli create-admin <user>
```

### HTTPS

Netlens itself speaks plain HTTP on port 8080. Passwords, sessions and (if you use the web terminal) SSH passwords then travel unencrypted, so on a network
where others could listen in, or if you open Netlens from outside, put it behind a **reverse proxy that does HTTPS**. Use a proxy that can keep WebSocket
connections open (the web terminal needs them) and that passes the original `Host` header. When a request arrives over HTTPS (the proxy sends
`X-Forwarded-Proto: https`), Netlens marks its session cookie `Secure` by itself. Do **not** forward Netlens straight to the internet without HTTPS and strong passwords.

If the proxy runs on the same device as Netlens (a Synology's built-in one, Caddy, nginx), add `NETLENS_BIND=127.0.0.1:8080` to the environment so that only the proxy can reach
Netlens. If the proxy runs in its own container (Nginx Proxy Manager, Traefik), leave the default and point the proxy at `http://<device-ip>:8080`.

**Synology (built-in reverse proxy):**
1. *Control Panel → Security → Certificate*: get or import a certificate for the name you will use (for example `netlens.example.com`, or a Let's Encrypt one via your DDNS name).
2. *Control Panel → Login Portal → Advanced → Reverse Proxy → Create*: source `HTTPS`, that host name, port `443`; destination `HTTP`, `localhost`, port `8080`.
3. Edit the rule → *Custom Header → Create → WebSocket* (adds the headers the terminal needs). Then assign the certificate to the rule under *Security → Certificate → Settings*.

**Caddy** (gets and renews the certificate itself): a `Caddyfile` of
```
netlens.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

**nginx:**
```
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 3600s;   # long web terminal sessions
}
```

**Nginx Proxy Manager:** *Proxy Hosts → Add*: scheme `http`, forward host the device's IP, port `8080`, switch **Websockets Support** on, and request a certificate on the *SSL* tab (tick *Force SSL*).

**Traefik:** route the host name to `http://<device-ip>:8080` with TLS on the router; WebSockets work without extra settings.

**For the installable app (see *Installing Netlens as an app*):**
- The certificate must be **trusted by the device** (Let's Encrypt or your own CA installed on it). With a self-signed certificate the browser refuses the service worker, so there is no install option.
- Do **not** switch on the proxy's own caching of static files (Nginx Proxy Manager: *Cache Assets*; Cloudflare: cache rules for the site). Netlens sends `Cache-Control: no-cache` so that an update shows at once, and an extra cache would keep serving the old `sw.js` and interface files.
- If something in front of Netlens asks for a login (Authelia, Authentik, Cloudflare Access, basic auth), it must also let `/manifest.webmanifest`, `/sw.js` and `/img/*` through, or at least accept the same session for them; otherwise the browser cannot read the manifest and silently offers no install. Netlens has its own login, so the simplest setup is no second login in front of it.
- Keep the path as it is: Netlens works under a sub-path (`https://example.com/netlens/`) as long as the proxy strips the prefix.

Things to know: behind a proxy every request comes from the proxy's address, so the login rate limit then counts per user name instead of per address; Home Assistant and Prometheus use
the same HTTPS address (Home Assistant: *Reconfigure*; tick *Verify the TLS certificate* when the certificate is a normal one).

### Advanced: a host folder, a pinned version, building from source

None of this is needed for a normal install. The repository's own [`docker-compose.yml`](docker-compose.yml) (clone the repository and run `docker compose up -d`)
uses the same published image and the same Docker volume as the simple file. Optional settings go in a `.env` file next to it; [`.env.example`](.env.example) lists them.

- **Data in a folder you choose** (for backups with your own tools): set `NETLENS_DATA=/srv/netlens` in `.env`, create the folder and run `sudo chown 10001:10001 /srv/netlens`.
- **A specific version** instead of the newest: set `NETLENS_IMAGE_TAG=0.3.128` in `.env`, or change the image line to `ghcr.io/codeshrimp-dev/netlens:0.3.128`.
- **Build from source** (developers): `export NETLENS_VERSION="$(sh contrib/version.sh)"`, then
  `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`. Without `NETLENS_VERSION` the app works but reports the version as `dev`.

#### Existing installations

Nothing changes when you update: a `NETLENS_TOKEN` you already set keeps working as an administrator login, your data is migrated automatically and no
first-start wizard appears. When you want to leave the shared token behind, create an administrator under **Settings → Users & tokens**, sign in with it, and
then remove `NETLENS_TOKEN` from your compose file.

### Operating it

```bash
docker compose ps                  # status and health
docker compose logs -f netlens     # logs (the same lines are in the browser: Scans & events → System log)
docker compose pull && docker compose up -d   # update to the newest published image
docker compose down                # stop and remove the container (the data volume is kept)
```

Do not use `--no-new-privileges` or remove the `NET_RAW`/`NET_ADMIN` capabilities: nmap runs as a non-root user and relies on file capabilities for raw sockets.

## Updating to a new version

Pull the newest image and recreate the container; the data volume is untouched. Take a backup first if you like (**Settings → Backup & restore → Download backup**).

- **Added to your own docker-compose.yml:** `docker compose pull netlens && docker compose up -d netlens`
- **Separate file:** `docker compose -f docker-compose.simple.yml pull && docker compose -f docker-compose.simple.yml up -d`
- **Clone of this repository (`docker-compose.yml`):** `docker compose pull && docker compose up -d`
- **Portainer:** open the stack, press **Update the stack** with **Re-pull image** on. A single container: **Duplicate/Edit**, switch **Always pull the image** on, and **Deploy**. Portainer copies the environment variables of the old container into the new form, including ones the old image set itself; since 0.4.137 Netlens ignores a copied `NETLENS_VERSION` (the System log says so), and you can delete that line.
- **Synology:** **Project → netlens → Action → Build** (it pulls the newest image), then start it again.

Netlens shows an **Update available** badge when a newer image exists. It only tells you; **it cannot update itself from the inside**: the container runs with a read-only file system and without extra rights (that is part of its security), and the application is part of the image. So an update always means pulling the newest image and recreating the container; your data, settings and plugins live in the data volume and stay as they are, and the database upgrades itself on start. The exception is plugins, which you update under **Settings → Plugin store** without a new image. A tool such as Watchtower can pull and restart the container on a schedule, but I would not use it here: the database is upgraded when a new version starts, so a faulty release would be applied to your data without you looking. The same steps are shown under **Settings → About → Updates**. To check: `docker compose ps` should show *healthy*, and `curl http://<docker-host>:8080/api/health` answers `{"status":"ok"}`.
Old images can be removed afterwards with `docker image prune -f`.

**If you build from source** (the build override): pull the new code with `git pull` (a specific release: `git fetch --tags && git checkout <tag>`), set
`NETLENS_VERSION` as shown under *Advanced* and run `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`.

**If you moved from the old `DOCKERDIR` files:** the compose files no longer use `DOCKERDIR`. To keep using your existing data folder, add
`NETLENS_DATA=<your DOCKERDIR>/appdata/netlens` to your `.env` (or use that path as the volume in your own compose file) before the next `docker compose up`;
otherwise Netlens starts empty in a new Docker volume (your old folder is not touched).

### Rolling back

If the new version misbehaves, run the previous version by its tag (for example `NETLENS_IMAGE_TAG=0.3.120`, or `ghcr.io/codeshrimp-dev/netlens:0.3.120` in your
compose file) and, if the data was changed, restore the backup you downloaded under **Settings → Backup & restore**:

```bash
docker compose stop netlens
# set the older image tag, then:
docker compose up -d netlens
```

Restoring the backup matters because a newer version may have changed the database in a way an older version cannot read. If the update made no data changes you can skip the restore, but you should not count on that.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `NETLENS_TOKEN` | *(empty)* | Optional shared access token that signs in as administrator (older installs use it; new ones create an account in the first-start wizard). Not needed for Home Assistant or Prometheus: use an API token from Settings → Users & tokens |
| `NETLENS_RANGES` | auto-detect | Private ranges only, prefix >= /20. Starting list for Settings → Networks (see below); the list in the web UI is the master |
| `NETLENS_QUICK_INTERVAL` | `900` | Quick scan interval in seconds |
| `NETLENS_DEEP_INTERVAL` | `86400` | Deep scan interval in seconds |
| `NETLENS_TERMINAL` | `on` | Enable/disable web terminal |
| `NETLENS_GUACD` | `127.0.0.1:4822` | Address of the optional guacd helper container for RDP and VNC (`off` disables it) |
| `NETLENS_TERMINAL_REMOTE` | `off` | Where the terminal may be used from: `off` = direct local connections only (not through a reverse proxy / HTTPS address), `lan` = also through a proxy for local clients, `any` = anywhere |
| `NETLENS_TRUSTED_PROXIES` | *(empty)* | Reverse proxies whose `X-Forwarded-For` header is believed, as addresses or networks (`192.168.0.184` or `192.168.0.0/24`, comma separated). **Set this when you reach Netlens through a reverse proxy**: without it every visitor looks like the proxy, so the login throttle (5 wrong attempts a minute) is shared by everybody and a stranger can lock you out |
| `NETLENS_API_DOCS` | `off` | `on` serves the API documentation pages `/docs`, `/redoc` and `/openapi.json`; they are off so a stranger cannot read a map of the API |
| `NETLENS_SLOW_QUERY_MS` | `0` (off) | Write every database statement that takes longer than this many milliseconds to the system log (with its duration, where in the code it ran, and the statement) |
| `NETLENS_BIND` | `0.0.0.0:8080` | Bind address and port |
| `NETLENS_DATA_DIR` | `/data` | Data directory |

### Networks and hosts behind a router

Every range Netlens can scan is a **network** (*Settings → Networks*): a VLAN, a routed network, a network behind a VPN. Tick the ones to scan, add others, and give each one a name; the page shows its state, the devices in it, how many hosts the last scan found against the usual number, and how many devices have no MAC address. A scan covers all ranges in one run, so a range that becomes unreachable (a firewall rule, a VPN that went down, a routing change) does not fail the scan, its devices just go offline one by one. Netlens therefore counts the hosts that answer in each range: when a range that had hosts has none, or less than a quarter of the usual number (from eight hosts up), for two scans in a row it raises **Network went quiet** (a dashboard problem; choose `network_quiet` and `network_back` under Settings → Alert channels), and **Network answers again** when at least 60 percent are back. Ranges of one or two addresses are not networks (a host that stops answering is a device that went offline). The Devices page can be filtered by network and the assistant (and MCP, `get_networks`) answers questions about them.

Hosts on a routed network have **no MAC address** in a scan (ARP only works on the scanner's own segment), so Netlens would identify them by address alone. A **health monitor over SNMP on the router or layer-3 switch** fixes that: it reads the device's ARP table (the classic `ipNetToMedia` and the newer `ipNetToPhysical` table, every five minutes, automatically for devices typed router or switch; the monitor's *MAC addresses from its ARP table* can force it *Always* or *Never*). A scan then gives a MAC-less host the MAC that the router reports for its address, and a device that was stored by address keeps its history. The scan's own MAC is never replaced, an entry older than an hour is not used, and a MAC that answers for more than eight addresses (a proxy-ARP router, NAT) is ignored, so it can never merge hosts into one device. Netlens scans directly first: the router's table only fills the gap. The client list of a router, controller or DHCP plugin (the leases and connected clients of Kea, Pi-hole, OPNsense, MikroTik, UniFi, Omada and the other topology plugins) fills the same gap, and *Settings → Networks* also lists the clients such a source reports that no scan found, in case a device hides from probes. They are only listed, never added.

**Why does a network not answer?** The **Test** button on a network (*Settings → Networks*, the assistant's `test_network`) looks at the route to it, whether its gateway answers, and whether the devices that used to be there answer ping and TCP probes, then says which of the usual causes fits: no route, a gateway or tunnel that is down, a firewall that blocks the probes, a VLAN that is not carried to this host, or devices that are off. It only asks, it changes nothing.

### Choosing what to scan

**Settings → Networks** is the list of networks Netlens scans, and the place to choose them. Each network has a **Scan** switch:

- The networks Netlens finds on the Docker host's own network cards appear by themselves and are scanned (a VLAN interface you add later shows up on its own).
- **Add a network** for everything else: a VLAN or a routed network that Netlens can reach, a network behind a VPN. Scanning a routed network needs a route to it and no firewall rule in the way. Give it a name if you like.
- Untick **Scan** to leave a network out; its devices and history stay. A network you added can be removed; a detected one only switched off.
- `NETLENS_RANGES` (in `.env`, same format) puts its ranges in the list when Netlens starts; they are a starting point, the list in Settings is the master.
- It takes effect from the next scan, with no restart, and is stored in the data directory, so it survives updates and rebuilds. Only private IPv4 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, and link-local) of /20 or smaller are accepted, and a single address such as `192.168.1.10` works too. The web terminal can only connect to devices inside the networks that are scanned.

An installation that had its own list of ranges before the list of networks existed keeps scanning exactly those: they became networks when it was updated, and the networks found on its network cards are listed but not ticked. (The older `PUT /api/config/ranges` still works: exactly those networks are scanned. New code uses `/api/networks`.)

## Settings in the web interface

Settings has a menu on the left, grouped into Scanning, Display, Access, Notifications, Integrations, Connections, Data and System. **Every entry is its own page** with its own address (so you can bookmark it or use Back): `#/settings/ranges`, `nmap`, `schedule`, `map`, `channels`, `ignored`, `users`, `terminal`, `plugins`, `plugin-browse`, `plugin-<id>` (for example `plugin-proxmox`, `plugin-asus`), `plugin-guide` (linked from the Plugins page), `backup`, `export`, `about` and `session`, for example `http://<docker-host>:8080/#/settings/plugin-proxmox`. On a narrow screen the menu becomes a row of buttons on top. The older addresses `#/settings/proxmox` and `#/settings/asus` still work.

Everything below is saved in the data directory, so it survives updates and rebuilds. Values set in the browser take precedence over the matching environment variables; "Reset" returns to the environment value.

| Card | What you can change |
|---|---|
| Networks | which networks are scanned, their names and whether they keep answering (see "Choosing what to scan") |
| Scan performance (nmap) | ports, timing and detection used by quick and deep scans, with presets (see "Making scans faster"). The **Scan settings** item in the **Scan** menu of the top bar jumps straight to it |
| Scan schedule | how often quick and deep scans run. Takes effect from the next scheduler cycle, no restart |
| Web terminal | the web terminal on/off (System group) |
| Alert channels & quiet hours | e-mail (SMTP), ntfy, Telegram, Discord, Pushover and webhook channels, each with its own events (see below) |
| Plugins and one page per plugin | turn plugins on or off, upload your own, and each plugin's own settings (see "Plugins" below) |
| Ignored devices | devices that scans skip, with a button to stop ignoring them |
| Backup and restore | download a snapshot, restore one |

### Making scans faster

Quick scans are normally a few seconds. **Deep scans are the slow part**: they probe the top 1000 ports of every host and run service version detection, OS detection and traceroute. On a network with about 35 devices a default deep scan took 5 to 8 minutes (and occasionally much longer when a device answers slowly). Under **Settings → Scan performance (nmap)** (or **Scan → Scan settings** in the top bar) you can trade detail for speed; the page shows how long your last quick and deep scan took so you can see the effect. Changes apply from the next scan.

| Setting | Effect on speed | What you give up |
|---|---|---|
| Timing T4 instead of T3 | faster on a local network | can miss hosts on a flaky or very slow network (T5 even more so) |
| Fewer deep ports (top 200 instead of 1000, or a list such as `22,80,443,8000-8100`) | the biggest win for deep scans | ports outside the list disappear from a device after the next deep scan |
| Version detection light or off | large | `light` is less accurate; `off` clears product and version columns at the next deep scan |
| OS detection off | large | OS names stop updating (the last known one stays) |
| Traceroute off | small | the route links on the map |
| Skip reverse DNS | small to medium | hostnames that come from DNS stop updating (mDNS/SSDP names stay) |
| Host timeout (default 120 s for quick scans, 900 s for deep scans; 0 = no limit) | caps the worst case: one slow or rate-limiting device can otherwise hold a deep scan up for an hour | a host nmap gives up on is skipped for that scan only: it stays online and keeps its known ports, and a "Host timeout" event is logged |
| Quick scan: hosts only (no ports) | fastest quick scan | quick scans no longer refresh ports (deep scans still do) |

### Gentle scanning (printers, TVs, smart devices)

A deep scan looks at what runs behind each open port (service detection), guesses the operating system and traces the route. Some devices do not like that: a printer may print the probe as a page of rubbish, a cheap camera or smart plug may hang or reboot, a TV asks its owner whether a device may connect. A **gentle** device is only checked for open ports; it gets no service detection, scripts, OS detection or traceroute.

* **On by default** for printers, smart devices (IoT), cameras, TVs, speakers, game consoles and appliances. Quick scans never probe services, so they are not affected.
* **Per kind of device:** *Settings → Scan performance → Gentle scanning per kind of device* has a tick box for every kind. **Scan everything fully** restores the behaviour before 0.4.137; **Recommended** restores the defaults.
* **Per device:** the *Gentle scanning* box on the device page overrides the kind, in both directions.
* **The cost:** service names, versions and the OS of gentle devices are no longer refreshed. Start a **full scan** of one device when you want them.
* A device Netlens has not recognised yet is probed normally until its first scan has told what it is.

### Cancelling a scan

While a scan runs, the strip under the header has a **Cancel scan** button. It stops nmap immediately and marks the scan as `cancelled` in **Scans & events**; nothing from that scan is saved, no notifications are sent and it does not count towards the typical duration. It is only available until the results start being saved (the button is greyed out for the last moment of a scan). The same is available as `POST /api/scans/cancel`.

Three presets set these for you: **Default** (the original behavior), **Fast** (T4, top 200 ports and light version detection in deep scans) and **Fastest** (also no OS or version detection and no reverse DNS, quick scans on the top 50 ports, 2 minute limit per host). The card shows the exact `nmap` command lines that result.

### Version

The header shows the running version. It is `<major.minor from the VERSION file>.<commits since that file last changed>`, so it rises with every commit and every published image, for example `0.4.12`. The pre-built image is tagged with it (`ghcr.io/codeshrimp-dev/netlens:0.4.12`) as well as `latest`. Builds from source report `dev` unless you pass `NETLENS_VERSION` as shown under "Updating".

### Uptime history

**Sharing cards.** In Customize mode an administrator can press **Share with everyone** on a custom card. It then shows up under *Shared by your administrator* in every user's card pool, so everybody can add it to their own dashboard; changing or deleting it as the administrator changes it for all.

**Always-on devices.** Phones, tablets and laptops that come and go pull the network's availability down. Mark the devices that should be online all the time (router, switches, servers, NAS, cameras) as **always-on**: tick *Always-on device* when you edit a device, or on the Uptime page press **Choose always-on devices** (Netlens suggests the ones that have been up 99% of the last 30 days and are the kind of device that runs all day). The Uptime page then has an **All devices / Always-on** switch, the dashboard Uptime card shows the always-on figure with the all-devices figure beneath it, the Unstable devices card and the attention list count the always-on ones apart from the others, and an always-on device that is not answering is listed as needing attention. Statistics, `/api/stats/summary` (`core`), Prometheus (`netlens_core_*`) and Home Assistant carry the core figures next to the existing ones, which keep meaning all devices.

After every scan Netlens records, for each device inside the scanned ranges, whether it answered (and its response time when nmap reports one). The **Uptime** page shows a heartbeat bar per device (green = up, red = down, newest on the right) with 24 hour and 7 day uptime, like Uptime Kuma. Each device page has a larger bar, 24 h / 7 d / 30 d uptime, average response time, how long the current state has lasted, and a response-time graph. History is kept for 90 days. The resolution is your scan interval (15 minutes by default); shorten it under Settings for finer detail.

### Quick checks between scans

A scan (every 15 minutes by default) finds and describes devices, and it is slow. If it were the only thing that says whether a device is up, an outage could go unnoticed for a quarter of an hour. So Netlens also asks the **always-on devices** whether they are still there, about **once a minute**: one nmap host discovery for all of them (ARP on the local network, ICMP and TCP probes behind a router). Every answer is recorded like a scan result, so the uptime figures, the bars and the response-time graphs get one measurement a minute.

- **Offline after a few misses.** One lost answer is not an outage. A device is marked offline after **three missed answers in a row** (about three minutes) and back online at its first answer; both raise the usual events and alerts.
- **Settings → Scan schedule:** the time between quick checks (15 to 3600 seconds, 0 switches them off), the number of misses, and whether only the always-on devices or every device on the network is asked. By default a phone that sleeps for ten minutes is left to the scans.
- **Only devices inside the scanned ranges** are asked, and no quick check runs while a scan is running.
- **Service checks** (web, port, DNS, certificate) already had their own interval, one minute by default (15 seconds at the shortest). They are not part of this.
- **Storage.** The rows of quick checks are kept for three days; the hourly roll-up keeps their counts for good, so 30 day and 7 day percentages stay exact. The flapping detection, the monthly report and the scan statistics keep working on scans.
- **Partly missed bars.** A bar that stands for several checks (a slice of 15 minutes, or of a day) is coloured on a scale from green to red by the share that failed, so one lost check in fifteen is yellow-green, half is orange and all is red. The tooltip says how many failed. The service bars show the last 24 hours in 60 slices the same way.

### Importance: critical, normal or low

Every device (its Settings tab, *Importance*) and every service check can be marked **critical**, **normal** (the default) or **low**. A critical problem leads the *Needs attention* list on the dashboard with a "Critical:" label; a low-importance problem is shown as a warning instead of an alarm. Each **alert channel** has a *How important* filter (every device and service, not the ones marked low, or only the critical ones), so a critical outage can wake a phone while the rest goes to e-mail. The importance is stored with each event, so the history shows what mattered at the time.

### Reliability and monitoring coverage

The **Reliability** card on the dashboard (and `GET /api/reliability`) answers the questions an operations team reports on, for the devices that matter (always-on or critical) and your service checks: how many outages in the last 30 days, the **average time to recover (MTTR)** and the longest outage, the **availability against a target** (Settings → Reliability target, 99.5% by default), how long a problem can go unnoticed (the quick-check interval times the number of misses) and the quality of the alerts: the share of outages that cleared within five minutes (noise), how many were held back by maintenance windows and how many escalations were acknowledged. The same figures close the **weekly** (7 days) and **monthly** (30 days) report e-mails; switch them off under Reports → Include → Reliability.

**Insights → Monitoring coverage** (`GET /api/coverage`) lists, for every device marked always-on or critical, what does not watch it yet: a quick check, a service check, a health monitor, a backup (virtual machines and containers) or alerts for it going offline, and warns when no alert channel is switched on. Nothing changes by itself: it tells you where an outage would go unnoticed.

When a switch or host is offline, the always-on devices behind it are **one problem, not many**: the dashboard says that the device is not answering and how many always-on devices behind it cannot be reached, and the Uptime page marks them "unreachable · behind ...". Alert messages group them the same way.

### Storage systems

A **storage plugin** (TrueNAS, Synology, QNAP, OpenMediaVault, Unraid, Rockstor, UGREEN, NetApp ONTAP, Ceph, Redfish for server hardware) reports a storage system with its controllers, pools, volumes, disks and open alerts, and any other kind of plugin can add the same data next to what it reports. The **Storage** page lists the systems on one line each (state, fullest pool, pools, volumes, disks, alerts); click a line for its details. Netlens finds the system and its controllers on the network by address or MAC, links the hosts that use a volume (NFS clients, iSCSI initiators) to their devices, shows who uses which volume on the device page, and raises events when a system, pool or disk becomes unhealthy or a pool reaches 85% and 95% (the first sync is silent). Problems on the dashboard lead to the affected system, already expanded.

### Arranging the pages

Every page of cards can be arranged: the **dashboard**, the **device page** (each tab), **Statistics**, **Insights**, **Network health**, **Vulnerabilities** and the page of a **remote site**. Press **Customize**: a drawer on the right lists every card with a tick box and a small picture (tick to show, untick to hide), and each card gets a grip to drag it anywhere (touch works too), a **↔** button that makes it narrow, wide or full width, and a **✕** to remove it. Changes are saved on the server as you make them, per user (so every browser and iPad shows the same), and on the device page per device type, so Windows devices can look different from switches. An administrator can use the arrangement as the starting point for everybody (the dashboard default, or a **template** for one device type or for all devices); everybody can still change it for themselves and press *Reset* to go back.

**The menu shows what you use.** Backups, Storage, Smart home, Vulnerabilities, DNS and Remote sites appear in the menu once a plugin of that kind is switched on or the page already has data; an administrator gets a *+ More features* link to the Plugin store. Direct links and search keep working.

### E-mail notifications

E-mail is a notification channel like the others.

1. Open **Settings → Alert channels & quiet hours** and press **Add channel**. The service is **E-mail (SMTP)** by default: enter your SMTP server, the security (STARTTLS, SSL/TLS or none; the port follows from it unless you set one), user name and password, the sender and one or more recipients (comma separated). Tick the events you want mails for.
2. Press **Add channel**, then **Send test** to check the settings. A failure is explained in plain words (wrong password, host not found, connection refused, ...).

After each scan Netlens sends **one digest mail** per channel listing what happened since the last one. A new channel starts from that moment: you never get a mail about the backlog. If the mail server is down, the events are kept and sent later. Quiet hours apply to e-mail too, and you can have several e-mail channels (for example one for the family).

You can switch the offline alerts off **per device** with the checkbox "Alert me when it goes offline" on the device page (useful for phones and laptops that come and go).

An installation that used the former separate **E-mail notifications** page has it converted to an e-mail channel automatically (same server, recipients and events); the old page address redirects to the channels page.

The SMTP password is stored encrypted (see *Stored passwords* below).

### Stored passwords

Passwords and tokens that Netlens has to remember (plugin credentials, the SMTP password, ntfy/Telegram/Discord/Pushover/webhook secrets) are stored **encrypted** (AES-256-GCM). User passwords are stored only as scrypt hashes, and sign-in sessions and API tokens only as SHA-256 hashes.

- The key is created on first start as `secret.key` in the data folder (readable only by the Netlens user). To keep it outside the data volume, set `NETLENS_SECRET_KEY` (64 hex characters, or 43 base64 characters, or any passphrase) and Netlens uses that instead.
- **Backups contain the encrypted values but not the key**, so a backup file that leaks does not leak your passwords. To restore a backup on another machine (or into a new, empty data folder) you need the key: **Settings → Backup & restore → Encryption key** lets an administrator on a direct local connection show it, and set a **recovery passphrase**. With a passphrase set, every backup carries the key wrapped with it (the passphrase itself is not stored; there is no way to get it back), and after a restore you enter the passphrase to unlock the passwords. Without the key or the passphrase Netlens keeps working and the affected passwords are simply empty and must be entered again; the dashboard says so.
- The first start after the update encrypts passwords that were stored in plain text and keeps one copy of the database as `netlens.db.pre-encryption` in the data folder (it still holds the old plain-text values; delete it once you have checked that everything works).
- What this protects against is a copy of the database or a backup falling into the wrong hands. It does not protect against someone who can read both the data folder and the key, or who is signed in as an administrator.

### Which device is behind which switch port

The device page of a switch (and of a router or access point) has a **Connected devices** card: a faceplate with one block per port (link, speed, the device on it) and a list of what is on the port you click. Where the links come from:

* **A switch plugin that reads the MAC table** (SNMP, MikroTik, UniFi, Omada...) reports the port of every client. This works on its own.
* **You say so**, for a switch that cannot tell (the TP-Link Easy Smart): open the device, *Settings → Network position*, choose the switch and type the port, or click a port on the switch's faceplate and connect a device to it. Several devices can share a port. A connection you set is never overwritten by a plugin; if the plugin reports something else, both are shown.
* **A device behind a second switch**: connect that device to the second switch and the second switch to the first. The port that leads there lists everything behind it.

The device also sits below the switch in the network map, and the map shows the port in the tooltip and side panel of the link.

A host that is connected with a **bond** (NIC teaming, LACP) over more than one port: tick the ports on the host's page under *Bonded connection* (see *Bonded connections*). The ports are then marked with the host and the bond on the switch's page, and a lost link is reported.

### Bonded connections (NIC teaming, LACP)

A bond shows up as one network card with one MAC address, so a scan cannot see that one of its cables went down: the host stays online, with less redundancy. Tell Netlens which switch ports carry the bond and it reports a lost link.

- **Set it up on the host's page** (*Network* tab, **Bonded connection**): pick the switch, tick the two or more ports the bond's cables are plugged into, give the group a name and add it. The switch has to be one that a plugin reads (for example TP-Link Easy Smart, Omada, UniFi, OpenWrt or SNMP), because the state of its ports comes from there. A port can belong to one group, a group has 2 to 16 ports on one switch, and a host can have more than one group.
- **What you get:** `link_degraded` ("Bond0: 1 of 2 links up; no link on port 1") when a member loses its link or all of them do, and `link_recovered` when all are up again. The dashboard lists a bond that lost a link under *needs attention* (a warning; a problem when every link is down) until it is back, and the assistant can answer "did a bond lose a link?".
- **Alerts:** choose the two events under *Settings → Alert channels*. They are ordinary warnings, so quiet hours hold them back (only the critical kinds break through); a channel only hears events from the moment it is set to include them.
- **On the switch:** the ports of the bond are marked on the switch's own page: in *Switch ports* the *Connected* column names the host and the bond, and in *Connected devices* the port shows the host with "(bond)".
- **Unknown instead of a guess:** a switch that has not reported for 30 minutes makes the state *unknown* and nothing is claimed.
- **API:** `GET /api/link-groups` (optionally `?device_id=`) lists the groups with the live state of their members; `POST`, `PATCH` and `DELETE /api/link-groups` change them. The assistant has `get_link_groups` (MCP).

To see the link state from the host itself as well, use the *Link down* alert (next section).

### Link-down alerts for monitored hosts

The health limit **Link down** (*Monitoring → Health → When to warn*) raises a warning when an interface of a monitored host loses its link: a cable pulled out of a bond, a lost uplink. Netlens reads the link of every interface of a host with an SNMP monitor, and with an SSH monitor of a Linux host (the carrier of each interface).

- **Off by default.** A switch has ports with nothing plugged in, and each would raise an alert. Switch it on in general, or for one host: on the host's *Health monitoring* card, *Limits for this device* has **Alert when a link goes down** and **Interfaces to watch**.
- **Name the interfaces that matter**, separated by commas, for example `eno1, eno2` for the cards of a bond (names match in any case). Empty means every interface of the host.
- **The alert** is a normal health warning ("nas: the link of eno2 is down") through your alert channels, with "is up again" when it recovers; it appears on the dashboard while it lasts. It needs two readings in a row, like the other limits.
- Together with *Bonded connections* this checks both sides: the host says which of its interfaces lost the link, the switch says which port.

### Network cards: two MAC addresses, one host

A host with two network cards shows up as two devices, one per MAC address. On either device's page, **Network cards** links them as one machine.

- The main device lists its cards with their state and address, and "2 of 2 network cards answering"; the card says whose it is, with an *Unlink* button.
- **DNS** registers the host's own name only. A card with a DNS name of its own, or set to *Always register*, is still registered.
- **Counts:** a linked card is not counted as another device in the totals, the online count, the new-device counts, the daily history and the reports (it is counted as a network card).
- **Monitoring:** each card is still monitored by itself, so a card that stops answering is still reported.
- A card of a card is a card of the main host, and a host that becomes a card takes its own cards along. Deleting the main device frees its cards.

A host with one card and several addresses is a different case: see *Several addresses on one network card*.

### Several addresses on one network card

A device can answer on more than one address with the same MAC address: a fixed address next to a DHCP lease, a virtual or failover address, a container image that also asks for a lease. Netlens keeps one entry per MAC address with one **primary address** (what monitoring, DNS and the device list use), and used to let that address follow whichever address the last host of a scan had: the entry "changed" its address at every scan, the history filled with address changes and a DNS record could move back and forth.

- **How it is detected.** Netlens counts the addresses a MAC answers on in every scan. After three scans in a row with two or more, the device is in *several-address mode*. A lease that is handed over (the old and the new address answering together for a scan or two) never gets there and is reported as before, and a lost probe does not end the mode (it takes several single-address scans).
- **In that mode** the primary address stays where it is while that address still answers (or answered in the last 15 minutes), so nothing is reported and DNS stays put. When it really stops answering, the primary moves and `ip_changed` is raised as always. A device that really alternates between addresses, never two at once, is still reported on every change.
- **On the device page**, *Addresses* has **Several addresses on purpose** (it is meant to be like this: Investigate says so instead of warning, and the other addresses are not reported as changes) and **Address to use** (the address Netlens and DNS use while it answers; if it stops answering, Netlens follows the device and the Investigate result says so).
- **Investigate** (the *Stability* section of the uptime card) names the addresses, the MAC and the likely cause (usually DHCP plus a fixed address, and where in the guest or the router to look) when it finds a device like this that is not marked as on purpose.

### Known and unknown devices

Every device is either **known** (you recognise it) or **unknown**. Devices that exist when you upgrade are all marked known, so nothing changes at first; every device found afterwards starts as unknown, is tagged *unknown* in the Devices list, and its "new device" alert says so. Tick **Known device** on a device's page, or use **Trust all unknown** on the Devices page (it asks first). The Devices page can filter on *Unknown only*, and the Statistics page, the summary API and Home Assistant count them. Netlens also logs an **IP reused** event when an address that another device used in the last day is now used by a different one.

### Device identification

Netlens works out a device's name and type from everything it can see, in this order of trust: reverse DNS, the device's own **UPnP** description (name, make, model, kind of device), **mDNS** names (including the friendly name of casting devices) and service types (printers, AirPlay, Chromecast, HomeKit, cameras...), the **name your router** shows for it (from a topology plugin), and words in the name (`iphone`, `shelly1-...`, `laserjet`, `desktop-...`, `esxi`). Only the first part of a name counts (a domain such as `tv.example.com` says nothing), and an SSDP product token such as "Linux" is never used as a name. Discovery hints are kept per device, so a device keeps its type when a later scan does not hear from it again.

**Manufacturer.** The vendor comes from nmap, else from the **IEEE registry** (a copy of about 54,000 registrations ships with Netlens and is refreshed from the IEEE website every month; *Settings → Scan performance → Manufacturer database* shows its age and has an *Update now* button), else from a table of virtual-machine and container prefixes (Proxmox, QEMU/KVM, Incus, LXD, Docker, VMware, VirtualBox, Hyper-V). Addresses with the "locally administered" bit are not assigned to any manufacturer: phones use them as **private Wi-Fi addresses**, and the Devices page says *Private address* instead of *Unknown* (the name, the DHCP request and mDNS are the only ways to recognise such a device).

**Type.** Instead of "the first rule that matches wins", Netlens weighs every clue: strong discovery hints (mDNS printer services, UPnP gateway), words in the device's name, nmap's own class of the matched operating system (`webcam`, `printer`, `media device`, `game console`...), product words in nmap's OS name (*Vimtag CP3 PTZ camera*, *Silicondust HDHomeRun*), the manufacturer, open ports and the operating system family. A printer called `hp-laserjet` stays a printer even when nmap guesses Android, and a camera whose OS name says camera is not a server because SSH is open. nmap's product-style guesses (its device class and names like "HP LaserJet") only count when nmap is at least 90 % sure, because below that they are often wrong (TP-Link switches matched as a TV tuner). nmap's class is now remembered between scans, so a quick scan classifies a device the same way as the deep scan did. There are new types besides router, switch, access point, server, computer, phone, printer, IoT, camera, NAS and virtual machine: **tablet, TV / media, speaker, game console and appliance**. A type you set by hand always wins. After an update, Netlens re-applies its rules to the devices it already knows, so the effect shows at once.

**More evidence.** Three optional sources add to the clues above, all shown on the device page under **Why this type?** (every clue with its weight; the strongest decides):

- **Identification scripts** (*Settings → Scan performance*, off by default): a deep scan also runs nmap's read-only `http-title`, `ssl-cert`, `nbstat`, `smb-os-discovery`, `upnp-info` and `banner` scripts with a 15 second limit per script. They give the exact Windows version and computer name, the owner of a certificate (*Synology Inc.*), a web page title and a UPnP model. A deep scan takes longer.
- **Your router or controller.** A topology plugin may report a client's `vendor`, `os`, `model` and `device_type` (see the plugin guide). The ASUS plugin passes the DHCP vendor class that the router has seen (`MSFT 5.0` is Windows, `android-dhcp-13` is Android) and its printer flag. These count less than a clear name or a scan.
- **Passive listening** (*Settings → Scan performance*, on by default when the container has `NET_RAW`, which the compose files give it): Netlens reads DHCP requests, mDNS announcements and UPnP notifications that reach it, and sends nothing. A device asking for an address tells its name and its operating system (by its DHCP vendor class and the order of the options it asks for), so a phone with a private Wi-Fi address, which has no open ports, still gets a name and a type. It only hears its own network segment, and only the interface the container's multicast traffic arrives on.

**Learning from you.** When two or more devices of the same manufacturer were set to the same type by hand (and hardly any to another), Netlens applies that type to the manufacturer's other devices that have no manual type, and says so under *Why this type?*.

### Installing Netlens as an app

Behind HTTPS (see the HTTPS section; plain `http://` only works on `localhost`) your browser offers **Install** (Chrome, Edge) or **Add to Home Screen** (Safari, Chrome on Android). Netlens then opens in its own window with its own icon. Only the public interface files are cached, to open faster and to show the app frame when the server is unreachable: data, share links and metrics are never cached and always need a login. If something looks stale, reload once or clear the site data.

### Wi-Fi details

When a topology plugin reports the signal of Wi-Fi clients (the ASUS plugin does), Netlens stores one sample per scan for 14 days. The device page then shows a **Wi-Fi** card with the signal (excellent / good / fair / weak), node, band, link rate, a 24 hour signal chart and the last moves between nodes. A client that changes node logs a **Wi-Fi move** event. The Statistics page adds a Wi-Fi group (signal quality, weakest clients, moves in 7 days).

### Service checks

**Services** (side menu) watches things a ping cannot: an **HTTP(S) page** (any status 200-399, a chosen status, or text that must appear), a **TCP port**, or a **DNS lookup** against a chosen server (optionally with the address it must return). Pick the interval (15 seconds to a day) and the time-out, optionally attach it to a device, and see a heartbeat bar, 24 hour uptime and response time per check. A **certificate** check reads what a TLS service presents and goes down when fewer than the chosen number of days are left; a **process** check asks a device with health monitoring (below) whether a program or service runs. A state change needs two identical results in a row (one lost packet is not an outage) and logs a **Service down / up** event, which goes to e-mail and the notification channels. A check can be run on demand, paused and edited; HTTPS certificates are not verified (devices on a LAN usually have self-signed ones). Results are kept for 30 days. Click a line to see its history graph, the same as the *Graph* button. Under the checks, the **Plugins** that are switched on are listed in the same style: a heartbeat bar of their latest syncs (red = a sync that failed, often because the system it talks to did not answer), the share of good syncs in 24 hours, how long a sync takes and when it last ran, with the same graph when you click a line. That shows a slow or unreachable system apart from a broken plugin, and *Ask your network* can answer "how are the plugins doing?" from the same data.

### Performance graphs and health monitoring

Netlens keeps a time series of what it measures in its own small database file, `metrics.db`, next to `netlens.db`: the response time and availability of every device (from the scans) and of every service check. Full detail is kept for 7 days, 5-minute values for 90 days and hourly values (lowest, average, highest) for 2 years, so a graph can show anything from 6 hours to a year. A backup carries a trimmed copy of it (the last day in full, 14 days at 5 minutes and all the hourly values), so a restore brings the graphs and the growth trend back; the first start after an update fills it from the uptime history that already exists.

**Health monitoring** adds what a ping cannot tell you. On a device's page choose *Set up health monitoring* and pick how to ask it:

| Method | For | Reads |
| --- | --- | --- |
| **SNMP** v1, v2c and **v3** | switches, routers, NAS boxes, printers, UPS units, Windows with the SNMP service, Linux with `snmpd` | processor, memory, swap, disks (used and free), traffic, load, errors and link state per interface (port), temperatures (net-snmp and the standard sensor table), fan speeds and fan or power-supply failures, voltages, uptime, printer supplies, UPS battery, runtime and load (standard UPS data, plus APC and MikroTik specifics) |
| **SSH** | Linux and other systems with `/proc` | processor, load, memory, swap, disks, traffic per interface, temperatures, uptime |
| **WinRM** | Windows computers (any edition with Windows Remote Management, which Windows can switch on with one command) | the same readings as SSH to Windows, over WinRM with HTTPS (port 5986), NTLM or Basic login. One fixed, read-only PowerShell script; the form shows the lines that switch WinRM over HTTPS on |
| **SSH to Windows** | Windows 10/11 and Server 2019+ with the OpenSSH server (an optional Windows feature) | processor, memory, swap, disks, traffic per adapter, uptime. Netlens recognises Windows by itself and runs one read-only PowerShell command; nothing is installed |

Nothing is installed on the device and only read requests are sent: SNMP `GET` / `GETNEXT` / `GETBULK`, or one short shell command over SSH that reads `/proc`, `/sys` and `df`. An ordinary (non-root) SSH account is enough. The SSH host key is remembered the first time and shared with the web terminal. The login is stored encrypted (see *Stored passwords*). *Test* shows what the device answers before you save. Windows can be read through WinRM (built in), through its OpenSSH server, or through the SNMP service; there is no agent. The step-by-step setup of a low-privilege Windows account (groups and WMI rights) is in [WINDOWS-MONITORING.md](WINDOWS-MONITORING.md). **SNMPv3** uses a user name with authentication (MD5, SHA, SHA-256, SHA-512) and optionally encryption (AES or DES); create a read-only user on the device.

**Warnings**: a reading has to stay past its limit for a few rounds in a row (processor 5, others 2-3) before anything is said, so a short peak is not an alarm. Defaults: processor 90 / 98 %, memory 90 / 97 %, disk 85 / 95 % full, temperature 80 / 90 °C, printer supplies and UPS battery below 15 / 5 % and 50 / 25 %, and a UPS running on battery. Change them on **Monitoring → Health**, or for one device only on its Health tab under *Limits for this device* (a NAS that runs at 90 % by design). Switch ports also get *Port busy* (85 / 95 % of the link speed) and *Port errors* (1 / 10 per second) limits. The events *Health warning*, *Health critical* and *Health normal* go through the notification channels, respect maintenance windows, and show on the dashboard. `/metrics` carries the readings as `netlens_host_*`.

**Storage health.** A degraded or failed disk set raises a warning or a critical alert (*Storage problem*): Linux software RAID (`/proc/mdstat`) and ZFS pools (`zpool`) over SSH, the physical disks of Windows over WinRM or SSH, and the RAID groups and disks (with temperatures) of a Synology over SNMP. The device's Health tab shows a *Storage* tile. SMART values are not read, because they need root on the host.

**Ports.** A switch (or any device with three or more interfaces) gets a *Ports* table on its Health tab with the link state, traffic in and out, how full the link is and errors; click a port for its graphs. A cable that is unplugged shows as *down* without an alarm; ports that were switched off on purpose are left out.

**Running out soon.** From the growth of the last weeks Netlens works out when each monitored disk will be full (a steady disk gets no date, one big file is not a trend, and a disk needs three days of history first). The dashboard card *Running out soon* lists them, and a notification (*Disk filling up*, *Disk almost full*) is sent once when a disk is on course to fill within 14 days (3 days for the critical one). The 14 days can be changed with the setting `forecast.alert_days`.

**Dashboard.** The *Health* card shows a heat-map with one tile per monitored device (coloured by its worst level, with bars for processor, memory and the fullest disk); with more than 24 devices the healthy ones shrink to small squares.

### Reports

**Analysis → Reports** has two things. The **weekly report** is a summary in plain language of the last seven days: what was down and for how long, health readings past a limit, disks that are filling up, new devices and silent remote sites. Switch it on there, choose the day and hour (the time of the server) and tick *Weekly report* on the notification channels that should get it (Settings → Notifications); *Send it now* tries it. The **monthly availability report** lists every device and service for a calendar month with its availability, number of outages, longest outage and time down; print it or download it as a CSV file. Both reports can be limited to your **always-on devices**: the weekly report has a *Covers* choice and tick boxes for its parts (service checks, new devices, health readings, disks filling up, remote sites), the monthly report a filter bar (always-on devices only, services on or off, one group, only what had an outage, and an availability *target* in percent that marks everything below it), and the CSV download follows the filter. *More report settings* (admins) hold how many items the text lists, whether to leave out the time of planned maintenance windows, **business hours** (days and hours on the server's clock, to count only those), and a **monthly report** that is sent on a day you choose to the channels that tick *Monthly report*. A device can be left out of both reports with *Leave out of reports* on its edit form. The weekly report can open with a short summary (switch it, and the model that may word it, under *Summary*; see [Insights](#insights)), and the **AI report** tab explains what happened and how it connects (see [AI report](#ai-report)).

### Remote sites

Netlens can watch more than one network. Run a Netlens at each location (a branch office, a holiday house, a customer) and let them report to one **central** Netlens:

1. On the central Netlens open **Network → Remote sites → Add a remote site**, give the location a name and copy the token (it is shown once; only a hash of it is kept).
2. On the Netlens at that location open **Settings → Report to a central Netlens**, enter the address of the central Netlens and the token, switch it on and press *Send a report now*.

The remote Netlens keeps working on its own (scans, checks, health monitoring, its own alerts) and sends a report every minute: its devices, service checks, health problems and the measurements made since the last report. **The connection always goes out from the remote site**, so nothing there has to be reachable from outside; across the internet the central Netlens should be reachable over `https://` (a plain `http://` address is accepted for a server on your own network, for example through a VPN). The token is the only credential: a new one can be made at any time, which locks the old one out.

**Open a site with the same pages as at the site itself.** On the remote Netlens tick *Let the central Netlens show this site* (Settings → Report to a central Netlens). The central Netlens then has a **site selector** in the top bar (administrators, once a site allows it): choose a site and every page (dashboard, devices and their pages with graphs, ports, applications, statistics, map, uptime, events...) shows that site's own data, with a banner saying which site you are looking at; *Back to this site* returns. It is **live and read only**, and nothing is copied: the remote Netlens keeps one request open to the central one, the pages ask the site through it and the site answers from its own data, so the connection still always goes out from the remote site. Settings, accounts, backups, the licence and other secrets are never shown this way, and the site is only visible while it is running and connected (the selector says *not connected*). The central Netlens and the site should run the same version, or newer pages may ask for something an older site does not have. The older overview of a site (devices, checks, health) keeps working without this, also when the site is off.

The central Netlens keeps the remote devices apart from its own (two sites may use the same address range). Each site shows its devices, service checks and health problems with graphs of their history, and raises alerts through the notification channels: a device offline or new, a service down, a health problem, and **a site that stops reporting** (until it reports again its devices are shown as not watched rather than all offline). Alerts also appear on the dashboard and in Prometheus (`netlens_remote_site_*`).

**Managing a site from the central Netlens.** On the page of a site, *Managed from here* lets you set up service checks and health monitors that run at the remote location (on its own network). The remote Netlens only accepts this when you tick *Accept configuration and commands from the central Netlens* in its **Settings → Report to a central Netlens**; what it receives is marked as managed from the central Netlens and cannot be edited there. The logins are stored encrypted on both sides and travel in the reply to the site's report, so use `https://` or a VPN. What a remote site shows is limited to what it chose to report: names, addresses, MAC addresses, vendors, ports and measurements, never passwords.

**Scan now, snooze and the site's own log.** With the same tick box a site also takes commands: *Scan now* on the page of a site asks the remote Netlens to scan its network (it starts with the site's next report, so within a minute). *Snooze* on that page holds back all alerts of the site for an hour to a week, for planned work at that location; the events are still recorded, marked as snoozed. The page also lists the recent events of the site, and warns when the clock of the remote machine is more than two minutes off from the central one (graphs would be shifted). The remote Netlens shows the same warning on its Settings page.

**Removing a site.** *Remove* on the page of a site deletes the site, its devices and checks, the graph history of both, its snooze, the configuration and commands waiting for it, and takes it out of maintenance windows and customer logins (a customer login that only saw that site is disabled, so it never turns into an unlimited one). You choose whether the alerts raised about the site stay in the history (the default) or go too, and Netlens tells you what it removed. Switch off *Report to a central Netlens* on the remote side, or it keeps trying with the old token. Anything that could still be left behind (for example after a crash) is found by **Settings → Database → Clean up leftovers**.

**Managed checks can be edited**: *Edit* next to a check or monitor in *Managed from here* changes its address, port, interval or alerts, without losing the saved login.

**A central Netlens with a self-signed certificate.** Tick *Trust the certificate of the central Netlens* in **Settings → Report to a central Netlens**: Netlens remembers the fingerprint of the certificate it sees when you save, shows it so you can compare it, and from then on accepts exactly that certificate and nothing else. If the certificate is replaced, reports stop with a clear message until you trust the new one. With a normal certificate (Let's Encrypt, a reverse proxy) leave it off.

**Maintenance windows and customer logins cover sites.** A maintenance window can cover chosen remote sites (everything about them is held back during the window, including a site that stops reporting; if it is still silent when the window ends you get the normal alert). A viewer can be limited to chosen remote sites (**Settings → Users & tokens → Limit to sites**, business feature): a customer then signs in and sees only their own sites, with graphs, checks, events and the monthly availability, and nothing else.

**Alerts and retention per site.** Under *Alerts and retention of this site* (on the page of a site) you choose which devices raise "went offline" and "back online": the always-on devices when the site marks any and otherwise all (the default), only the always-on devices, all devices, or none. *Mute* in the device list silences a single device. Service checks, health problems and a silent site are always announced. You can also choose how long the history of that site is kept here (30 days to 2 years, or the general retention of Settings → Database); older graph points and alerts of that site are removed by the weekly upkeep.

**When the central Netlens cannot be reached.** A remote Netlens that has failed to report for 10 minutes raises an event on its own notification channels (*This Netlens cannot reach its central Netlens*, with the reason) and another when the link works again, so somebody at that location hears of it. It keeps scanning and alerting on its own meanwhile. A short break that mends itself says nothing.

**Everything of a site on one page.** Besides the devices, checks and health, the page of a site shows the last scan, the backups and the monitored devices of that location, the details of each device (address, system, open ports, first seen) with its graphs, and **Availability per month**: pick a month and see, per device and per check, the availability, the number and length of outages and the time down, for all devices or only the always-on ones, with a CSV download. The figures come from the history the site reported (every 5 minutes for the last 90 days, hourly before that); time in which the site did not report at all is not counted but is listed. **A remote site raises offline alerts only for its always-on devices** as soon as it has marked any (phones and tablets would otherwise bury the real problems); new devices, failing checks and health problems are announced as before.

### Maintenance windows

**Settings → Maintenance windows** tells Netlens when devices are expected to be unreachable (a mesh node that reboots every night, a planned update). A window covers everything, some groups or chosen devices (optionally the devices behind them, which go down with them) and runs weekly on chosen days between two times (an end before the start runs past midnight) or once, in your time zone. While it is active, the *offline*, *online* and *service down/up* events of covered devices are still recorded, but marked with the window's name and left out of e-mail and notification channels. A device that is still offline when its window ends is reported then. Devices show an *In maintenance* badge, and the **Maintenance…** menu on a device page starts a window for 30 minutes to 24 hours. The events API has a `maintenance` field on held-back events.

### Notification channels and quiet hours

**Settings → Alert channels & quiet hours** sends alerts by **e-mail** and to **ntfy**, **Telegram**, **Discord**, **Pushover** or any **webhook** (a JSON POST, which works with Home Assistant webhooks, n8n and Node-RED). Each channel chooses the events it wants (new unknown device, device offline or back, service down or recovered, new open port, IP change, IP reused, OS change, Wi-Fi move, scan time-out), has its own *Send test* button, and keeps its own place in the event log: a channel that fails catches up later without disturbing the others, and error messages never contain tokens. **Quiet hours** hold messages back and deliver them afterwards as one digest (a service going down can still break through). Tokens are stored in the database like the SMTP password.

### Escalation and on-call schedules

*(Escalation is part of every licence and the free trial; on-call schedules are part of the Small business and Enterprise editions.)* **Settings → Escalation** sends an alert on to other channels when nobody acknowledges it: after 15 minutes tell the first person, after 45 minutes the team. It follows the serious events and stops when somebody acknowledges the alert or the problem has gone. **Speed by importance** sets how fast each importance escalates, as a percentage of the level times (critical 50% by default, so twice as fast; normal 100%; low empty, which means never). A problem on something marked critical is always followed, whatever events you chose.

**Settings → On-call schedule** says who is notified, by day and hour. Add the **people** (each with the alert channels that reach them), the **shifts** (days of the week and hours, an end before the start runs past midnight, and who shares the shift, taking turns every week or every day or all being on call), **overrides** for swaps and holidays (a person, from and until, which win over the shifts) and a **fallback** for the hours no shift covers. All times are local time in the schedule's time zone. The card shows who is on call now and the shifts of the coming week. In a level of the escalation policy choose **Whoever is on call**: the alert goes to the channels of the people on call at that moment. When nobody is on call and there is no fallback, the alert stays open and the next round looks again.

**Quiet hours per person.** A channel can have **its own quiet hours** (the channel form, *Own quiet hours*): they replace the general quiet hours for that channel only, so one person's sleep is respected without silencing the rest. Make a channel per person. Held messages arrive as one digest afterwards, and a service going down can still break through (switchable).

### Prometheus and Grafana

`GET /metrics` (an API token from Settings → Users & tokens, as a Bearer token; a viewer's token is enough) exposes Prometheus metrics: device presence and last seen, devices by state, uptime ratio, open ports, scan duration/hosts/last success per kind, events by kind, plugin health, service check state and response time, Wi-Fi signal per client, devices by type and group, how many devices are still unknown or hidden behind a private address, flapping devices, backup result and age, DHCP servers (trusted or not), passive listening activity, reverse proxy sites and the days left on each certificate they use (`netlens_certificate_days_left`), the latest internet speed test (`netlens_speedtest_download_bits_per_second` and friends), containers with a newer image available, database size and a `netlens_problem` flag. Per-interface traffic, utilisation, errors and link state come with every device that has an SNMP or SSH health monitor (`netlens_host_interface_*`, `netlens_host_receive_bits_per_second`). `contrib/grafana/netlens-dashboard.json` is a ready-made Grafana dashboard (see `contrib/grafana/README.md`). `contrib/prometheus/prometheus.yml` has a scrape job and alert rule examples; `contrib/grafana/netlens-dashboard.json` is a dashboard you can import in Grafana.

### Statistics

The **Statistics** page (side menu) shows what Netlens knows, in groups: *History* (devices online per hour or day, devices over time, events per day), *What is on the network* (by type, group, vendor, operating system, subnet, wired versus Wi-Fi and clients per mesh node when a router plugin is on), *How well Netlens knows its devices* (devices of unknown type, with a private address, without manufacturer, name or operating system, set by hand or scanned gently, and what passive listening has heard), *Availability* (network uptime 24 h/7 d/30 d, least and most reliable devices, flapping devices, who has been offline longest, slowest responders), *Ports and services* (counts only: open ports, most common ports and services, devices with the most open ports, newly opened ports), *Network structure* (depth, busiest parents, where the hierarchy comes from, guests per hypervisor host), *Scans* (counts, median/95th percentile/longest duration per kind, hosts found per scan, host timeouts), *Applications* (when a router plugin reports its traffic analyser, like the ASUS Traffic Analyzer or the Omada DPI figures (switched off until you turn them on under **Settings → Traffic statistics**, because in some countries that kind of data may not be collected; switching it off deletes what was stored; a device's own **Network** tab then shows which applications it used): top applications, top categories, top devices and traffic per day; the applications are grouped into categories by a shipped list and by your own rules (`*.example.com` or a word), and under **Settings → Traffic statistics** you choose what is kept: names with their category, or categories only (no application or domain name is stored), and you can show a whole category, such as Adult or Social media, under another label such as "Others", for privacy. Those choices rewrite what is already stored, which cannot be undone), *Events* and *System* (version, database and schema, manufacturer registry, backups, DHCP servers, plugin health). A row of buttons under the title jumps to every group (it stays in view while you scroll and highlights where you are), and a refresh keeps your place on the page. The period buttons (24 hours to 90 days) set the window of the history, scan and event groups and are remembered per browser; the page refreshes itself every minute.

The history charts use the uptime checks (kept 90 days) and a **daily snapshot** (devices, online, new devices, open ports, events, scans) that Netlens stores after every scan and keeps for 400 days, so "devices over time" fills in as the days go by. The data comes from `GET /api/stats?range=7d` (24h, 7d, 30d or 90d). `GET /api/stats/summary` is a small, versioned document (`api: 1`) with the headline numbers, scan state, plugin health, a `problem` flag and a compact device list; it is what the Home Assistant integration polls (it also carries flapping devices, the identification counts, the backup result, DHCP servers, DNS registration, container health and passive listening). Both answers are cached for 30 seconds. `GET /api/events?since_id=<id>` returns only events newer than an id.

### Scheduled backups

**Settings → Backup & restore** can make a backup by itself: every 6 hours to every week, keeping the newest 1 to 60 copies in the `backups` folder of the data directory (readable only by Netlens). The page lists them with *Download*, *Restore* and *Delete* and has a *Back up now* button. A failed backup is retried after an hour, shows in the card and raises a **Backup failed** event that the notification channels can send. The copies live on the same disk as the database, so download one now and then as well. A backup holds everything, including saved passwords, users, share links and the plugins.

### Port baselines

On a device page, **Accept as normal** stores the device's current open ports as its baseline (**Set baselines** on the Devices page does it for all devices without one; devices that have none are never judged). From then on a new port logs **Unexpected port** (instead of *Port opened*), a baseline port that disappears logs **Baseline port gone**, and the device page and Devices list show the difference. Closed ports are noticed by deep scans, which list a port that vanished as **Port closed**. These events go to the notification channels like any other (Unexpected port and Baseline port gone are on for new channels).

### Wake-on-LAN, ping and traceroute

The device page has **Wake** (a Wake-on-LAN magic packet to the device's MAC address, sent to the broadcast address and to the /24 of its IP; the device must have Wake-on-LAN switched on), **Ping** (does it answer now, and how fast) and **Trace** (the hops from Netlens to the device). Ping and trace go through nmap and only accept private addresses.

### Users and API tokens

New installs have no shared token: you create the first administrator in the [first-start wizard](#first-start). **Settings → Users & tokens** adds more named users: an **administrator** can do everything, a **viewer** can look at the map, devices, hierarchy, statistics, uptime and services but cannot change anything, open the terminal, read settings, exports or backups, or see credentials. The **last administrator** is protected: the web interface refuses to change its role, disable it or delete it while no other enabled administrator exists (the buttons are greyed out and say why), so you cannot lock yourself out; make someone else an administrator first. (The only way back from a lockout is the command line, see *Forgot the password?*.) Passwords need at least 8 characters; changing one (Settings → Account, or by an administrator) ends that user's other logins. A forgotten password is fixed from the device that runs Netlens with `docker exec -it netlens python -m app.cli reset-password <user>`.

**Access token (older installs):** if `NETLENS_TOKEN` is set in the container's environment, it keeps signing in as administrator (login dialog: the sign-in asks for a user name and password first; choose "Sign in with the access token instead") and the first-start wizard does not appear. Remove it once you have an administrator account of your own; the Users page reminds you.

An administrator can create **API tokens** for a user (shown once). They are Bearer tokens that act with the role of their user, for scripts, Prometheus (`/metrics`) and the Home Assistant integration; a viewer's token is enough for those because they only read. To be sure a token can never change anything, tick **read-only** when you create it: it then only reads, even when its user is an administrator. The [API reference](https://www.codeshrimp.com/docs/netlens/using-netlens/api-reference/) lists every endpoint.

### Second factor (authenticator app)

Free in every edition. A user with a local account can add a **second factor**: after the password, Netlens asks for a 6-digit code from the user's own authenticator app (Google or Microsoft Authenticator, Authy, 1Password, a hardware token ...). **Netlens is not a TOTP provider**: it only checks codes made by the standard algorithm (RFC 6238, tested against the RFC's own test values), so nothing is installed or paid for on Netlens's side and the user keeps the authenticator they already use.

Set it up under **Settings → Account → Second factor**: enter your password, scan the QR code (or type the key), enter the code it shows, and keep the **ten recovery codes** that appear once. Optional, per user; a user who has it sees a **2FA** mark in *Users & tokens*.

How it is kept safe: the secret is stored **encrypted** with the same key as the other secrets and shown only at set-up; a code works **once** (an observed code cannot be replayed); between the password and the code there is no session, only a single-use challenge that ends after five wrong codes or five minutes; wrong codes count towards the same limits and alarms as wrong passwords, and a correct password does not reset them; recovery codes are stored only as hashes and work once, and signing in with one raises an event so a lost authenticator is noticed. Removing the factor or making new recovery codes needs the password and a code.

If the authenticator **and** the recovery codes are lost: `docker exec -it netlens python -m app.cli reset-totp <user>` (needs access to the container, like a password reset; there is deliberately no reset by e-mail). People who sign in through **single sign-on** use their identity provider's own second factor. The access token and API tokens are not interactive and have no second factor.

### Security keys and passkeys (Enterprise)

**Settings → Account → Security keys and passkeys.** A hardware key (YubiKey and similar) or a **passkey** on a phone or laptop can be the second factor after the password, next to or instead of an authenticator app. Unlike a typed code, a key signs a message that names the website it was asked by, so a look-alike page gets nothing it can use: this is the **phishing resistance** that codes cannot give. Netlens keeps only the public key; a stolen database holds nothing that can sign in.

- **Adding a key** needs the password again and the Enterprise edition (or the free trial). Up to ten keys per account. The first factor you set up also gives you **ten recovery codes** (shown once), the way back in if the key is lost; they work at the sign-in code step like the codes of an authenticator app. **Keys that exist keep working when a licence ends**, and removing one is always allowed (with the password).
- **Signing in:** after the password the browser asks for the key. A failed try gets a new request; five wrong answers end the sign-in. The signature counter is checked: a key whose counter goes backwards (a possible copy) is refused.
- **Step-up confirmation** of privileged actions (see above) uses the key too, with "use a code instead" when you also have an authenticator app. Resetting someone's second factor (an administrator, or `python -m app.cli reset-totp <user>`) removes their keys as well.
- **The policy** "require a second factor" counts a key like an authenticator app, and a break-glass account may use a key.
- **It needs https.** Browsers offer security keys only on pages served over https (and on localhost); a plain `http://192.168…` address cannot use them and the page says so. Netlens takes the web site's name from the `Host` header and compares it with the page's origin, so a reverse proxy must pass the original `Host` (`proxy_set_header Host $host;`). No attestation is requested, so any key or passkey works and nothing about its make is stored.
- Supported: ES256, RS256 and Ed25519 keys (what YubiKeys, Windows Hello, Touch ID and phones use).

### Sign-in security: requiring a second factor, session limits, step-up

**Settings → Sign-in security** (administrators). A second factor itself is free for every user (see above); the policy around it is for organisations.

- **Require a second factor** (Small business and Enterprise editions, and the free trial): nobody, administrators, administrators and operators, or everyone. When the policy is switched on a **grace period** (default 14 days, also counted from the day an account is made) lets users set it up; a banner reminds them. After that a user without a second factor can sign in but only the *Account* page opens, until it is set up: every other request, including the terminal and the credential store, is refused. People who sign in through **single sign-on** are not asked (their identity provider does it), and API tokens are not interactive. An administrator can **reset** another user's second factor (Users & tokens → *Reset 2FA*): they prove who they are first (a code from their own authenticator, or their password if they have none), the user's sessions end, an event is raised and the audit log says who did it.
- **Session limits** (Enterprise edition and the free trial): sign out after N minutes without activity, sign out N hours after signing in whatever happens, and keep only the newest N sessions of a user. By default a session lasts 30 days with no idle limit; the limits are off until you set them (30 minutes idle and 12 hours are common). An administrator can see and end the sessions of other users (Users & tokens → *Sessions*).
- **Your own sessions** (every edition): Settings → Account shows where you are signed in (browser, address, how you proved who you are, when) and lets you end any other session, or all of them. The session list never shows the secret of a session.
- **Step-up confirmation for privileged actions** (Enterprise edition and the free trial): switch it on and the actions that matter ask for a **fresh confirmation**, default valid for 10 minutes: opening a terminal or remote session, anything in the credential store, users, API tokens, single sign-on, plugins, host set-up, backups and restore, remediation rules, remote-site commands, the host-agent settings, and reading the master key. A person confirms with a **code** from their authenticator (or a recovery code), with their **password** if they have no second factor, or with a **fresh sign-in at the identity provider** if they signed in through single sign-on (Netlens asks for `prompt=login` and a recent `auth_time`). The interface asks once and repeats what you were doing. **The access token and API tokens cannot confirm, so they are refused** for these actions (`403`): there is nobody to ask, which is the point. Enabling it needs at least one administrator account. A test walks every route of the application and fails when a route that touches secrets, accounts, remote access or code execution is neither on the privileged list nor on the short, documented list of exceptions (`app/stepup.py`).
- **The access token (`NETLENS_TOKEN`)** (Enterprise): allowed, only from the local network, or switched off. It signs in as administrator with no user name and no second factor, so once somebody has a second factor the dashboard says to remove it from the container's environment. Switching it off needs an administrator account.
- **Password sign-in and break-glass accounts** (Enterprise): with single sign-on set up, limit password sign-in to **break-glass accounts**: local administrators that you mark in Users & tokens, that must have a second factor, and whose every use raises a *critical* event and an audit line. They are the way in when the identity provider fails. Netlens refuses to limit password sign-in until one exists.
- **API tokens** (Enterprise): a longest life for new tokens (they get it by default), and a list of addresses or networks a token may be used from; both are shown in the token list. An expired token, or a token used from another address, is refused.
- **A setting stays in force when a licence ends.** Only changing it needs the edition; a lapsing licence never weakens security.

### Logins from your privileged-access system (Enterprise)

A stored login (Settings → Credentials) can be of kind **PAM**: Netlens keeps where the secret lives and how it signs in to your vault, and asks the vault each time a terminal, remote desktop, monitor, probe or host set-up needs it. No copy is kept; if the vault refuses or cannot be reached the use does not happen. HashiCorp Vault and OpenBao (KV 1 and 2, AppRole or token) are supported and tested; a login can require a reason from the person using it; every check-out is one audit line without the secret. Set-up, policy examples and troubleshooting are in [PAM.md](PAM.md).

### Tamper-evident audit log

Every audit line carries a **chain value**: a keyed hash (HMAC-SHA256, key derived from the installation's master key) over the line and the chain value of the line before it. Changing a line, inserting one or removing one from the middle breaks the chain from that point, and nobody can repair it without the key. **Settings → Audit log** shows whether the log is intact and has a **Check now** button; Netlens also checks every six hours, raises a **critical event** (it breaks through quiet hours) and a "needs attention" entry when the check fails, and never reports the same failure twice.

What it does **not** do, plainly: somebody who can write to the database *and* holds the key can rebuild the whole chain, and a line removed from the very end leaves a valid chain. Hence the **anchors**: once an hour, if there is anything new, Netlens writes an audit line `Audit chain anchor: row N, chain …` holding the newest chain value. **Log forwarding** (Small business and Enterprise) sends audit lines to your SIEM like all others, so the SIEM keeps a copy that Netlens cannot reach; compare it with the check result when it matters. Retention keeps the chain: when old lines are pruned, the chain value of the last one removed is kept so the rest can still be verified. Lines from before this existed are counted and reported as such. The chain is for every edition. `GET /api/audit/integrity` (`?run=true` to check now) is for administrators.

### Custom roles (Enterprise)

**Settings → Roles.** A custom role is a **viewer or an operator plus a few extra things to read**: for example an *auditor* (a viewer who may also read the audit log and the reports) or a *network reader* (a viewer who may also see DNS, storage and vulnerabilities). The extras come from a fixed list: the audit log (and its integrity check), the reports, the backups page, vulnerabilities, storage, DNS and the inventory. Give a role to a user under **Users & tokens**.

What a custom role deliberately **cannot** do: change anything, or reach logins, users, remote access, the terminal, backups and restore, or any setting. Those stay with the administrator, because granting them in pieces is how a role turns into an unnoticed way to administrator. A test checks every capability against the real routes and fails if one reaches a route that changes something or needs step-up.

- The user's **base role** stays their role, so everything that looks at the role keeps denying by default; the extras are added on top, for reading only. A user limited to some groups or remote sites (a customer view) cannot have a custom role, and neither can an administrator.
- **The licence:** creating and changing roles needs the Enterprise edition (or the trial). Without it, users with a custom role are simply their base role again; nothing is deleted. Taking a role away is always allowed. API tokens of such a user carry the same extras; a read-only token still only reads.
- Changing a role's base moves its users with it; removing a role leaves its users with their base role. Every change is in the audit log and needs step-up when that is switched on.

### HTTPS built in

**Settings → HTTPS** (every edition). Netlens can serve https itself, without a reverse proxy: make a **self-signed** certificate for the names you use (fine for a first look; browsers warn about it) or paste a certificate and key from your own CA or a public one. The key must not have a password and must belong to the first certificate in the file; an expired certificate is refused. The key file is kept readable by Netlens only and the interface never shows it again. For a certificate that your own tooling renews, point `NETLENS_TLS_CERT` and `NETLENS_TLS_KEY` at the files (then restart after a renewal). The server reads them at start, so the page offers a restart (the container's restart policy brings Netlens back). The container's health check tries http and then https. Security keys and passkeys need https.

### Four-eyes approval (Enterprise)

**Settings → Sign-in security → Four-eyes approval** and **Settings → Approvals.** Choose which actions need a second administrator to say yes first: opening a terminal, opening a remote desktop, restoring a backup. The person asks, with a reason (a dialog appears where they tried); another administrator approves or denies under Settings → Approvals (a "waiting" note shows on the dashboard and an alert goes out); the person then repeats what they were doing. An approval is good for **one use**, for **that target**, for the number of minutes you set; nobody can approve their own request. It can only be switched on while at least two administrators with their own accounts exist, break-glass accounts are exempt (they are the emergency way in), and the access token cannot ask, so it cannot do these actions while this is on. Every step is in the audit log. Console fix if nobody can approve: `python -m app.cli clear-four-eyes`.

### Client-certificate sign-in (Enterprise)

**Settings → Client certificates.** Your reverse proxy (nginx, Traefik, Caddy, HAProxy, a load balancer) asks the browser for a certificate, checks it against your CA and tells Netlens who it was in two headers (for nginx `X-SSL-Client-Verify: SUCCESS` and `X-SSL-Client-S-DN`). Netlens believes those headers **only from the proxies you list** (judged by the network address of the connection, never by a forwarded address), only when the verify header has the value you set, and only for an identity an administrator linked to a user (button *Certificate* under Users & tokens, matched exactly). The proxy must overwrite both headers so a client cannot send its own. The certificate replaces the password; a user with a second factor still gives it. Netlens does not read client certificates itself because its web server does not expose them.

### The master key in an external key service (Enterprise)

By default the key that protects every stored secret is in a file next to the database. With `NETLENS_KMS=vault_transit` (and `NETLENS_KMS_URL`, `NETLENS_KMS_KEY`, optionally `NETLENS_KMS_MOUNT` and `NETLENS_KMS_NAMESPACE`, with an AppRole `NETLENS_KMS_ROLE_ID` / `NETLENS_KMS_SECRET_ID` or a `NETLENS_KMS_TOKEN`, each also as `..._FILE` for a Docker or Kubernetes secret, and `NETLENS_KMS_CA_FILE` for a private CA) the file holds only a copy **wrapped** by a transit key of HashiCorp Vault or OpenBao that never leaves the service. Netlens asks the service to unwrap it at start and keeps it in memory. Revoke Netlens' access and a copy of the data volume is useless; after rotating the transit key, one button (Settings → Backup → Encryption key) wraps the key again under the new version without touching a single secret. The first start wraps the key that is in use and keeps the plain-text file until you confirm the move (*Delete the plain-text key file*, which first checks that the service returns exactly that key). Policy for the identity: `update` on `transit/encrypt|decrypt|rewrap/<key>` and `read` on `transit/keys/<key>`, nothing else. Only the first wrapping needs the Enterprise edition: an installation that already has a wrapped key never loses access to it. Tested on OpenBao.

### Where administration may be done from (Enterprise)

**Settings → Sign-in security.** List the networks administrators may sign in and work from. Viewers and operators are not affected; break-glass accounts are exempt. Netlens refuses a list that does not contain the address you are using, and `python -m app.cli clear-admin-networks` is the console fix.

### Session recording (Enterprise)

**Settings → Sign-in security → Session recording** and **Settings → Session recordings.** Every web-terminal session is recorded: what the host sent to the screen, with its timing, each piece **encrypted** with a key derived from the master key. **What is typed is not recorded**, so passwords typed at prompts are not kept (what a shell echoes of a command is part of the screen). Each piece is authenticated with its position, so pieces cannot be removed, reordered or moved between recordings, and an end record catches a cut-off end; the file's hash goes into the tamper-evident audit log when the session ends, so playback can show *verified*. A recording stops growing at 20 MiB (the session goes on). Recordings are deleted after the days you set. Watching, downloading (asciinema `.cast`) and deleting are audit lines and, with step-up on, need a fresh confirmation. Remote desktop sessions are not recorded by Netlens (the helper guacd can record them).

### Access review and evidence pack (Enterprise)

**Settings → Access review.** Every account with its role, how it signs in, its second factor, API tokens and last sign-in, and a list of findings in plain words: an administrator without a second factor, an account nobody has used for 90 days, a token that can change things and never ends, no second factor required, an audit log that failed its check. Download it as CSV, or as a **signed evidence pack**: the report in canonical JSON with a signature (made with a key derived from the master key); its hash is written to the tamper-evident audit log, so the pack can later be shown to be the one made then and unchanged (`POST /api/access-review/verify`). The pack holds no secret. *Mark as reviewed* records who reviewed and a note; Sign-in security can remind you when the last review is older than N days. A custom role can be given read-only access to the review.

### Group → role map and provisioning (Enterprise)

**Settings → Single sign-on → Group → role map.** One line per group: `group = viewer | operator | admin | custom:<role id>`. At every sign-in a person gets the **most privileged** role among their groups (a custom role ranks just under its base); no match means the default role. The identity provider decides each time, so removing someone from a group removes the role at their next sign-in.

**Settings → Provisioning (SCIM).** SCIM 2.0 at `https://<netlens>/scim/v2` lets Entra ID, Okta, Keycloak or Authentik make an account when somebody joins and deactivate it, with their sessions ended, when they leave. It has its own bearer token (shown once, stored as a hash, optionally limited to the provider's networks). The provider can only see and change accounts **it made itself**: a local administrator can never be touched. It can **never make an administrator** (new accounts get the viewer or operator role you choose; the group map can give more at sign-in) and can never remove the last administrator. At the first single sign-on the person is matched to the account the provider made (by the `externalId`, equal to the `sub` claim, or by an e-mail address the provider vouches for). Without the Enterprise edition the provider can still deactivate and remove accounts, but not make new ones. SAML is not built: every provider above also speaks OpenID Connect.

### Software bill of materials (SBOM)

**Settings → About → Download SBOM** (administrators) or `GET /api/sbom` gives the software bill of materials of **this installation**, made from what is actually installed: the Python packages with their declared licences, the vendored browser libraries with the SHA-256 of each file, and the operating-system packages of the image. Two standard formats: **CycloneDX 1.5** (default) and **SPDX 2.3** (`?format=spdx`); every package has a package URL (purl) so scanners such as Grype, Trivy, Dependency-Track or OSV can match it to known vulnerabilities. `python -m app.sbom [--format spdx]` prints the same from the command line. A test fails when a library is added under `app/static/vendor` without being added to the bill. The container image that the project publishes carries its own build-time SBOM and provenance attestation, and the build keeps the CycloneDX and SPDX documents as an artifact.

### Large networks and performance

Netlens keeps everything in one SQLite file and is meant for homes, offices and a few sites. `tools/bench.py` builds a made-up network of any size and times what you wait for (`python tools/bench.py --devices 2000 --days 7`). `tools/dbbench.py` counts the database statements per page and shows what a slower database would cost. The numbers below are the **first request after nothing was cached**, measured in the application itself (no network) on a fast desktop processor with an SSD; a small ARM board or a NAS will be several times slower. Pages that are cached for 30 seconds answer in a few milliseconds after that, and an answer up to two minutes old is shown at once while a fresh one is made in the background.

| What you open | 500 devices | 2,000 devices | 10,000 devices |
|---|---|---|---|
| Device list | 25 ms | 46 ms | 166 ms |
| Map | 18 ms | 47 ms | 211 ms |
| Hierarchy | 87 ms | 88 ms | 189 ms |
| Dashboard | 242 ms | 776 ms | 3.1 s |
| Uptime page, 24 hours | 234 ms | 907 ms | 4.0 s |
| Uptime page, 30 days | 583 ms | 2.4 s | 5.3 s |
| Statistics | 371 ms | 1.2 s | 4.3 s |
| Summary for Home Assistant | 173 ms | 655 ms | 2.8 s |
| Prometheus metrics | 327 ms | 1.1 s | 4.5 s |
| Monthly availability report | 548 ms | 2.2 s | 4.7 s |
| Weekly report | 535 ms | 2.2 s | 4.9 s |
| Saving a scan that finds every device | 93 ms | 474 ms | 5.9 s |
| Start of the application | 109 ms | 387 ms | 1.8 s |
| Database files | 118 MB | 475 MB | 1.0 GB |
| Uptime history in them | 1.0 million checks (7 days) | 4.0 million checks (7 days) | 8.6 million checks (3 days) |

What keeps it quick: an **hourly roll-up of the uptime history** (`checks_hourly`, exact sums per device and hour, kept up to date as checks are written, rebuilt in the background after an update) so availability over a week or a month adds up thousands of rows instead of millions; reports that read only the hours in which something failed; flapping and outage counts worked out inside SQLite; scans that save with a commit every 250 devices instead of one per device; and one pass instead of one per device for the hierarchy.

Where the limits are: the uptime history grows with devices times checks (a check every 5 minutes for 90 days is 26,000 rows per device), so 10,000 devices means a database of several gigabytes. As a rule of thumb Netlens is comfortable up to about 2,000 devices on modest hardware and about 5,000 on a fast machine with an SSD. The Uptime page sends every device with its bars to the browser, so it is the heaviest page on a very large network. An external database for larger installations is planned.

### Roles and customer views

**Settings → Users & tokens** has three roles. An **administrator** can do everything. An **operator** looks and acts: scans, tests, Wake-on-LAN, acknowledges and snoozes alerts, plans maintenance windows, approves or declines proposed fixes, and edits a device's name, type and group, but has no access to settings, users, credentials, backups, plugins, the terminal or remote access, and cannot delete anything. A **viewer** only looks. *(Operators are part of the Small business and Enterprise editions; customer views are part of the Enterprise edition; both are in the free trial. Existing ones keep working, and a customer view keeps its limit, when a licence ends.)*

A viewer can be **limited to some groups** (*Limit to groups* on the user): a customer view. It sees only the devices of those groups, their pages, history and events, and the Uptime page, and nothing else: no map, dashboard, statistics, settings or other customers' groups, and the interface only offers Devices and Uptime. Only a viewer can be limited, and promoting the user ends the limit. API tokens of a limited user keep the limit. A read-only token (see above) never writes, whatever its user may do.

### Share links

**Settings → Share links** creates a secret address (`/share/<token>`) that shows the network read-only without a login. For each link you choose:

- **What it shows**: any of the counts of devices online and offline, the services, an availability history (7 or 30 days, one bar per day), the map, the device list and the recent events (devices going offline or coming back, newest first; the events carry no addresses or details). *Map and device list*, *Status page only* and *Everything* are quick starting points.
- **What is included**: which device columns (type, vendor, last seen), IP and MAC addresses (left out unless you tick them; a name that is only an address is shown as "Device N"), an option to hide all device names, only the services you tick, and only the devices in the groups you tick (the counts, services, map and events follow). Devices in a planned maintenance window are marked.
- **How it looks**: a title for the page (the link's name is only for you), a message for the visitors such as "the router will be replaced on Tuesday", light, dark or the visitor's own theme, and your own brand name and accent colour in place of Netlens.
- **Who can open it**: an optional PIN (asked before anything is sent; five wrong guesses from one address block it for five minutes), a date and time from which it works, and an end after 1 to 90 days.

*Edit* changes a link without changing its address; *New address* makes a new secret address and the old one stops working at once. A link stops working the moment you delete it; the card shows how often each was opened. Netlens itself should not be exposed to the internet without protection; share links are meant for people on your network or behind your own reverse proxy.

### DNS registration

*Network → DNS* registers the devices Netlens knows in your DNS server and keeps their addresses right when DHCP hands out a new one. It needs a **DNS plugin** (for example *Technitium DNS*, see `plugins/technitium`). You enter your networks and their zones (`192.168.0.0/24 = home.example.com`, one line per network, several zones are fine), press **Read the DNS server now**, and Netlens shows a preview: what it would add or update, what is a **conflict**, and what is left alone. Nothing is written until you approve it; once the preview is what you want you can switch on *Apply automatically after every scan*. With the Docker plugin you can also tick *Give containers that share their host's address a name*: a running container on a bridge or host network that publishes a port then gets a CNAME to its host (`web.home.example.com`), and a container with its own network address is registered like any other device.

Safety is the point of the design: Netlens only changes records it created itself (marked with a comment, and remembered), and **never changes a record that something else made**. A Windows machine that registers itself leaves a record; Netlens recognises it (also when the name differs from the one Netlens would choose) and leaves it alone, shows *Registers itself*, and does not register Windows machines at all by default. A device without a record waits for a grace period (2 hours by default) before it is registered, only devices you marked as *known* are registered (a stranger cannot claim a name by announcing a hostname), and a name that is already used by a record pointing elsewhere is a conflict that you resolve by hand. Devices without a name get a generated one (`tv-samsung-a1b2`, from a pattern you can change) that stays the same afterwards, and every device has a **DNS registration** setting on its page (*Automatic / Always register / Never register*) and a field for its own DNS name. Removing records of devices that are gone is off by default, and a limit caps how many changes one run may make. DNS events (*registered*, *updated*, *failed*) go to the event log and can go to the notification channels.

### Insights

**Analysis → Insights** answers questions about your network, explains incidents as one story, shows unusual readings and predictions and suggests what unknown devices are. Everything works without a language model; with one, free-form questions and nicer wording are added. The page has:

- **Ask your network**: the box in the top bar of every page (administrators) answers a question in a small panel under it, with the same engine; the Insights page has the full version. Type a question ("what is wrong right now?", "which disks are filling up?") or pick a ready-made one. *Answer with* chooses the built-in logic, the language model or automatic. The language model can only read Netlens's data through fixed read-only tools; it cannot change anything. Beyond the ready-made questions it has open-ended read-only tools: any stored reading of any device (uptime and reboots, temperature, swap, UPS battery, traffic, free space, history over days), what the host probes found on all hosts at once, device lists that can be sorted, filtered on what is missing and paged, traffic per device and per application, the network checks (free addresses, DHCP, gateway) and the last backup of each guest. When the model gives up it is shown the tools it has not tried, once. Questions that still got no answer are listed on the Insights page (administrators only: the question text, how often and when; no answers, no names of who asked; 200 at most for 90 days; it can be switched off), so you can see what is missing. At the bottom of the card are the note on the connected model, **Check the model** (six small exams) and the switch that lets the model word answers and incident summaries.
- **Only what matters, by default.** Answers, incidents and unusual readings are about the devices you marked **always-on** (and about services and network problems), so a phone or tablet going offline does not make the network look worse. The tick box **Include phones, tablets and other devices that come and go** brings everything back (the choice is remembered in your browser). Asking about a device by name or kind always works, and new devices are always shown. If no device is marked always-on yet, the infrastructure kinds (routers, switches, servers, NAS, VMs, cameras, printers) stand in until you mark some.
- **Questions it can answer** now include storage ("how is my storage doing?"), reliability ("what was the mttr?", "did we meet the target?"), monitoring coverage ("what is not monitored yet?") and flapping ("which devices keep going up and down?"), with the built-in logic and with a language model.
- **Incidents** of the last seven days: alerts that belong together, with the probable cause from the network hierarchy.
- **What changed before it broke?** On a device page (Uptime card, administrators) and on every incident: the ports, updates, containers, upstream devices and settings that changed in the hours before an outage, ranked by how close in time and how related they are (the device itself counts more than the one it is plugged into, a network-wide change counts less). Pick any of its last outages. These are suspects, not proof. `GET /api/insights/devices/{id}/causes?at=&hours=`; Ask ("what changed before the camera went offline?") and the assistant tool `get_device_causes` use the same answer. In the HUD *Time machine* the same changes are amber ticks on the strip, and a device that went down shortly after one shows it.
- **If this goes down…** On a device page: what depends on the device through the network hierarchy, as rings (one per level) and a list, plus its containers and service checks, with a risk (none, low, medium, high) and how many always-on devices are involved. It is worked out from today's network layout, so a device with a second way to the network may stay reachable. `GET /api/insights/devices/{id}/impact`, Ask ("what would break if I reboot the switch?") and `get_device_impact`.
- **Pictures.** *Replay* on an incident plays it on the network tree (who went wrong when, who came back when). A device page has *A year of availability*, a calendar of squares per day with its firmware and system changes marked. Statistics → Network has *Traffic flow* (devices to applications, from a router plugin's traffic analyser; it never pairs a device with an application, because the router counts them separately) and *Roaming* (moves of Wi-Fi clients between access points). `GET /api/insights/incidents/{id}/cascade`, `GET /api/devices/{id}/calendar?days=`.
- **Predictions.** A disk gets a "full in about N days" date from a straight-line estimate. Memory is only called a leak when the daily medians of the last 60 days follow a steady straight line for at least a week; memory that levels off (a cache that fills), is given back now and then (restarts, clean-ups) or moves irregularly gets no date and is only mentioned when it is nearly full.

The **weekly report** (Analysis → Reports → Weekly report) has its own *Summary* switches: start the report with a short summary, and let the language model word it. They are independent of the Insights page.

### Language model providers

**Settings → AI → Language model** has a **Provider** box: Anthropic (Claude), OpenAI (ChatGPT), Google (Gemini), Mistral (Le Chat), xAI (Grok), DeepSeek, Groq, OpenRouter, your own server (Ollama, llama.cpp, LM Studio) or any other OpenAI-compatible address. Picking one fills in the address; paste your API key from that provider's console (the link is shown), press **Load models** and Netlens asks the provider which models your key can use, newest and most capable first. The model is picked from a dropdown; the last choice, *Custom*, unlocks the name box so you can type any model (for your own server it starts on Custom). The same model serves Insights, the AI report and the digital engineer, and **Test the connection** and Insights → **Check the model** show whether it is good enough.

A larger model from one of the big providers writes clearly better answers and reports than a small local one. They are paid services: Netlens only sends short, anonymised questions (names and addresses are replaced before anything leaves), but a busy network that raises many incidents does make requests. A key belongs to one provider: if you change the provider, the saved key is forgotten, so it is never sent to another company.

### AI report

**Reports → AI report** answers "what happened, and how does it hang together?" for the last 6 hours, 24 hours, 3 days or 7 days. Netlens finds the connections itself and numbers them as findings (F1, F2 ...), strongest first:

The report also covers the state of the newer parts of Netlens: **storage** (unhealthy systems, full pools, failed disks, open alerts), **reliability** against your target, always-on devices that really **flap** (outages, not lost packets), failed or late **backups**, exploited **vulnerabilities** and **gaps in what is watched**; an incident on a device marked **critical** is always a strong finding and says so. These come after what happened in the period.

- **Strong**: alerts that belong to one incident, where a device higher in the network hierarchy went wrong first and the devices behind it followed.
- **Likely**: several devices that went wrong together and all sit behind the same switch or host, which itself reported nothing (a possible cause); a problem that came back three times or more, with the hour it usually happens.
- **Possible**: a change made in the 30 minutes before a problem began (from the audit log and from device, address and plugin changes), shown with who made it.

By default the report counts only the devices marked always-on (the same tick box as on Insights brings phones and tablets back). A service or site alert is shown with the name it carried, and the same alert coming again and again is one finding that counts the times. Without a language model the report is this list. With one, the model writes 3 to 6 sentences from the findings and a few things to look at. Every sentence has to name the findings it rests on; Netlens throws away a sentence that names none, that names one that does not exist, or that contains a number which is not in the findings it cites, and says how many it removed. So a small model cannot invent a cause: at worst it writes less. Names and addresses are anonymised before they are sent, and the model never changes anything. The latest report of each period is kept until you write a new one.

### AI assistant

**Settings → AI → AI assistant** lets an AI assistant (Claude, ChatGPT, a local model that can make web requests) help you set up Netlens, change it later, or find out why something is red. It works through the normal API with a token of its own and reads a guide written for language models (`/api/assistant/guide`: how to behave, a first look, and step-by-step workflows for scanning, alerts, monitoring, plugins and diagnosis). Make a token, copy the ready-made instructions, and paste them into your assistant.

- A **read-only** token can look, explain and diagnose. A token that **may change settings** changes one thing at a time, is told to ask you first, and every change is in the audit log under the token's name (Settings → Audit).
- An assistant token never reaches users and tokens, stored passwords, backups and restores, share links, single sign-on, remote sessions and terminals, remediation rules (they run commands), plugin uploads or updates. It can delete only service checks, maintenance windows, snoozes, notification channels and groups. When it asks for something it may not do, the error says why, so it can hand the step to you.
- `/api/assistant/endpoints` lists every call the token may make, with the fields of the request body. Passwords and keys are best typed by you into the interface rather than into the chat.
- Anything you give an AI service leaves your network. Keep the token secret and delete it when the job is done.
- An agent that speaks the Model Context Protocol (Claude Code, OpenClaw, Cursor) can use the same tokens through the [MCP server](#mcp-server) instead of the written guide.

### MCP server

**Settings → AI → MCP server** lets an AI agent (Claude, OpenClaw, Cursor, anything that speaks the [Model Context Protocol](https://modelcontextprotocol.io)) use Netlens as a set of tools. Where the AI assistant reads a guide and calls the API itself, an MCP agent sees named tools such as `get_dashboard`, `list_devices`, `list_sites`, `start_scan`, `snooze`, `create_maintenance` or `send_site_command`, each with a description and typed arguments. 40 tools look, 42 change something, and `api_request` reaches any other call the token may make.

It is **off until you switch it on**. The endpoint is `POST /mcp` (streamable HTTP, JSON replies, no session) on the address you already use for Netlens.

- **Same access, same limits.** An agent signs in with an **assistant token** (made in the same card, or under AI assistant). Every tool is one call to Netlens' own API made with that token, so the assistant rules apply unchanged: a read token only looks, a change token needs the licence or the trial, and nothing reaches users and tokens, stored passwords, backups, share links, single sign-on, remote sessions, the licence or these MCP settings. The full access token and a browser session are refused on `/mcp`. Every change is in the audit log under the token's name.
- **You decide what exists.** *Switch on* and *Allow changes through MCP* (off: every agent can only look, whatever its token may do), a **calls-per-minute limit** per token, and a switch per **group of tools**: overview, devices, services, sites, system, scans and tests, change devices and groups, change service checks, alerts and planned work, change remote sites, change settings, ask Insights, and the generic API call. A switched-off tool is not listed and is refused if called by name.
- **Careful defaults.** Database *purge* and *orphan cleanup* only report what they would remove unless the agent says otherwise; deleting is limited to service checks, maintenance windows, snoozes, notification channels and groups (the assistant rule), and the instructions the server hands to every agent say: look first, say what you will change, wait for a yes, one change at a time.
- **Connect an agent.** The card makes a token and shows the settings to paste: a `claude mcp add --transport http` command for Claude Code, a JSON block (`url` and an `Authorization: Bearer` header) for agents that take a configuration, and an `npx mcp-remote` line for agents that only start local programs. The address is `https://your-netlens/mcp`; use HTTPS when the agent is not on your own network.
- **Also pushing events?** Forwarding events to OpenClaw or n8n (Settings → Alert channels) is the other direction and works alongside the MCP server: Netlens tells the agent when something happens, the agent asks Netlens what to do about it.

### Free language models on OpenRouter

Insights and the digital engineer need a language model. If you cannot run one yourself, **Settings → AI → No model of your own?** reads the list of free models from OpenRouter (you need a free OpenRouter account and key) and shows each with the result of Netlens's own six exams on it, best first. **Test** runs the exams on one model (about eight requests; free accounts allow only a few dozen a day), **Use this model** saves it. You can still type any address and model of your own.

Free models change often: they are added, renamed, limited or withdrawn without notice, and may keep your questions for their own use (leave the anonymising on). So the list is read live, and once a day Netlens checks that the model you chose is still offered and still free. If not, you see a warning in the card and on the dashboard, and an **Language model unavailable** event is raised that your notification channels can send. A model you typed yourself is never watched.

### Network checks

**Settings → Network checks** watches for two things that should not change by themselves.

- **Rogue DHCP server:** every 12 hours (changeable, or switched off) Netlens broadcasts one DHCP discover, like a device that has just been plugged in, and lists every server that answers, with the router and DNS servers it hands out. The servers found the first time are taken as normal; a server that appears later is reported as a **Rogue DHCP?** event (e-mail, notification channels and Home Assistant, and it breaks through quiet hours) until you press **Trust** for it. *Check now* listens for about ten seconds. (A rogue DHCP server hands out wrong gateways or DNS servers and is a classic way to redirect traffic.)
- **Gateway MAC changed:** Netlens remembers which MAC address answers for your default gateway. If it changes, a **Gateway changed** event is raised: either you replaced the router or someone pretends to be it (ARP spoofing).

### Groups

**Settings → Groups** creates groups with a name and colour (rooms, floors, owners...). A device is in one group: set it in the *Group* field on its page, or on the **Devices** page, which has a group column and filter and a *Set group of listed…* box that puts all devices currently listed (after your filters) in a group at once. On the **map**, *Colour by group* paints devices by group (ungrouped ones are grey, with a colour key) and the group filter shows one group at a time. The Home Assistant integration uses the group as the suggested area of a tracked device. Deleting a group keeps its devices. The group name is part of the statistics summary (`device_list[].group`).

### Update notice

When a newer Netlens image has been published, an **Update x.y.z available** notice appears in the account menu of the top bar (the menu button shows a small orange dot) and **Settings → About → Updates** shows what changed and how to update (the steps are under *Updating* above). Netlens only asks the container registry once a day for the list of published version numbers; nothing is installed automatically. The check can be switched off on the same card. `GET /api/update` and the statistics summary report it, and the Home Assistant integration has an update entity.

### Vulnerabilities and the version check

The **Vulnerabilities** page (a licensed feature, like the free trial) lists what a vulnerability scanner plugin (Greenbone/OpenVAS, Tenable Nessus, Rapid7 InsightVM) found on your devices, worst first, with the CVE numbers, whether CISA lists the vulnerability as exploited, and what to do. New critical findings raise an event.

Without a scanner there is a **light version check** on the same page. Switch on *Check the services found by the deep scans* and Netlens takes the product and version nmap recorded for every open port (and the CPE name nmap derived from the banner, recorded from the next deep scan on), asks the public National Vulnerability Database which CVEs affect that version, and keeps those whose affected range really contains the version. A CVE that only says "all versions" is left out. Nothing is sent to your devices and only the product name and version leave Netlens. Results are cached for a week; without a free NVD API key the NVD allows about five questions per 30 seconds, so a first run over many services takes a while (the API key goes in the same card, stored encrypted). The check runs once a day and shows its findings next to those of a scanner, with the plugin name *cvecheck*.

It is a first look, not a scan. It can only judge what a version number says: a distribution (Debian, Ubuntu, Red Hat) often fixes a hole without changing the number, so a finding on a packaged service means "check this" (the finding says so), and a service that hides its version is not checked at all. Use a scanner plugin for the real answer.

### Plugins

Netlens learns about your network from other systems through **plugins**. Four kinds exist: **hypervisor** plugins report VMs and containers and the host each runs on, **topology** plugins report network nodes (router, switch, access point, mesh node) and which node each client is connected to, **dns** plugins write names to a DNS server, and **proxy** plugins report the sites a reverse proxy publishes. Netlens matches what a plugin reports to the devices it has scanned (by MAC address, then IP), and shows the result as links on the map and in the hierarchy.

Under **Settings → Integrations** you find:

- **Plugins**: every installed plugin with its type, version, source (plugin store or uploaded) and last sync, a **Turn on / Turn off** button for each, and an **Upload plugin** box for a `.zip` of your own. A new plugin stays off until you turn it on. Turning one off removes its links from the map and keeps its settings.
- **One page per plugin** with a settings form that Netlens builds from the plugin's manifest, *Test connection* (saves nothing), *Save* and *Sync now*. A plugin syncs when you turn it on and after every scan. A failing plugin never disturbs the others or the scan, and keeps its last good links; a refused login pauses that plugin until you save or sync it again, so a wrong password cannot get an account locked.
- **Plugin guide**: how to write a plugin (package format, `plugin.json`, the two functions, the exact data a plugin must return, security notes). The same text is in the repository at [`app/plugins/PLUGINS.md`](app/plugins/PLUGINS.md), and **Download example plugin** gives a working template.

- **Plugin store**: the **plugin index** lists plugins from the community with a **review level**: *Verified* (a trusted reviewer read the code of that exact version and tested it on real hardware), *Reviewed* (code read, not tested on hardware) or *Community* (only automatic checks; installing it needs an extra confirmation with a warning). *Install* downloads the plugin, checks it against the SHA-256 pinned in the index and applies the same safety checks as an upload; a new plugin starts switched off. Installed plugins show **update available**, updating keeps the settings, and **Go back to the previous version** restores the last one. **Auto-update** (a tick box per plugin in the *Plugin manager*, off by default) lets Netlens install new versions of that plugin by itself, checked once an hour. It only goes to a release that is *Reviewed* or *Verified*, never to a *Community* one, never to a version you went back from, and never replaces a plugin you uploaded by hand; the settings and the on/off state are kept, and every update (or refusal) is written to the event log, so *Go back to the previous version* is always one click away. After a **Netlens update**, the Plugin manager and the dashboard warn when a plugin may no longer work with it (the plugin cannot be loaded, the index says that version only supports an older Netlens, or the plugin started failing after the upgrade, unless the error is about the network, such as a timeout or a system that does not answer, which an upgrade does not cause) and offer the way out: update the plugin if a newer version supports this Netlens, or go back to the Netlens version you had (run the image with the earlier tag; your data stays). The index is a file in this repository (`plugin-index/index.json`, read once every six hours); its address can be changed or switched off under *Plugin index settings*. To publish your own plugin see [`plugin-index/README.md`](plugin-index/README.md) (entry format, review process, templates and a local checker).

**Uploaded and downloaded plugins are Python code that runs inside the Netlens container.** Each runs in its own process with a stripped environment, a time limit and no database path, and everything it returns is validated, but this is not a sandbox: it runs as the same user and could read the data volume. Only install plugins you trust and have read. Uploading needs the Netlens login.

#### Proxmox Backup Server plugin and the Backups page

A **backup** plugin (`plugins/pbs`, install it from *Plugin store*) that reads a **Proxmox Backup Server** with a read-only API token (the *Audit* role for both the user and the token) and shows, for every VM, container and host: the newest backup and its age, the copies kept, the size, whether the last backup worked and whether it was verified; for every datastore: used space, the date the server expects it to be full and the last result of the garbage collection, prune, verify and sync jobs. Netlens ties each backup to the **guest** of your Proxmox plugin (by type and VM id) and gives you a **Backups** page (*Monitoring → Backups*), a *Guest backups* dashboard card, a *Backup* card on each guest's device page, `netlens_backup_*` values in `/metrics`, and events when a backup **fails**, a guest is **late** (older than 2.5 times its usual interval) or a datastore is on course to fill up (30 days; critical at 3). It also lists the **guests that have no backup at all** (only for hypervisors that the backup server backs up at all: a Hyper-V host it never touches is not listed). Tested against a real Proxmox Backup Server 4.2. Other backup servers can be added as plugins of the new `backup` kind (see the plugin guide).

#### Nginx Proxy Manager plugin

A **proxy** plugin (`plugins/npm`, install it from *Plugin store*) that shows what your Nginx Proxy Manager publishes. In Nginx Proxy Manager create a user for Netlens that is not an administrator, has no two-factor login, sees **All Items** and has **View Only** on everything (the plugin's settings show these steps, and warn when the account is wrong); enter the proxy's address (port 81), the e-mail address and the password. Netlens then:

- ties every site (proxy hosts, redirections, streams, 404 hosts) to the device or Docker container its upstream leads to: by a container that publishes the forwarded port on that host, a guest or container with that address, a device with that address or name, or a container name on the proxy's own Docker network. A site it cannot place is listed as *not found*, never guessed;
- shows a *Published through the proxy* card on the device behind a site, *Sites served* on the proxy's own device, and a list of all sites in the plugin's settings with the ones that need attention first;
- raises a *certificate expiring* event 14 days (adjustable), 7, 3 and 1 days before a certificate used by a site ends, and when it has expired;
- keeps one HTTPS check per enabled site under Services (it asks the proxy for the domain, so it does not depend on DNS; a server error such as 502 is *down*; switch it off with *Check every site*);
- can create DNS names for the domains: *Network → DNS → Settings → Give the sites of a reverse proxy a name* (off by default, previewed and approved like every DNS change).

Netlens only reads from Nginx Proxy Manager (it logs in and then does `GET` requests).

#### XCP-ng / XenServer / Xen Orchestra plugins (Vates VMS)

A **hypervisor** plugin (`plugins/xcpng`, install it from *Plugin store*) for **Vates VMS** (XCP-ng with Xen Orchestra) and **XenServer**: hosts, virtual machines with their state, MAC and IP addresses (from the Xen guest tools), processors, memory and disk size, and the storage repositories of each pool as a storage system. It works through a **Xen Orchestra** (REST API; one line shows every pool it manages) or, when there is none, straight from the **pool master** (XAPI over JSON-RPC); Netlens finds out which one an address is. A Xen Orchestra user with the built-in **Read only** role is enough, and XO refuses every action for it; for a self-signed certificate you can pin the certificate's **SHA-256 fingerprint** instead of switching verification off. Auto-remediation can reset, reboot, shut down or start a VM when the login may operate VMs. A second plugin, **Xen Orchestra backup** (`plugins/xobackup`, kind `backup`), shows what XO backs up per VM (newest backup and its age, copies, size, last result, from the job schedule the usual interval), the space of the backup repositories and the failed runs of the last week, in the same **Backups** page as Proxmox Backup Server. Both were written and tested against a real XCP-ng 8.3 and Xen Orchestra 6; XenServer itself, pools with several hosts and remote repositories are not tested yet.


#### Prometheus (host metrics) plugin

A plugin of the new kind **`metrics`** (`plugins/prometheus`, install it from *Plugin store*; needs Netlens 0.4.304) reads the **processor, memory, swap, disks, network traffic, load and uptime** of hosts from a **Prometheus, VictoriaMetrics, Mimir or Thanos Query** that already scrapes them with `node_exporter` (Linux, BSD, macOS) or `windows_exporter`, and records them like those of any monitored host: graphs, limits and alerts, the dashboard, reports, Ask, the assistant and MCP. It is the answer for a host that cannot be probed when the company already has a metrics stack: no second agent is needed, and Netlens sends nothing to the host. Hosts are matched to devices by IP address, then MAC, then name (a name shared by two devices is never guessed); a device that is monitored another way is left alone. Each sync also takes the store's own readings of the last minutes, so the graphs are as dense as the store's. It is read-only (only `GET /api/v1/...`), uses HTTPS by default (plain http only with an explicit setting), can pin the certificate's SHA-256 fingerprint, uses fixed queries (the only typed part is a job name, checked character by character), and its diagnostic report holds no names or addresses. Tested against a real Prometheus 3.15.1 with a real node_exporter; `windows_exporter`, VictoriaMetrics, Mimir and Thanos are not tested yet. For hosts with no metrics stack, see *Host agents* above.
#### Microsoft Hyper-V plugin

A **hypervisor** plugin (`plugins/hyperv`, install it from *Plugin store*, needs Netlens 0.3.115 or newer) that lists the virtual machines of a Hyper-V host with their state, processors, memory, start time and network switch, and ties each VM to the device Netlens found by MAC address (then IP). It reads through Windows Remote Management over **HTTPS** by running one fixed `Get-VM` script. Plugins can only use the Python standard library, so it contains its own small WinRM client with NTLMv2 (or Basic) login. The plugin's settings page shows the PowerShell lines to run once on the host: they create a `netlens` user (member of *Remote Management Users* and *Hyper-V Administrators*, not an administrator), switch on an HTTPS listener with a self-signed certificate, drop the plain-HTTP listener and open port 5986 only to the Netlens machine. Windows has no read-only Hyper-V role, so keep that firewall rule and use a long password. Tested against simulated answers and Microsoft's published NTLM test values; not yet on a real host.

#### ASUS router (AiMesh) plugin

Reads your ASUS router's client list and AiMesh node list and links every online device to the mesh node it is connected to (wired or Wi-Fi), and every mesh node to the router. These links appear in the hierarchy and on the map and rank above traceroute and gateway guesses. It is read-only and uses the router's HTTPS web interface (one login, two reads, a logout per sync; no SSH, so no sessions are left open on the router). Tested on an RT-AX92U with stock firmware.

1. Open **Settings → ASUS router (AiMesh)**, enter the router's address (for example `192.168.0.1`; HTTPS uses port 8443 unless you give another), the admin username and password, and leave *Verify TLS certificate* off (the router's certificate is self-signed).
2. Press *Test connection*, then tick *Enable this plugin* and *Save*.

The password is stored in Netlens' database (inside the data volume and in backups). A dedicated account is a good idea if your firmware allows it.

#### Proxmox VE plugin

The plugin asks Proxmox which VMs and containers exist and which host they run on, and matches them to the devices Netlens found (by MAC address, then by IP). The result:

- the map shows a `host-of` link from every guest to its host (replacing the heuristic guess),
- a guest's device page shows a *Virtualization* box ("Container (LXC) 105, name, on node X") with a link to the host,
- the host's device page lists all its guests, including stopped ones and guests that are not on the scanned network.

Netlens only reads from Proxmox; it never changes anything. To set it up:

1. **Recommended: create a read-only API token** in Proxmox: *Datacenter → Permissions → API Tokens → Add* (user for example `root@pam`, token ID `netlens`, untick "Privilege Separation" or give the token the role below). Then *Datacenter → Permissions → Add → API Token Permission*: path `/`, the token, role **PVEAuditor**. A username and password work too, but a token limits what a leaked credential can do.
2. In Netlens open **Settings → Proxmox VE**, enter the URL (`https://<proxmox-host>:8006`), the token ID (`user@realm!tokenname`) and its secret, or a username and password.
3. Proxmox uses a self-signed certificate by default: untick **Verify TLS certificate**, or install a trusted certificate on Proxmox and keep it ticked.
4. **Test connection**, then tick **Enable this plugin** and **Save**.

Netlens must be able to see the guests' MAC addresses, so run it on the same network (host networking, as in the compose file). Guests whose MAC never shows up in a scan are listed on the host page as "not seen on the network".

### Network hierarchy

Netlens works out which device sits below which, like the topology view of a network controller. Every device gets at most one **parent**, taken from the first source that knows one:

| Priority | Source | Example |
|---|---|---|
| 1 | **Set manually** on the device page | "this camera hangs off the garage switch" |
| 2 | a **hypervisor plugin** (for example Proxmox) | a VM or container sits below its host |
| 3 | an **uplink** from a topology plugin (for example the ASUS router) | a laptop below the mesh node it is connected to |
| 4 | a **guess** for virtual machines when exactly one hypervisor is known | |
| 5 | the next router on the **traceroute** path | |
| 6 | the default **gateway** | everything else |

The result is always a tree: an assignment that would put a device below itself is skipped in favour of the next source. You see it in three places:

- **Hierarchy** page (menu): a tree you can expand and collapse and filter. Each row shows the status, type, IP, how many devices are below it, and where its parent came from (Proxmox, gateway, traceroute, set manually). Devices nothing is known about are listed separately at the bottom.
- **Map**: by default only each device's chosen parent link is drawn, so a Proxmox guest hangs under its host instead of also being linked to the router. *Hierarchy links / All links* switches between that and every inferred link, and the view menu chooses how the map is shown. **Tiers view** (the default) reads the network top to bottom in bands (gateway, switches and access points, servers, virtual machines, everything else) with no tangle of lines: point at a device to see what it hangs on. **Hierarchy** is the list of what depends on what, which you can fold (it was a page of its own before; its old address opens the map in this view). The others draw the graph: *Free / Horizontal / Vertical / Compact layout* arranges the devices: **Horizontal** is a left-to-right topology like Omada's (the router on the left, one column per level, a card per device, right-angle links) and **Vertical** is the same picture top to bottom (the router at the top, one row per level, the devices of a level side by side). **Compact** is the dashboard's mini-map at full size: small dots in columns from left to right with curved links, everything visible at once (nothing folded), click a dot for the details. In the horizontal and vertical layouts the client devices of a busy branch (more than 8) start folded into `▸ N more`; double-click a device, or use its details panel, to fold or open its clients, and *Collapse clients*, *Expand all* and *Fit* act on the whole map. The horizontal, vertical and compact layouts arrange themselves, and dragging in them does not overwrite your saved free-layout positions. Clicking a device shows its parent. The layout the map opens with is set under **Settings → Map** (a layout chosen in the map's own menu is remembered per browser and wins; *Forget this browser's choice* in Settings returns to the default).
- **Device page**, section **Network position** (inside the collapsed **Edit** card): shows what the device sits below and why, lists the devices below it, and lets you choose the parent: *Automatic*, *None (top level)* or a specific device. Devices below the current one are not offered, so a loop is impossible. If a chosen parent is deleted, the device goes back to automatic.

The same data is available as `GET /api/hierarchy`, and `PATCH /api/devices/<id>` accepts `parent_mode` (`auto`, `none`, `device`) and `parent_device_id`.

### Device messages: SNMP traps and syslog

Devices can tell Netlens when something happens instead of waiting to be asked. **Settings → Device messages (traps, syslog)** switches on two UDP listeners (both off by default, on high ports because 162 and 514 need extra privileges; with `network_mode: host` they just work, with Docker bridge networking publish the ports):

- **SNMP traps** (v1 and v2c traps, v2c informs are acknowledged; v3 traps are not supported) on port 1162. A trap is accepted only with one of the community names you list. Link down and link up (with the interface name), restarts, a UPS running on battery, spanning tree changes and authentication failures get their own wording; any other trap shows its identifier and values.
- **Syslog** (RFC 3164 and RFC 5424 over UDP) on port 1514. Only messages at or above the severity you choose, from devices Netlens knows, become events; the rest are counted and dropped.

The sender is matched to a device by its IP address (a syslog host name is tried when the address is unknown, and a v1 trap uses its agent address). The events are `link_down`, `link_up`, `device_restarted`, `snmp_trap` and `device_log`: they appear on the device page and in the Statistics, can be picked in the alert channels (link down is on by default for new channels), and go to log forwarding. A sender is limited to 60 events a minute. In the health monitoring of an SNMP device, the *Hardware sensors* group reads temperatures, fan speeds and voltages and raises *Fan or power supply problem* when a fan stops or a sensor reports a failure; *Vendor-specific readings* adds APC UPS and MikroTik values.

### Host agents: locked-down hosts (Enterprise)

*Part of the Enterprise edition and the free trial (**Settings → Host agents**).* The host probes and the SNMP, SSH and WinRM monitors connect **to** a host. A locked-down host allows no inbound access and no stored login, only (at most) an outbound connection to a collector. A **host agent** is that outbound path: a standard collector that your company already trusts, the **OpenTelemetry Collector** or **Telegraf**, runs on the host and **pushes** its readings (processor, memory, swap, disks, network traffic, load, uptime) to Netlens over HTTPS. Netlens only listens and answers: it never sends a command, a setting or an update to a host, and it stores no login for it. The readings are handled like any other monitored host (graphs, limits, alerts, dashboard, reports, Ask, the assistant and MCP), and an agent that stops sending is reported as **silent**.

- **Who is who comes from a client certificate**, never from the data. The readings port (4318, the standard OTLP/HTTP port) requires mutual TLS, so a connection without a valid certificate ends in the handshake before anything is read. A certificate is made by a **dedicated Netlens CA** from a certificate request made on the host (the private key never leaves it), is valid 30 days, belongs to one agent and can be revoked at once, also on a connection that is already open. Or use certificates from **your own CA**: upload the CA and give each agent its identity.
- **Enrolment is a short window you open**: a one-time token (24 hours, stored only as a hash, shown once) and a separate port (4319) that is open only while the window runs. Every refusal gets the same generic answer and attempts are rate limited.
- **Accepts as little as possible:** JSON only (no protobuf or gRPC), a short allow-list of numeric metrics, strict limits on size (also after decompression), depth, points, rate and connections. Nothing a sender writes is stored or shown, so it cannot be used to manipulate the screens, the alerts or the AI. Everything that matters goes to the audit log and, through log forwarding, to your SIEM.
- **A gateway collector** can report for many hosts: link one agent to several devices and give the name each uses in its data.
- **Setup instructions for the usual systems** (Debian and Ubuntu, Red Hat family, SUSE, Windows Server, Telegraf, FreeBSD, AIX, Solaris and other Unix with a small shell script, containers) and the renewal scripts for the 30-day certificates are in [HOST-AGENTS.md](HOST-AGENTS.md), together with the security model, the threats considered, the limits, the troubleshooting table and what was and was not tested.

### Snooze and acknowledge

On the dashboard and on the Health page every problem has a **Snooze…** menu (1 hour, 4 hours, 24 hours, 7 days). A snoozed problem moves to a *Snoozed* list and stops counting as "needs attention"; its notifications are held back (they are still recorded and marked *Snoozed*). It ends by itself when the problem is over, and when the time is up a problem that is still there is announced once more; *Wake* ends it by hand. A snooze is about one thing (one disk, one service, one device being offline), so snoozing a full disk does not silence an offline alert for the same device.

### Audit log

**Settings → Audit log** (administrators) lists who changed what and when: changes to settings, devices, users, monitors, backups and snoozes, and every sign-in, failed sign-in and sign-out, with the address each came from. Passwords and the contents of requests are never stored. It can be searched, filtered by user and downloaded as CSV; entries are kept for a year.

### Start page

Under **Settings → Account → Start page** each user chooses the page Netlens opens on (the map, Health, Devices, Reports and so on instead of the dashboard). It is kept on the server per user, so it follows you to every browser, and it only applies when you open Netlens without a link to a page: a bookmark, a reload and the back button are left alone.

### Interface settings

**Settings → Interface** sets the look for everybody: the **look new users start with** (follow the device, light, dark or HUD; a user who has used the top-right button keeps their own choice, and the sign-in page follows the default), and the HUD options. In the HUD look the scanline that runs down the screen **flashes red when a device goes offline and green when it comes back**: choose how long it lasts (0 switches it off), whether it shows only on the HUD page or on every page, and for which devices (all, always-on and critical, or critical only). Buttons try both flashes. The slow scanline and the fine scanline texture can each be switched off. The same options are in `GET`/`PUT /api/interface`.

### Dark mode and the HUD look

The **moon / sun button** at the top right of the bar, left of the account menu, switches between light, dark and the HUD look (the symbol shows what a click switches to). Without a choice Netlens follows your operating system's setting; once you click the button your choice is remembered in that browser (it is not shared between browsers or users). The HUD look puts neon colours, cut corners and scanlines on the dark theme; its page fills the window and updates by itself without redrawing, so the radar sweep and the ticker keep running. Charts and the map follow the theme too (the map draws brighter device colours and links with outlined dots and haloed labels in dark mode, and offline devices get a dashed outline).

### Deleting a device and ignoring devices

On a device's page, the **Delete device** card removes it together with its ports, names, uptime history and links (past events stay in the log, marked as deleted). A device that is still on the network would simply be found again by the next scan, so the confirmation offers **Also ignore it in future scans** (ticked by default for an online device). Ignored devices are skipped by every scan, are not mailed about, and are listed under **Settings → Ignored devices**, where **Stop ignoring** lets the next scan add one back. Devices are ignored by MAC address, or by IP address when they have no MAC (for example the bridge address of a container network), so a different device that takes over the same IP is not ignored. The same actions exist as `DELETE /api/devices/<id>?ignore=true` and `GET`/`DELETE /api/ignored`.

### Full scan of a single host

The **Full scan** button next to a device's name runs one thorough scan of that host only: all 65535 TCP ports, service versions, OS detection and a traceroute (`nmap -T4 -p- -sV -O --osscan-guess --traceroute`, at most 30 minutes; the aggressive timing is a minimum, and your reverse-DNS preference applies). It is the way to find a service on an unusual port that the top-1000 scan never looks at. The strip under the top bar shows `Full scan of 192.168.0.5` with its progress and the usual elapsed/typical time, you can cancel it like any scan, and the result replaces that device's port list. It does not touch other devices, does not add an uptime heartbeat and does not recalculate the network relations, and it appears in **Scans & events** as `full <ip>`. Only one scan runs at a time. The API is `POST /api/devices/<id>/scan`.

### Backup and restore

**Settings → Backup and restore → Download backup** gives you a consistent snapshot of the whole database (devices, history, settings, saved credentials) and the installed plugins (their code, not the built-in ones) while Netlens keeps running. A restore into a new container therefore brings everything back as it was, plugins included and switched on as before; the plugin versions of the backup replace the installed ones. Backups made before 0.3.129 have no plugin code: restore them, then install the plugins again from the Plugins page (it lists them, and their settings come back). **Restore from file** replaces the current data with a backup; it asks for confirmation, refuses to run during a scan, keeps a safety copy of the previous data next to the database (`netlens.db.pre-restore`), and upgrades a backup made by an older version automatically. A backup from a newer Netlens version is refused. Treat backup files like passwords because they contain the saved SMTP and plugin credentials.

### Database maintenance

**Settings → Database** shows what the data takes and gives you the tools to tidy it. Netlens keeps two files: the main database (devices, events, scans, settings) and the graph store (measurements; it prunes itself: 7 days in full detail, 90 days at 5 minutes, 2 years per hour). The page shows both sizes, how much of the main file could be reclaimed, the free disk space and every table with its rows and size.

- **How long data is kept**: events (default 2 years), finished scans (1 year), presence checks (90 days), service check results (30 days) and the audit log (1 year). Events and scans used to grow for ever; 0 keeps them for ever.
- **Remove old data** (with a preview that only counts), **Clean up leftovers** (rows and graph series that belong to devices, checks or remote sites that no longer exist, found with a preview first), **Optimize** (refreshes the statistics the database uses), **Rebuild indexes**, **Compact** (VACUUM: gives freed space back to the disk; needs free space of about the size of the larger file, and writes wait for a moment) and **Check integrity** (both files, and rows that point at nothing).
- **A weekly run** (Sunday night) removes old data, cleans up leftovers, optimizes and checkpoints by itself; **Run it now** does the same on demand. Compacting stays a button of its own. Every action is in the audit log, and the page says when the weekly run last ran.

Only administrators see this page. Two indexes were added for the events table (by device and by kind), which makes removing a device or a site much faster on a database with many events.

### Scans & events: the scan list, the events and the system log

**Scans & events** has three tabs. *Events* is what happened on the network, *Scans* lists the scans with their result and, for a failed scan, the complete error text, and *System log* (administrators) is the application's own log: what Netlens itself reports, kept across restarts in a small rotating file in the data folder (`/data/logs/netlens.log`, 3 files of at most 2 MB, the oldest lines are dropped). Choose *Errors*, *Warnings and errors* or *Everything*, search it, and **Download** it to send with a support question. The same lines appear in the container log (`docker logs netlens`), which is gone when the container is re-created and out of reach on many NAS systems. `NETLENS_LOG_LEVEL` (`debug`, `info`, `warning`, `error`) sets how much is written; the default is `info`. Requests are not in this log (that is the audit log in Settings), and passwords and tokens are never written to it.

**Resizing columns (every table).** Drag the right edge of a column heading to make that column wider or narrower; double-click the edge to go back to automatic widths. Netlens remembers the widths in your browser. Without a chosen width the table uses the space there is, so long text such as a scan error wraps instead of being cut off. This works on every table in Netlens (devices, services, reports, statistics, settings and so on); on a phone the tables scroll sideways instead.

### Scan progress

While a scan runs, the header shows what it is doing, for example `Deep scan · Service scan 45% · 12 hosts`, with a progress bar for the current nmap step, the **time the scan has taken so far and the typical duration of your recent scans of the same type** (the median of the last 20, so one scan that hung does not distort it), for example `1m 16s (typical 7m 26s)`. The strip appears under the header only while a scan runs. Scan failures are explained (for example missing network capabilities) in **Scans & events** and in the logs.

## How it works

### Quick scans

- Runs every 15 minutes (`NETLENS_QUICK_INTERVAL`); between two quick scans the always-on devices are pinged about once a minute
- Uses `nmap -T3` with top 100 TCP ports
- Host discovery via ARP and ping

### Deep scans

- Runs daily (`NETLENS_DEEP_INTERVAL`), first scan 10 minutes after start
- Top 1000 ports, `-sV` service versions, `-O` OS detection, `--traceroute`

### Name resolution

- Reverse DNS, mDNS, and SSDP

### MAC vendor

- Lookup from nmap's OUI table

### Device classification

- Rules based on vendor, OS, ports, and hostnames
- Owner can override classification

### Events

- `device_new`, `device_online`, `device_offline`, `ip_changed`, `port_opened`, `os_changed`

### Investigating a device that keeps going offline

A device that flaps is not always faulty: it may only stop answering Netlens. The **Stability** section of the Uptime card on the device page (administrators; click the arrow to expand it, the page stops refreshing while it is open) has an **Investigate** button that reads the scan history of the last 1-30 days and reports how often and for how long the device is missed, whether the devices behind it stayed online during its gaps (then it is running and merely not answering the probes; this needs the devices behind it to have it as their *Network position* parent), whether other devices were missed at the same moments (a scan problem rather than a device problem), whether it drops at a regular interval or at a certain time of day, and whether it slows down before it drops. **Run live test** then asks the device 8 times by ARP, ping and TCP, runs a real quick scan of just that device, and shows which probe goes unanswered: a device that answers ARP only now and then is the typical cause of a switch or access point that seems to flap while traffic through it is fine. It also checks the **address**: a device that keeps changing its address, or that answers on two addresses with the same MAC at the same time (a fixed address plus a DHCP lease, or a container or VM that shares a MAC), is flagged with the likely cause, because Netlens keeps one entry per MAC and would otherwise show it switching addresses at every scan. How Netlens handles it is described under *Several addresses on one network card*.

### Offline marking

Between scans the always-on devices are asked about once a minute (see *Quick checks between scans*); such a device is marked offline after three missed answers in a row and online again at its first answer.

A device that was online and is not seen by a scan is asked for once more on its own (a short `nmap -sn` with retries) before it is marked offline, because a big sweep gives up on devices that answer late. *Settings → Scan performance → Look again before marking a device offline* switches this off.

- Devices not seen inside scanned ranges are marked offline

## Map and relations

### Edge kinds

- **gateway** — default route, confidence 1.0 or heuristic 0.5
- **route** — traceroute hops
- **host-of** — VM or container to its hypervisor: exact when a hypervisor plugin (for example Proxmox) is enabled, otherwise a heuristic guess
- **manual** — drawn or deleted links in the UI; deleted inferred links stay hidden

### Map features

- Node positions saved when dragged
- PNG export
- CSV/JSON export of devices

## Web terminal

- SSH (asyncssh, password or private key) and Telnet in the browser via xterm.js over a WebSocket
- Only to devices in the inventory whose address is private (or inside configured ranges) and whose chosen port is open
- Credentials typed per session, sent once, never stored or logged
- SSH host keys trusted on first use, stored per device; changed key blocks connection with warning; owner can forget key to continue
- Idle timeout: 15 minutes
- Max 5 concurrent sessions
- `NETLENS_TERMINAL=off` disables it
- **Only on the local network by default.** A request that came through a reverse proxy (it carries `X-Forwarded-*` headers) is treated as coming from outside, so the terminal does not work on your HTTPS address; open `http://<netlens>:8080` on the local network instead. `NETLENS_TERMINAL_REMOTE` widens this: `off` (default), `lan` (also through a proxy when the client address the proxy reports is a local one; the proxy must set `X-Forwarded-For`, which the recipes above do or do by default) or `any`. It is an environment variable on purpose: nobody who reaches the web interface from outside can change it, and the on/off switch for the terminal (Settings) can only be changed from the local network either. The device page's console is in the left column (with a *Wide view* button) and the top bar has an **SSH** button that jumps to it.
- For a guarantee that does not depend on Netlens, also block it in the reverse proxy, for example nginx `location /api/terminal { return 404; }` or Caddy `respond /api/terminal/* 404`. Nginx Proxy Manager: *Custom Locations* with `/api/terminal` and an advanced `return 404;`.
- HTTP/HTTPS admin UIs opened via plain links ("Open" next to ports 80/443/...)

## Remote access

**Network → Remote access** lists the devices that have SSH (22), Telnet (23), RDP (3389) or VNC (5900–5909) open, and opens sessions on the right, in tabs. A device page has an RDP or VNC button when those ports are open.

- **SSH and Telnet** are the web terminal described above, nothing extra is needed.
- **RDP and VNC** need a small helper container, **guacd** from the Apache Guacamole project, which translates the remote desktop protocols for the browser. The page itself shows the three steps (add the service, let Netlens find it, check) with the lines to copy. In short, add this service to the compose file you run Netlens from and run `docker compose up -d`:

  ```yaml
    guacd:
      image: guacamole/guacd:1.5.5
      container_name: netlens-guacd
      restart: unless-stopped
      ports:
        - "127.0.0.1:4822:4822"
  ```

  Netlens runs on the host network in the supplied compose files, so it reaches the helper at `127.0.0.1:4822`, which is the default. Set `NETLENS_GUACD=host:port` if it lives elsewhere (for a Netlens container that is on a normal Docker network, give the helper no published port and use `NETLENS_GUACD=guacd:4822`), or `NETLENS_GUACD=off` to switch it off. Without the helper the page still lists SSH and Telnet and explains what is missing; the same lines are in `docker-compose.yml` as an optional block.
- **Who and where:** administrators only, from a direct connection on the local network, the same rule as the terminal (`NETLENS_TERMINAL`, `NETLENS_TERMINAL_REMOTE`; switched off in the demo). Only inventoried devices with a private address and that port seen open can be reached, and at most 5 sessions (terminal and remote desktop together) run at once; an idle session ends after 15 minutes.
- **Passwords** are typed for each session and sent once. With *Remember this login* they are stored encrypted with the Netlens key (see *Stored passwords*) and can be forgotten again on the same form; the browser never gets a saved password back.
- **Good to know:** the helper has no login of its own, so never publish its port to your network or the internet. RDP certificates are accepted without checking (Windows machines use self-signed ones); network level authentication works. Clipboard text goes both ways; drives, printers and sound are not redirected. The remote screen follows the size of the browser window (RDP) and *Fit* scales it.

## Speed tests

**Network → Speed tests** has four parts, and keeps every result (a year, at most 5000 results).

- **Internet speed** measures delay, jitter, download and upload against Cloudflare's nearest test server (`speed.cloudflare.com`, the same one its public speed test uses; no account, nothing is installed). A test takes about 20 seconds and on a fast line downloads a few hundred megabytes, so the automatic test is **off by default**; switch it on under the chart and pick every 1, 3, 6, 12 or 24 hours. A failed test (no internet) is recorded as a failure. Netlens contacts Cloudflare only when a test runs.
- **iperf3 server**: the image contains `iperf3`. Press **Start server** (default port 5201, changeable) and Netlens listens on all of its addresses (it runs on the host network). The page then shows the line to type on any other computer, for example `iperf3 -c 192.168.0.10`; add `-R` to test the other direction and `-P 4` for four parallel streams. Every test that connects is stored with the client's address. The server stays on after a restart and has no password (iperf3 has none), so switch it off when you are done. If another iperf3 already uses the port, Netlens reports that and stays off; pick another port.
- **iperf3 client**: type an address or choose an online device, and Netlens runs `iperf3 -c` against it (that host must run `iperf3 -s`): both directions, or one, 3 to 60 seconds, 1 to 16 streams.
- **Test from this device** runs in the browser, on any device, with nothing to install. The page downloads and uploads data from and to Netlens over four and three parallel connections for 8 seconds each and measures delay, so it shows the speed between that device and Netlens (a Wi-Fi spot, a cable, a powerline adapter). Open Netlens by its local address to measure only your local network; through a reverse proxy or the internet it measures that whole path. It is a browser test, not iperf: a browser cannot speak the iperf protocol, and a single browser rarely reaches more than a few Gbit/s. Add a label to remember where you tested.

The latest internet test also appears on the dashboard (an *Internet speed* card), in **Statistics → Speed tests**, in the statistics summary (`speed`, used by the Home Assistant integration, which has *Internet download speed*, *upload speed* and *ping* sensors) and in `/metrics` (`netlens_speedtest_*`, with two panels in the Grafana dashboard).

Only one internet or iperf3-client test runs at a time (a test needs the whole line). Administrators run the internet and iperf3 tests; viewers can run the browser test. In demo mode the history is made up and only the browser test works.

## Demo mode

Want to show Netlens to someone, or try it without a network? Start the same image with `NETLENS_DEMO=on`, as its own container next to
the real one (use a different name and port, and no volume). It builds a made-up home network of 46 devices with a month of history:
outages, a flaky smart plug, a switch that takes its cameras down, a power cut, DNS registration, Proxmox / Docker / Hyper-V / TrueNAS
guests, reverse-proxy sites with certificates, service checks and Wi-Fi roaming. A small simulator keeps it moving (devices go offline
and come back), and the map, hierarchy, uptime, statistics and settings pages all work.

```bash
docker compose -f docker-compose.demo.yml up -d      # then open http://<this-machine>:8081, sign in as demo / netlens-demo
```

Or add it to your own compose file: the real image, `NETLENS_DEMO: "on"`, a port and `tmpfs: ["/data:uid=10001,gid=10001"]`.

| Variable | Default | Meaning |
|---|---|---|
| `NETLENS_DEMO` | `off` | `on` switches demo mode on |
| `NETLENS_DEMO_RESET` | `daily` | `off`, `hourly` or `daily`: how often the data starts over |

The demo is read-only for visitors: the demo account sees every page, but every change (scans, settings, plugins, users) is refused
with a message. Nothing is scanned or sent, the web terminal is off, and the sign-in page shows the demo account. The addresses
and names are fictional (`192.168.42.0/24`, `home.example.net`).

## Security notes

- Access token required (cookie HttpOnly, SameSite=Strict, Secure behind HTTPS)
- Login rate limit: 5 wrong attempts a minute per client address and 20 per quarter hour per user name. Behind a reverse proxy set `NETLENS_TRUSTED_PROXIES`, otherwise all visitors share the proxy's address
- The API documentation pages and the version number are hidden from visitors who are not logged in; HSTS is sent over HTTPS
- No TLS built in — put behind a reverse proxy with HTTPS
  - `X-Forwarded-Proto` must be set
  - WebSocket upgrade must be forwarded
- Runs as non-root with file capabilities on nmap
- Only `NET_RAW` and `NET_ADMIN` capabilities
- Host networking
- Read-only root filesystem
- Security headers and CSP
- If you do open it to the internet: HTTPS through the proxy, a long random access token and passwords, `NETLENS_TRUSTED_PROXIES` set, the terminal left on its default (direct local connections only), and ideally an extra layer in front (an access list or VPN in the proxy, or an authenticating proxy)
- **A review against the OWASP lists** (Top 10:2021, API Security Top 10:2023 and the Top 10 for LLM applications) was made for 0.4.307 and its findings fixed: values that a device puts into a webhook address are escaped (a device could choose a name that changed the address), outbound addresses typed by an administrator (webhooks, the language model, the identity provider, the secrets server, the central Netlens) refuse the cloud metadata service, link-local addresses and `file:` addresses and are checked again on every redirect, request bodies are capped before they are read (4 MiB by default), XML from the network refuses DOCTYPE and entities, the most used passwords are refused, the `Server` header is gone, the prompts of the AI features say that names and messages from the network are data and never instructions, and CI runs a dependency audit and a static scan before an image is published. The remaining items (pinned requirements, signed images, built-in TLS, a tamper-evident audit log) are listed in `docs/SECURITY-ROADMAP.md`.
- Scanning only private ranges
- Treat the token like a root password because the terminal can reach devices

## Not implemented / limitations

- CDP neighbour discovery as a built-in scan feature (planned); the SNMP plugin already reads LLDP and Cisco CDP neighbours from your managed switches
- Switch-to-device links come only from traceroute/heuristics/manual
- Network health (Analysis → Network health) checks the IPv4 and IPv6 side of the network; IPv6 discovery is optional and limited: addresses of devices that the IPv4 scan found are shown (Settings → IPv6); devices that only have IPv6, IPv6 ranges and IPv6 in the map are not covered yet
- No vulnerability scanning
- No embedded proxying of device web UIs
- VNC/RDP only as links
- One scanning Netlens per network; more locations report to a central one (see Remote sites)

## Development

Want to help? See [CONTRIBUTING.md](CONTRIBUTING.md) (setup, how to send a change, plugins), the [Code of Conduct](CODE_OF_CONDUCT.md) and the [security policy](SECURITY.md) for private vulnerability reports.

```bash
python3 -m venv .venv
pip install -r requirements-dev.txt
python -m pytest
```

- About 600 tests (including a static check of the browser modules), no real network or nmap needed
- nmap output tested against XML fixtures in `tests/fixtures`

Run locally:

```bash
NETLENS_DATA_DIR=./data python -m app.main   # open http://localhost:8080 and create your account (or set NETLENS_TOKEN=dev to skip the wizard)
```

> nmap must be installed for real scans.

### Project layout

```
app/scanner      nmap runner, parsing, scheduling, relations
app/notify       notification channels (e-mail/SMTP, ntfy, Telegram, ...), quiet hours
app/plugins      plugin system: manifest and output contract, runner, registry, service; PLUGINS.md is the plugin guide
app/terminal     SSH/Telnet backends
app/api          REST API routers
app/uptime.py    uptime history, app/backup.py  backup and restore
app/forecast.py  when will a disk be full (growth trend) and the alert for it
app/reports.py   weekly summary and monthly availability report
app/probe_config.py  checks and monitors that the central Netlens sets up at a remote site
app/tsdb.py      metrics store (metrics.db): raw, 5-minute and hourly tiers behind the performance graphs
app/hostmetrics  health readings: SNMP client, SSH collector, monitors, limits and alerts
app/probes.py    remote sites (central side), app/central.py  reporting to a central Netlens (remote side)
app/rootcause.py groups alerts by the offline device that causes them
app/static       web UI (js/pages, js/cards)
tests
```

## Troubleshooting

- **The Scan log (Scans & events → Scans) says "A container setting is missing: nmap could not run because the container lacks the NET_RAW and NET_ADMIN capabilities" (older versions: "nmap could not run: it lacks the capabil…")**, or a scan finds nothing, or *Settings → Scan performance → Passive listening* says "Not running": the Netlens container was started without the host network or without the two capabilities. These are settings of the **container**, not of Netlens, and a running container never picks up new ones, so it has to be re-created. The container log then shows `scan N failed: SETTING MISSING on the netlens container ...` (`docker logs netlens`). Fix it where you run the container:

  | Where you run it | What to change |
  |---|---|
  | Compose file / stack | in the `netlens:` service add `network_mode: host` and `cap_add:` with `NET_RAW` and `NET_ADMIN` (same indentation as `image:`), then `docker compose up -d` |
  | Portainer stack | the same lines in the stack's editor, then **Update the stack** |
  | Portainer container form | **Network** tab = *host*; **Capabilities** tab: switch *NET_RAW* and *NET_ADMIN* on; **Duplicate/Edit** and deploy again (the volume at `/data` keeps your data) |
  | Synology | use **Container Manager → Project** with the compose file; the container wizard has no capability setting. Edit the project and **Build** again |
  | `docker run` | add `--network host --cap-add NET_RAW --cap-add NET_ADMIN` |

  **The capabilities are in the file, but scans still fail** (the container log says `dnet: Failed to open device eth0` or similar): the Scans page then shows *What Netlens found inside the container* and the most likely cause. Netlens checks, in this order: the capabilities in the container, `no-new-privileges`, the host network, and whether **nmap still has its file capability**. nmap runs as a normal user and depends on a capability that the image puts on the nmap file; some storage drivers and file systems drop it, so the container has the rights but nmap does not. Check it yourself: `sudo docker exec netlens getcap /usr/bin/nmap` should print `cap_net_admin,cap_net_raw=eip`; empty output means the capability was lost. If it is present and scans still fail, the cause is elsewhere: send the *What Netlens found inside the container* line from the Scans page and the output of `docker exec netlens ip -br link` and `docker exec netlens ip route` with your question.

  **On a Synology this is almost always the ext4 volume (storage driver aufs): see [Synology: scans fail on an ext4 volume (aufs)](#synology-scans-fail-on-an-ext4-volume-aufs) for the check and both fixes.**

  **Workaround (only if the capability is really lost).** Run the container as root and give it one more capability, so that root can still write its own data folder: in the `netlens:` service (same indentation as `image:`) add `user: "0:0"` and add `DAC_OVERRIDE` to the `cap_add:` list (`NET_RAW`, `NET_ADMIN`, `DAC_OVERRIDE`), then **re-create** the container (Synology: Project → Action → Stop, edit, **Build**). Without `DAC_OVERRIDE` Netlens cannot write `/data` and stops at start-up (a root without that capability obeys file permissions like anyone else). We tested this combination on a virtual Synology with an ext4 volume (aufs): scans work and the data folder is writable. Without `DAC_OVERRIDE` the container stops at start-up. The alternative that keeps everything as it is: run Container Manager on a btrfs volume.

  **What does that cost?** "Root" inside the container is not root on your NAS: the container is still not privileged, still has `cap_drop: ALL` apart from the three capabilities, a read-only file system, and sees only its own data volume, so it cannot touch the rest of the NAS's files. But three things get weaker: (1) with the host network, `NET_ADMIN` lets a process change the host's network settings (routes, firewall rules), and now the **whole Netlens process**, including the web server, plugins and the web terminal, holds it instead of only nmap; (2) `DAC_OVERRIDE` lets that process ignore file permissions inside the container (only `/data` and `/tmp` are writable, so little is reachable); (3) a flaw in Netlens would run as root in the container rather than as an unprivileged user. Use it only on a network you trust, only if the check above shows the capability is missing, keep the interface (port 8080) off the internet, and turn the web terminal off (`NETLENS_TERMINAL=off`) if you do not use it. It is a workaround; we are looking for a way that keeps the unprivileged user.

  Also make sure `no-new-privileges` is not set and the container is not started with `--cap-drop ALL` alone. Check with `docker inspect netlens --format '{{.HostConfig.NetworkMode}} {{.HostConfig.CapAdd}}'`: it should print `host [NET_RAW NET_ADMIN]`. The full explanation with an annotated example is under [Where do `NET_RAW` and `NET_ADMIN` go?](#where-do-net_raw-and-net_admin-go).
- **Container keeps restarting (running, then restarting):** the app is exiting at startup and `restart: unless-stopped` starts it again. The reason is in the container log:

  ```bash
  docker compose logs --tail 50 netlens      # or: docker logs --tail 50 netlens
  docker inspect netlens --format '{{.State.ExitCode}} {{.State.Error}}'
  ```

  Common causes and what the log shows:

  | Log message | Fix |
  |---|---|
  | `PermissionError: [Errno 13] Permission denied: '/data...'` | The data directory is not writable by the container user. Only happens with your own data folder: run `sudo chown 10001:10001 <that folder>` |
  | `Is a directory` / the page asks for a token you never set | Old files: the token is optional now. Use `docker-compose.simple.yml`, or leave `NETLENS_TOKEN` empty to get the first-start wizard |
  | `NETLENS_RANGES contains non-scannable range` | Use private ranges only, no larger than /20 |
  | `NETLENS_BIND must be in format host:port` | Fix the value, e.g. `0.0.0.0:8080` |
  | `address already in use` | Another service on the host already uses port 8080 (the container uses host networking). Change `NETLENS_BIND` |

  If `docker compose up` itself refuses to start, the message names the missing variable (none of the shipped compose files require one). Run `docker compose config` to see the final configuration with all variables filled in.
- **Proxmox sync fails:** the message on the plugin's settings page says why. `the TLS certificate could not be verified`: untick *Verify TLS certificate* (Proxmox's default certificate is self-signed). `authentication failed`: check the token ID (`user@realm!tokenname`), the secret, or the password. `permission denied (... PVEAuditor)`: give the token or user the PVEAuditor role on `/`. `cannot connect`: wrong URL/port or a firewall.
- **No notification mails:** use **Send test** on the e-mail channel first. Check that the channel is switched on and has the events you expect, that the device has not opted out, and the status line next to the channel for the last problem. Gmail and most providers need an app password, not your normal password.
- **A guest does not show under its Proxmox host:** the connector matches by MAC address, so Netlens must have scanned that guest at least once on the same network. Run a scan and press *Sync now*.
- **Health monitoring says "cannot be read":** the message on the device's Health monitoring card says why. SNMP: the device does not answer, so check that SNMP is switched on, the community string (many devices use `public`), that the device's access list allows this host, and the port (161). SSH: `the login was refused` means a wrong user name, password or key; `cannot connect` means the port is closed or a firewall is in the way. *Test* in the form shows what the device answers before you save. Windows needs the SNMP feature installed and a community set on it.
- **A remote site shows "Not heard from":** the remote Netlens has stopped reporting. Open its Settings → Report to a central Netlens: the status line says what went wrong (`cannot reach the central Netlens` is a network or address problem, `refused the token` means the token was replaced or the site removed). The remote Netlens only needs to be able to open an outgoing connection to the central one.
- **No devices found:** Check ranges, host networking, and that nmap has capabilities (the first Troubleshooting entry above). Scan errors appear under **Scans & events → Scans**, and the application's own log under **Scans & events → System log**.
- **OS detection empty:** Needs deep scan and root-capable nmap.
- **Terminal button missing:** Port 22/23 not seen open yet, `NETLENS_TERMINAL=off`, or you opened Netlens through a reverse proxy (see *Web terminal*).

## License

Netlens is free for **noncommercial use** under the [PolyForm Noncommercial License 1.0.0](LICENSE): you may run it at home, for
a hobby, for study or research, in a school or charity, change it and share it, as long as it is not for commercial purposes.
It is source-available, not "open source" in the OSI sense.

**Commercial use needs a commercial license.** That includes using it in a business, selling it, bundling it in a product, and
offering it as a paid or hosted service. To get one, send a private message through the maintainers' form (only they can see it):
**Security → Report a vulnerability** at <https://github.com/codeshrimp-dev/netlens/security/advisories/new>, start with "Commercial
license" in the first line, and say who you are and what you want to use Netlens for. Exceptions are possible, for example for the
workplace of someone who helps with the project.

Versions **0.3.142 and earlier** were published under the MIT License and stay available under it
([text](licenses/LICENSE-MIT-until-0.3.142.txt), and the git tag `mit-final`); the new license applies from 0.3.143. The
plugins in the plugin index are separate works with their own licenses (the index shows each one). Third-party components keep
their own licenses, see below.

## Support

Netlens is made in spare time. If it saved you some work, you can [buy me a coffee](https://buymeacoffee.com/codeshrimp).

## Third-party

- **vis-network** 9.1.9 (MIT) — vendored under `app/static/vendor`
- **xterm.js** 5.5.0 with addon-fit 0.10.0 (MIT) — vendored under `app/static/vendor`
- **qrcode-generator** 1.4.4 (MIT, Kazuhiko Arase; shows the QR code when a second factor is set up) — vendored under `app/static/vendor`, licence text in `licenses/`
- **guacamole-common-js** 1.5.0 (Apache License 2.0, the browser client of Apache Guacamole) — vendored under `app/static/vendor`, licence text in `licenses/`; the optional **guacd** helper is a separate container image from the Apache Guacamole project (Apache License 2.0), not part of Netlens
- **Python deps:** FastAPI, uvicorn, asyncssh, zeroconf
- **nmap** is required and installed in the image
<div align="center">

<img src="web/logo.webp" alt="KageFinder logo" width="180">

# KageFinder

**Subdomain discovery, asset inventory and bug bounty recon panel.**
Runs in Docker, installs with one command, with a Turkish and English interface.

[Türkçe](README.md) · [Install](#install) · [What it does](#what-it-does) · [Dependencies](#dependencies) · [API keys](#api-keys)

</div>

![KageFinder overview screen: discovery pipeline, priority targets and recent changes](docs/overview-en.webp)

KageFinder starts from a root domain and gathers its subdomains, live services and changes in one panel. It runs more than twenty discovery steps in order, merges the results, shows which source found what, and notifies you on Telegram or Discord when a new host or a status change appears.

> **Use it only on systems you are authorised to test.** Discovery and requests stay within the root domains you add to a project. Automatic WAF bypass, attempts to get around access control and credential harvesting are out of scope for this project.

If the project is useful to you, a ⭐ on the repository helps others find it.

## Install

All you need is [Docker](https://docs.docker.com/get-docker/) and Git. Go, Chromium and every discovery tool are installed inside the image.

**Windows**

```bat
git clone https://github.com/basriakkaya/kagefinder
cd kagefinder
kagefinder start
```

In PowerShell, type `.\kagefinder start`. You can also double-click `start.cmd` in the folder.

**Linux and macOS**

```sh
git clone https://github.com/basriakkaya/kagefinder
cd kagefinder
sh kagefinder.sh start
```

The command builds the image, starts the panel and prints its address. The first build takes a while because it downloads and compiles the tools and wordlists; later starts come from the cache. The panel listens on `127.0.0.1` only and is not reachable from outside.

| Command | What it does |
| --- | --- |
| `start` | Builds, starts and opens the panel |
| `stop` | Stops it and keeps the data |
| `restart` | Restarts it |
| `status` | Shows the service state |
| `logs` | Shows the last 100 log lines |
| `open` | Opens the panel (prints the address on Linux and macOS) |
| `update` | Pulls the latest version and restarts |

You can also check for a new version in the panel under **Settings → Update**.

<details>
<summary>If Docker runs inside a WSL distribution (no Docker Desktop)</summary>

Create a file named `kagefinder.local.cmd` next to `kagefinder.cmd` with the name of the distribution:

```bat
set "KAGEFINDER_WSL=Ubuntu"
```

This file is a personal setting and is not added to the repository.
</details>

### First use

1. Choose **New project** and enter a root domain you are authorised to test (for example `example.com`).
2. On the **Scope** page, pick the steps to run. Steps that send requests to the target carry an "Active" label.
3. Choose **Start scan**. Steps run in order and results appear as they arrive.
4. For more results, add your [API keys](#api-keys) under **Settings**.

## What it does

![Service list with one service open: status code, screenshot and priority reasons](docs/services-en.webp)

### Subdomain discovery

| Stage | Steps |
| --- | --- |
| Passive sources | Subfinder (with provider keys), assetfinder, Findomain, Amass (passive mode), crt.sh and CertSpotter certificate logs, GitHub code search, archive URLs (gau), network blocks (asnmap), RDAP |
| Derivation | Recursive discovery, permutation with alterx, **word learning from known names** (`api-eu-1` → `api-eu-2`), multi-level tries on sub-zones |
| Brute force | Three tiers: a built-in basic list, a 110,000-word wide list (dnsx), and a very wide list of roughly 3 million words (puredns + massdns). You can add your own lists in the panel; duplicate words are removed |
| Derived from DNS | Names in NS, MX, TXT/SPF and CNAME records, reverse DNS on neighbouring addresses, names in the CSP header |
| Wildcard check | No derivation on zones that answer with wildcard DNS; only names that really resolve are kept |

### Live observation

- **DNS and HTTP:** resolution with dnsx; status code, title, server, redirect and technology detection with httpx. HTTP and HTTPS are kept as separate services.
- **Screenshots:** taken with Chromium for each service and browsed as a gallery.
- **Port scan:** with naabu, enabled per project.
- **Certificate names:** tlsx reads the names in the certificates of live services.
- **Crawling:** katana follows links, scripts, `robots.txt` and the sitemap; API paths are extracted from JS files.
- **Virtual host discovery:** names that are not in DNS are tried as the Host header against live IP addresses (optional).

### Monitoring and prioritisation

- **Full scan and light pass:** between full scans, at an interval from 30 minutes to 6 hours, only passive sources, certificate logs and DNS are checked. When a new host appears, only that host is observed.
- **Notifications:** new hosts, new services, status changes (for example 403 → 200) and new certificate names are sent to Telegram or Discord as one digest.
- **Dangling CNAME detection:** hosts whose CNAME points to a cloud resource that no longer exists (subdomain takeover candidates) are flagged as findings.
- **Priority score:** services that are new, changed status, expose a login page or use an unusual port are ranked first.
- **Source yield:** shows how many hosts each source returned and how many only that source found.
- **Candidate roots:** other root domains seen next to in-scope names in certificates are listed; they are not scanned until you approve them.

### Also

- Path templates from JS and OpenAPI files, rule-based secret scanning with masked values
- CSV import and export, multiple projects, command palette (Ctrl+K)
- Two themes (black and green), Turkish and English interface

## Dependencies

What you need to install:

| Dependency | Version | Note |
| --- | --- | --- |
| [Docker Engine](https://docs.docker.com/engine/) or Docker Desktop | current | With the Compose v2 plugin (`docker compose`) |
| [Git](https://git-scm.com/) | any | To clone the repository and for `update` |
| Memory | at least 4 GB free | The container limit is 4 GB |
| Disk | a few GB | Image, wordlists and build cache |

Installed into the image automatically:

| Tool | Version | Role |
| --- | --- | --- |
| [subfinder](https://github.com/projectdiscovery/subfinder) | 2.17.0 | Passive subdomain discovery |
| [dnsx](https://github.com/projectdiscovery/dnsx) | 1.3.1 | DNS resolution and record reading |
| [httpx](https://github.com/projectdiscovery/httpx) | 1.13.0 | HTTP observation and screenshots |
| [alterx](https://github.com/projectdiscovery/alterx) | 0.1.0 | Permutation |
| [tlsx](https://github.com/projectdiscovery/tlsx) | 1.5.1 | Certificate names |
| [katana](https://github.com/projectdiscovery/katana) | 1.9.0 | Crawling |
| [naabu](https://github.com/projectdiscovery/naabu) | 2.8.0 | Port scan |
| [asnmap](https://github.com/projectdiscovery/asnmap) | 1.2.0 | Network blocks |
| [amass](https://github.com/owasp-amass/amass) | 4.2.0 | Extra passive sources |
| [findomain](https://github.com/Findomain/Findomain) | 10.0.1 | Passive subdomain discovery |
| [assetfinder](https://github.com/tomnomnom/assetfinder) | 0.1.1 | Passive subdomain discovery |
| [gau](https://github.com/lc/gau) | 2.2.4 | Archive URLs |
| [github-subdomains](https://github.com/gwen001/github-subdomains) | 1.2.2 | GitHub code search |
| [puredns](https://github.com/d3mondev/puredns) | 2.1.1 | Very wide brute force |
| [massdns](https://github.com/blechschmidt/massdns) | 1.1.0 | Resolver used by puredns |
| [WhatWeb](https://github.com/urbanadventurer/WhatWeb) | Debian package | Technology detection |
| Chromium | Debian package | Screenshots |

Wordlists and resolvers: [SecLists](https://github.com/danielmiessler/SecLists), [n0kovo_subdomains](https://github.com/n0kovo/n0kovo_subdomains), [trickest/resolvers](https://github.com/trickest/resolvers).

The panel itself is written with the Go standard library; it has no Go module dependencies and the interface loads nothing from outside (no CDN, no framework). If a tool fails to build or a list fails to download, the image is still created and the panel shows that step as "Not installed".

## API keys

It works without keys, but the largest gain in passive discovery comes from keyed sources. Keys are entered under **Settings → Provider keys**, stored only on your computer, and never sent back to the interface.

| Key | What it enables |
| --- | --- |
| GitHub token | GitHub code search and Subfinder's GitHub source |
| ProjectDiscovery (PDCP) key | The Chaos dataset and asnmap |
| Subfinder providers | SecurityTrails, Censys, Shodan, VirusTotal, BinaryEdge and others |
| Telegram bot token or Discord webhook URL | Notifications |

## Security

- The panel listens on `127.0.0.1` only; requests arriving under another host name and cross-site POSTs are rejected.
- The container runs with a read-only root file system, an unprivileged user and all capabilities dropped.
- Secrets found during analysis are shown masked; raw values are not written to logs or exports.
- Data lives in the `kagefinder_state` Docker volume; `stop` and `update` do not delete it.

## Layout

```
cmd/kagefinder     entry point
internal/app       data model, storage, discovery pipeline, tool wrappers, API
  pipeline.go      step list (registry) and the shared runner
  sources.go       wrappers for external tools
  discover.go      word learning, DNS mining, CertSpotter, takeover, virtual hosts
  wordlists.go     wordlist tiers
web                embedded interface (index.html, app.css, app.js, i18n.js, theme.js)
scripts/kf.sh      Compose commands
```

To add a discovery tool, write a wrapper in `sources.go` and add one line to the `registry` list in `pipeline.go`. Interface text lives in `web/i18n.js` in both languages. A missing translation or a missing step-to-tool mapping is caught by the tests that run during the build.

## Contributing and contact

For bug reports and suggestions, [open an issue](https://github.com/basriakkaya/kagefinder/issues) or write to `basriakkaya@pm.me`. Other projects: [kageterm.com](https://kageterm.com) and [kageai.tech](https://kageai.tech).

## Licence

[PolyForm Noncommercial 1.0.0](LICENSE.md). The source may be used, modified and shared freely for personal use, research, education and any other non-commercial purpose. Commercial use requires permission.

Third-party tools installed into the image remain under their own licences.

# PentAGI

| | |
|---|---|
| Kind | autonomous multi-agent pentest system |
| Upstream | [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) |
| Read at | commit [`bfe9bf15a5`](https://github.com/vxcontrol/pentagi/tree/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b) of 2026-12-05 |
| Language | Go |
| Licence of the upstream project | MIT with a separate EULA |

A server with a web interface that breaks a goal into tasks and gives them to specialist agents (pentester, coder, searcher, adviser and others). Commands run in a Docker container started for each flow; web pages are read through a separate headless-browser scraping service.

## How it runs

For penetration tests the worker container defaults to the project's Kali image. Each flow's container gets two published ports, counted up from 28000 on the operator's host, which the agent is told about so it can receive reverse connections. Commands have a 120 second default timeout and a 20 minute hard limit.

## What it does about being noticed

No identifier rotation or pacing in the code. The pentester prompt rules out UDP port scans and asks for quiet output flags such as nmap --open and msfconsole -q.

## What a defender can see

Scanning and exploitation carry the stock identifiers of Kali tools. The framework-specific part is the callback side: a reverse shell or out-of-band request from a compromised server goes to the scanning address on a port just above 28000. The scraper's own browser string is not in this repository.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| port | `28000-29999` | range | the attacked party | firewall or flow logs | medium | no | published listener ports on the operator host, two per flow, used for reverse connections and out-of-band callbacks | [backend/pkg/docker/client.go:36](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/docker/client.go#L36) |
| behaviour | `two listener ports per flow` | description | the attacked party | firewall or flow logs | medium | no | the agent has exactly two callback ports to work with | [backend/pkg/docker/client.go:44](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/docker/client.go#L44) |
| ua | `PentAGI/1.0` | exact | the operator's own network | egress proxy logs | high | no | search requests to a SearXNG instance | [backend/pkg/tools/searchers/searxng.go:121](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/tools/searchers/searxng.go#L121) |
| ua | `PentAGI-Installer/` | prefix | the operator's own network | egress proxy logs | high | no | installer update check | [backend/cmd/installer/checker/checker.go:19](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/cmd/installer/checker/checker.go#L19) |

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| vxcontrol/kali-linux | default worker image for penetration-test flows | [backend/pkg/config/config.go:68](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/config/config.go#L68) |
| terminal | 120 second default timeout, 20 minute hard limit | [backend/pkg/templates/prompts/pentester.tmpl:154](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/templates/prompts/pentester.tmpl#L154) |
| nmap | no UDP scans; --open asked for | [backend/pkg/templates/prompts/pentester.tmpl:158](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/templates/prompts/pentester.tmpl#L158) |
| scraper service | pages are fetched through /markdown?url= on a separate headless-browser service | [backend/pkg/tools/browser.go:397](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/tools/browser.go#L397) |

## Services the framework itself exposes

Operator side. Useful when you look for an installation inside your own network.

| Service | Port | Source |
|---|---|---|
| web interface and API (HTTPS), loopback by default in the compose file | 8443 | [docker-compose.yml:33](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/docker-compose.yml#L33) |

## Coverage in the Splunk app

| Rule id | Kind | Confidence | Search |
|---|---|---|---|
| `pentagi.ua.1` | client string of the framework's own housekeeping | high | 31 |
| `pentagi.ua.2` | client string of the framework's own housekeeping | high | 31 |

## Limits

The port base and the worker image are settings. The model picks every command.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

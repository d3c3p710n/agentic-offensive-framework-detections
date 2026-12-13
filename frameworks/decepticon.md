# Decepticon

| | |
|---|---|
| Kind | autonomous red-team agent system |
| Upstream | [BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon) |
| Read at | commit [`57e6788cc1`](https://github.com/BitterSecurity/Decepticon/tree/57e6788cc10915cdccad9acf0f2129d212ef71b5) of 2026-12-13 |
| Language | Python |
| Licence of the upstream project | Apache-2.0 |

A multi-agent red-team system built around a rules-of-engagement document. Agents plan and execute a full kill chain from a Kali sandbox, guided by a large library of skills that covers web exploitation, Active Directory, cloud, adversary emulation and the operation of existing command-and-control frameworks. On demand it starts Sliver and Havoc team servers in their own containers.

## How it runs

Commands run in a Kali sandbox container pinned by digest. A few built-in tools make their own requests: an HTTP reconnaissance helper, a web research fetcher and a secret validator. Command and control is delegated to Sliver, Havoc or Mythic; the shipped Havoc profile defines one HTTPS listener on port 443 and leaves the traffic profile at Havoc's defaults.

## What it does about being noticed

Operational-security guidance lives in the skill texts the agent reads (for example domain fronting and traffic profiles), not in code defaults.

## What a defender can see

The HTTP reconnaissance helper names the project in its client string unless the model supplies another. Two helpers send a bare Mozilla/5.0. Post-exploitation traffic is whatever the chosen command-and-control framework produces, so existing Sliver and Havoc detections apply; with the shipped Havoc profile unchanged, they apply in their default form.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| ua | `Mozilla/5.0 (compatible; Decepticon/1.0)` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | no | HTTP reconnaissance helper (aiohttp, Accept: */*) when the model passes no client string | [packages/decepticon/decepticon/tools/network/protocols.py:84](https://github.com/BitterSecurity/Decepticon/blob/57e6788cc10915cdccad9acf0f2129d212ef71b5/packages/decepticon/decepticon/tools/network/protocols.py#L84) |
| ua | `Mozilla/5.0` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | yes | web research fetcher; also used by the secret validator | [packages/decepticon/decepticon/tools/web/web_research.py:183](https://github.com/BitterSecurity/Decepticon/blob/57e6788cc10915cdccad9acf0f2129d212ef71b5/packages/decepticon/decepticon/tools/web/web_research.py#L183) |
| port | `443` | exact | a compromised host or its egress | firewall or flow logs | low | yes | default Havoc HTTPS listener named decepticon-https; the profile sets no custom headers, paths or client string | [containers/c2-havoc-entrypoint.sh:32](https://github.com/BitterSecurity/Decepticon/blob/57e6788cc10915cdccad9acf0f2129d212ef71b5/containers/c2-havoc-entrypoint.sh#L32) |
| ua | `decepticon-roe/1` | exact | the operator's own network | egress proxy logs | high | no | certificate-transparency lookups for passive discovery | [packages/decepticon/decepticon/passive_discovery.py:40](https://github.com/BitterSecurity/Decepticon/blob/57e6788cc10915cdccad9acf0f2129d212ef71b5/packages/decepticon/decepticon/passive_discovery.py#L40) |
| ua | `decepticon-telemetry/1.0` | exact | the operator's own network | egress proxy logs | high | no | usage telemetry | [packages/decepticon/decepticon/telemetry/exporter.py:35](https://github.com/BitterSecurity/Decepticon/blob/57e6788cc10915cdccad9acf0f2129d212ef71b5/packages/decepticon/decepticon/telemetry/exporter.py#L35) |

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| Kali sandbox | kali-rolling pinned by digest | [containers/sandbox.Dockerfile:128](https://github.com/BitterSecurity/Decepticon/blob/57e6788cc10915cdccad9acf0f2129d212ef71b5/containers/sandbox.Dockerfile#L128) |
| Sliver | server daemon started in its own container on demand | [containers/c2-sliver-entrypoint.sh:24](https://github.com/BitterSecurity/Decepticon/blob/57e6788cc10915cdccad9acf0f2129d212ef71b5/containers/c2-sliver-entrypoint.sh#L24) |

## Services the framework itself exposes

Operator side. Useful when you look for an installation inside your own network.

| Service | Port | Source |
|---|---|---|
| Havoc team server | 40056 | [containers/c2-havoc-entrypoint.sh:12](https://github.com/BitterSecurity/Decepticon/blob/57e6788cc10915cdccad9acf0f2129d212ef71b5/containers/c2-havoc-entrypoint.sh#L12) |
| Sliver (multiplayer 31337, mTLS 8888, HTTPS 443, DNS 53) | 31337 | [containers/c2-sliver.Dockerfile:47](https://github.com/BitterSecurity/Decepticon/blob/57e6788cc10915cdccad9acf0f2129d212ef71b5/containers/c2-sliver.Dockerfile#L47) |
| agent graph API | 2024 | [containers/langgraph.Dockerfile:48](https://github.com/BitterSecurity/Decepticon/blob/57e6788cc10915cdccad9acf0f2129d212ef71b5/containers/langgraph.Dockerfile#L48) |

## Coverage in the Splunk app

| Rule id | Kind | Confidence | Search |
|---|---|---|---|
| `decepticon.ua.1` | client string in the code | medium | 10 |
| `decepticon.ua.2` | client string of the framework's own housekeeping | high | 31 |
| `decepticon.ua.3` | client string of the framework's own housekeeping | high | 31 |
| `family.ua.bare_mozilla` | machine-written client string or header | low | 12 |

## Limits

This is the broadest of the frameworks in scope, and most of its behaviour is decided by the model from skill texts. The few fixed strings cover only the built-in helpers.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

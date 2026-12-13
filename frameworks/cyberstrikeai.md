# CyberStrikeAI

| | |
|---|---|
| Kind | AI attack platform with its own command-and-control and web shell manager |
| Upstream | [Sycun/CyberStrikeAI](https://github.com/Sycun/CyberStrikeAI) |
| Read at | commit [`01a030797a`](https://github.com/Sycun/CyberStrikeAI/tree/01a030797a90aea53fa1542fead8a61acc93c376) of 2026-12-12 |
| Language | Go |
| Licence of the upstream project | Apache-2.0 |

A web platform in which an agent drives about a hundred scanner and exploitation tools through YAML tool definitions, with role presets, a knowledge base and an attack-chain graph. It also contains a command-and-control module that builds Go beacons, and a manager for web shells already planted on a target. The original repository is no longer available on GitHub; the last commit of the original line in this history is dated 19 November 2026. This record is taken from a public continuation, and the beacon and web shell indicators below were also checked in that last original commit.

## How it runs

Tools run on the platform host (the image is Kali-based) with arguments from the tool definitions unless the model overrides them. The beacon speaks HTTP, WebSocket or raw TCP to a listener and polls at a fixed interval with optional jitter. The web shell manager sends each command as a form field or query parameter to the shell's address.

## What it does about being noticed

The beacon's browser string and paths are fields of a profile, so an operator can change them. The defaults are what a first-time user gets.

## What a defender can see

Three network signatures come from the platform's own code rather than from a scanner. Beacon requests carry two custom headers and, by default, a browser string that stops after the WebKit token, on five fixed paths with a five second rhythm. Web shell commands arrive with a client string that names the product. Both were present in the original project's last commit as well.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| header | `X-Implant-Token` | contains | a compromised host or its egress | egress proxy logs | high | no | sent by the HTTP beacon on every request, together with X-Session-Token; seen on an egress proxy or by TLS inspection | [internal/c2/payload_templates/beacon.go.tmpl:375](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/internal/c2/payload_templates/beacon.go.tmpl#L375) |
| header | `X-Session-Token` | contains | a compromised host or its egress | egress proxy logs | high | no | second custom header of the HTTP beacon | [internal/c2/payload_templates/beacon.go.tmpl:376](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/internal/c2/payload_templates/beacon.go.tmpl#L376) |
| ua | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36` | exact | a compromised host or its egress | egress proxy logs | medium | yes | default browser string compiled into a beacon | [internal/c2/payload_builder.go:139](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/internal/c2/payload_builder.go#L139) |
| path | `/check_in` | exact | a compromised host or its egress | egress proxy logs | medium | no | default beacon check-in path; the others are /tasks, /result, /upload and /file/ | [internal/c2/types.go:151](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/internal/c2/types.go#L151) |
| behaviour | `beacon polls every 5 seconds by default` | description | a compromised host or its egress | egress proxy logs | medium | no | fixed-interval outbound requests from a compromised host | [internal/c2/payload_builder.go:132](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/internal/c2/payload_builder.go#L132) |
| ua | `Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | web shell manager; each command is a POST form field or GET parameter, named cmd by default | [internal/handler/webshell.go:809](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/internal/handler/webshell.go#L809) |
| ua | `Mozilla/5.0 (compatible; CyberStrikeAI/1.0)` | exact | the operator's own network | egress proxy logs | high | no | requests of the built-in web search client to the configured search API; not sent to a target | [internal/websearch/search.go:175](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/internal/websearch/search.go#L175) |
| ua | `CyberStrikeAI/1.0` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | no | web research module: its page reader always sends it, its HTTP request tool sends it when the caller sets no client string | [internal/webresearch/http.go:211](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/internal/webresearch/http.go#L211) |
| ua | `CyberStrikeAI-ASM/1.0` | exact | the operator's own network | egress proxy logs | high | no | client of an asset-management API; added in the continuation, absent from the original | [internal/asm/arl.go:108](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/internal/asm/arl.go#L108) |

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| nmap | -sT -sV -sC | [tools/nmap.yaml:4](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/tools/nmap.yaml#L4) |
| ffuf | wordlist /usr/share/wordlists/dirb/common.txt, match codes 200,204,301,302,307,401,403 | [tools/ffuf.yaml:38](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/tools/ffuf.yaml#L38) |
| gobuster | dir mode, wordlist /usr/share/wordlists/dirb/common.txt | [tools/gobuster.yaml:46](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/tools/gobuster.yaml#L46) |

## Services the framework itself exposes

Operator side. Useful when you look for an installation inside your own network.

| Service | Port | Source |
|---|---|---|
| web platform, bound to all interfaces by default in the compose file | 8080 | [docker-compose.yml:18](https://github.com/Sycun/CyberStrikeAI/blob/01a030797a90aea53fa1542fead8a61acc93c376/docker-compose.yml#L18) |

## Coverage in the Splunk app

| Rule id | Kind | Confidence | Search |
|---|---|---|---|
| `cyberstrikeai.ua.1` | client string in the code | high | 10 |
| `cyberstrikeai.ua.2` | client string of the framework's own housekeeping | high | 31 |
| `cyberstrikeai.ua.3` | client string in the code | medium | 10 |
| `cyberstrikeai.ua.4` | client string of the framework's own housekeeping | high | 31 |
| `family.ua.truncated` | machine-written client string or header | medium | 12 |
| `cyberstrikeai.beacon.paths` | implant default profile | medium | 30 |

## Limits

Beacon traffic can be encrypted and re-profiled. The asset-management client string exists only in the continuation, not in the original.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

# CAI (Cybersecurity AI)

| | |
|---|---|
| Kind | agent framework with many security agent presets |
| Upstream | [aliasrobotics/cai](https://github.com/aliasrobotics/cai) |
| Read at | commit [`6dc7925777`](https://github.com/aliasrobotics/cai/tree/6dc79257777f5f1c9500b4d2319935d34a47412e) of 2026-08-22 |
| Language | Python |
| Licence of the upstream project | MIT parts plus a research-only licence |

A framework for building security agents, shipped with presets such as red teamer, bug bounty hunter, web pentester, retester and replay-attack agent. Tools are thin wrappers that pass the model's arguments to nmap, curl, wget, netcat or a generic shell, plus a web fetcher, web shell helpers and an SSH helper. The public repository's default branch, named archive, holds a single snapshot commit.

## How it runs

Commands run on the operator's machine, in a container or over SSH, as the operator configures. The development container is Kali with the full headless tool set. The model supplies every argument, so there are no default scanner flags.

## What it does about being noticed

The web fetcher sends browser-like headers, and when a page looks like an anti-bot challenge it retries through a library that imitates Chrome 124's TLS handshake. The browser string can be replaced through an environment variable described as an operational-security override.

## What a defender can see

The fetcher's default browser string is malformed: it says Chrome/124.0, where every real Chrome sends four numbers. Its Accept value asks for PDF and JSON, which browsers do not. The retry path pairs that string with a Chrome 124 handshake, which is a version real users left long ago. Everything else looks like hand-driven nmap, curl and netcat.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| ua | `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | no | default of the web fetcher; note the two-part Chrome version | [src/cai/tools/web/fetch_url.py:228](https://github.com/aliasrobotics/cai/blob/6dc79257777f5f1c9500b4d2319935d34a47412e/src/cai/tools/web/fetch_url.py#L228) |
| header | `Accept: text/html,application/xhtml+xml,application/xml;q=0.9,application/pdf,application/json;q=0.9,*/*;q=0.5` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | Accept value of the web fetcher | [src/cai/tools/web/fetch_url.py:231](https://github.com/aliasrobotics/cai/blob/6dc79257777f5f1c9500b4d2319935d34a47412e/src/cai/tools/web/fetch_url.py#L231) |
| behaviour | `retry with an imitated Chrome 124 TLS handshake after an anti-bot page` | description | the attacked party | web, WAF or reverse-proxy logs | high | no | second request for the same address with a different TLS fingerprint | [src/cai/tools/web/fetch_url.py:309](https://github.com/aliasrobotics/cai/blob/6dc79257777f5f1c9500b4d2319935d34a47412e/src/cai/tools/web/fetch_url.py#L309) |
| payload | `<?php system($_GET['cmd']); ?>` | contains | the attacked party | web, WAF or reverse-proxy logs | medium | yes | body of the generated web shell, uploaded as shell.php by default and driven with ?cmd= | [src/cai/tools/web/webshell_suit.py:20](https://github.com/aliasrobotics/cai/blob/6dc79257777f5f1c9500b4d2319935d34a47412e/src/cai/tools/web/webshell_suit.py#L20) |

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| nmap | arguments supplied by the model | [src/cai/tools/reconnaissance/nmap.py:21](https://github.com/aliasrobotics/cai/blob/6dc79257777f5f1c9500b4d2319935d34a47412e/src/cai/tools/reconnaissance/nmap.py#L21) |
| curl | arguments supplied by the model | [src/cai/tools/reconnaissance/curl.py:21](https://github.com/aliasrobotics/cai/blob/6dc79257777f5f1c9500b4d2319935d34a47412e/src/cai/tools/reconnaissance/curl.py#L21) |
| kali-linux-headless | tool set of the development container | [.devcontainer/Dockerfile:92](https://github.com/aliasrobotics/cai/blob/6dc79257777f5f1c9500b4d2319935d34a47412e/.devcontainer/Dockerfile#L92) |

## Coverage in the Splunk app

| Rule id | Kind | Confidence | Search |
|---|---|---|---|
| `cai.ua.1` | client string in the code | medium | 10 |
| `family.ua.chrome_two_part` | machine-written client string or header | medium | 12 |
| `family.accept.non_browser` | machine-written client string or header | medium | 12 |

## Limits

The model chooses all tool arguments. The fetcher is used for pages the agent wants to read, which may or may not include the target.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

# HexStrike AI

| | |
|---|---|
| Kind | MCP tool server |
| Upstream | [0x4m4/hexstrike-ai](https://github.com/0x4m4/hexstrike-ai) |
| Read at | commit [`d689933ff5`](https://github.com/0x4m4/hexstrike-ai/tree/d689933ff579d839c676c82b231f8e98326c5f04) of 2026-08-03 |
| Language | Python |
| Licence of the upstream project | MIT |

A Flask API plus an MCP bridge that lets any MCP-capable LLM client (the README names Claude Desktop, Cursor and others) run about 150 offensive tools on the operator's own machine. HexStrike supplies the tool wrappers and their default arguments; the planning is done by whichever model the operator connects.

## How it runs

Tools run directly on the operator's host through a shell (no sandbox container in the repository). Each /api/tools/<name> route builds one command line from request parameters, so when the model leaves a parameter out, the wrapper's default applies.

## What it does about being noticed

An optional "stealth" context slows the wrappers (nmap -T2 instead of -T4, masscan rate 100 instead of 1000, rustscan batch 500). It does not change any client identifier.

## What a defender can see

Three client identifiers are hard-coded and name the tool. Everything else reaches the target as an ordinary scanner (nmap, gobuster, nuclei, sqlmap and so on) with that scanner's own defaults, so the remaining signal is the mix and order of scanners from one source.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| ua | `HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | requests session of the built-in HTTP testing framework (repeater and intruder functions) | [hexstrike_server.py:13287](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L13287) |
| ua | `HexStrike-BrowserAgent/1.0 (Security Testing)` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | headless Chrome driven by Selenium, window 1920x1080 | [hexstrike_server.py:13644](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L13644) |
| ua | `Mozilla/5.0 (Compatible Exploit)` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | no | header in the generated web RCE exploit template; sent only if the generated script is run unchanged | [hexstrike_server.py:7098](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L7098) |

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| nmap | -sCV with -T4 -Pn | [hexstrike_server.py:10335](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L10335) |
| gobuster | dir mode, wordlist /usr/share/wordlists/dirb/common.txt | [hexstrike_server.py:10384](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L10384) |
| dirb | wordlist /usr/share/wordlists/dirb/common.txt | [hexstrike_server.py:10963](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L10963) |
| nuclei | -u <target>, no severity or tag filter | [hexstrike_server.py:10447](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L10447) |
| nikto | -h <target> | [hexstrike_server.py:11001](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L11001) |
| sqlmap | -u <url> --batch | [hexstrike_server.py:11031](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L11031) |
| hydra | -t 4 | [hexstrike_server.py:11118](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L11118) |
| ffuf | match codes 200,204,301,302,307,401,403 | [hexstrike_server.py:11247](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L11247) |
| ffuf | -mc 200,201,202,204,301,302,307,401,403,405 -t 50 in the bug-bounty workflow | [hexstrike_server.py:14880](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L14880) |
| masscan | ports 1-65535, rate 1000 | [hexstrike_server.py:11532](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L11532) |
| rustscan | ulimit 5000, batch size 4500 | [hexstrike_server.py:11497](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L11497) |

## Services the framework itself exposes

Operator side. Useful when you look for an installation inside your own network.

| Service | Port | Source |
|---|---|---|
| Flask API (156 routes, 90 under /api/tools/) (binds 127.0.0.1 unless HEXSTRIKE_HOST is set; /health lists installed tools) | 8888 | [hexstrike_server.py:98](https://github.com/0x4m4/hexstrike-ai/blob/d689933ff579d839c676c82b231f8e98326c5f04/hexstrike_server.py#L98) |

## Coverage in the Splunk app

| Rule id | Kind | Confidence | Search |
|---|---|---|---|
| `hexstrike-ai.ua.1` | client string in the code | high | 10 |
| `hexstrike-ai.ua.2` | client string in the code | high | 10 |
| `hexstrike-ai.ua.3` | client string in the code | medium | 10 |

## Limits

Wrapper defaults only apply when the model does not pass its own arguments. The hard-coded identifiers belong to three built-in components; an operator who only uses the external scanners never sends them.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

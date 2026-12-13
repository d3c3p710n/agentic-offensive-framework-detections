# Cairn

| | |
|---|---|
| Kind | blackboard orchestrator over coding-agent CLIs |
| Upstream | [oritera/Cairn](https://github.com/oritera/Cairn) |
| Read at | commit [`8e7e0ea675`](https://github.com/oritera/Cairn/tree/8e7e0ea67552383851dfcabfba0c4e9c8d007878) of 2026-09-07 |
| Language | Python |
| Licence of the upstream project | AGPL-3.0 |

A server that keeps a graph of facts and intents for each project, and a dispatcher that hands each intent to a worker. The workers are ordinary coding-agent command-line tools (Claude Code, Codex, pi) started inside one Kali container per project. Cairn itself sends nothing to the target; the agent CLI does, with whatever Kali tool it picks.

## How it runs

One worker container per project, started with host networking, so traffic leaves with the operator host's address. Three task types: bootstrap (one direct attempt), reason (propose at most two new intents) and explore (work one intent). Each task has a 300 second budget plus 90 seconds to summarise.

## What it does about being noticed

None in the code. The container instructions tell the agent to use the operator's public address for reverse shells, out-of-band data and callback web servers, kept alive in tmux sessions.

## What a defender can see

No client identifier of its own. What is fixed is the shape: up to four workers per project (eight overall) probing the same target at once, each in a burst of at most about five minutes, with the tools of a stock Kali image plus nuclei 3.7.1, and callbacks to listeners on the source address.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| behaviour | `up to 4 concurrent workers per project, 8 overall` | description | the attacked party | web, WAF or reverse-proxy logs | medium | no | parallel independent probing sessions from one source | [dispatch.example.yaml:17](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/dispatch.example.yaml#L17) |
| behaviour | `explore tasks are cut off after 300 seconds` | description | the attacked party | web, WAF or reverse-proxy logs | medium | no | activity arrives in bursts of at most about five minutes per intent | [dispatch.example.yaml:39](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/dispatch.example.yaml#L39) |
| behaviour | `worker container uses host networking` | description | the attacked party | web, WAF or reverse-proxy logs | medium | no | scans and callback listeners share the operator host's address | [dispatch.example.yaml:46](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/dispatch.example.yaml#L46) |

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| nuclei | version 3.7.1 pinned in the worker image, community templates | [container/Dockerfile:24](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/container/Dockerfile#L24) |
| kali-linux-headless | full Kali headless tool set in the worker image | [container/Dockerfile:4](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/container/Dockerfile#L4) |
| dirsearch, naabu, nikto, netexec, chisel | added to the worker image | [container/Dockerfile:15](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/container/Dockerfile#L15) |
| playwright-cli | Chromium, installed globally in the worker image | [container/Dockerfile:19](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/container/Dockerfile#L19) |
| claude-code | 2.1.98, one of three worker types | [container/Dockerfile:68](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/container/Dockerfile#L68) |

## Services the framework itself exposes

Operator side. Useful when you look for an installation inside your own network.

| Service | Port | Source |
|---|---|---|
| Cairn server (FastAPI, page title "Cairn") | 8000 | [cairn/src/cairn/cli.py:18](https://github.com/oritera/Cairn/blob/8e7e0ea67552383851dfcabfba0c4e9c8d007878/cairn/src/cairn/cli.py#L18) |

## Coverage in the Splunk app

No rule of its own. The behaviour searches (20, 21), the callback searches (22, 23) and the behaviour models of the ARTEX ML pack apply to any framework.

## Limits

All tool choices are made by the model at run time. The numbers come from the example dispatch file and are the operator's to change.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

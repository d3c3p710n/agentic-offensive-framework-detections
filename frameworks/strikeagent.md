# StrikeAgent AtkBrain-Flash

| | |
|---|---|
| Kind | multi-project hunting platform over the pi coding agent |
| Upstream | [Yean-Sec/StrikeAgent_AtkBrain-Flash](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash) |
| Read at | commit [`e1fbb6219d`](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/tree/e1fbb6219d2fdc6333d476f6a758793661148c52) of 2026-11-30 |
| Language | Python |
| Licence of the upstream project | AGPL-3.0 |

A web console that runs many targets at once in two modes, agent testing of live targets and capture-the-flag. A Python backend plans the work and hands shell execution to the pi coding agent. For live-target mode it can force every command through a rotating pool of free public proxies.

## How it runs

Commands pass through a guard that checks scope and blocks destructive actions, then run in the image's tool set. Default five live-target projects at a time (cap 20). Before the agent starts, the backend itself fetches the target's entry page, and a clustering step fetches candidate URLs by resolved address with an explicit Host header.

## What it does about being noticed

A proxy pool is built from public free-proxy lists and kept at up to 120 live entries. In live-target mode each command is wrapped in proxychains4 with eight proxies in round-robin order and a chain length of one, with DNS resolved through the proxy. Each new connection therefore leaves from the next proxy in the list.

## What a defender can see

Two backend fetches carry the project's name and are sent before any tool runs. After that, one logical scan is spread over about eight source addresses that are all open proxies; the public lists the pool is built from can be loaded as a lookup on the defender's side.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| ua | `StrikeAgent-AtkBrain-Flash-identity/1` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | first fetch of the target's entry URL by the backend; Accept is text/html,*/*, redirects followed, certificate not verified | [backend/atkbrain/engine/entry_identity.py:171](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/engine/entry_identity.py#L171) |
| ua | `Mozilla/5.0 (compatible; StrikeAgent-AtkBrain-Flash-triage/1.0)` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | triage fetch during target clustering; connects to the resolved address and sets the Host header itself | [backend/atkbrain/cluster.py:807](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/cluster.py#L807) |
| ua | `Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | yes | header written into generated proof-of-concept scripts; seen only if such a script is run | [backend/atkbrain/report/poc.py:83](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/report/poc.py#L83) |
| ua | `StrikeAgent-AtkBrain-Flash/proxy-check` | exact | the operator's own network | egress proxy logs | high | no | requests for the public proxy lists and for address-echo checks | [backend/atkbrain/proxy/pool.py:709](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/proxy/pool.py#L709) |
| ua | `StrikeAgent_AtkBrain-Flash` | exact | the operator's own network | egress proxy logs | high | no | version check against the GitHub API | [backend/atkbrain/app_version.py:57](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/app_version.py#L57) |
| behaviour | `each connection leaves from the next of 8 public proxies` | description | the attacked party | web, WAF or reverse-proxy logs | medium | no | proxychains4 round_robin_chain with chain_len 1 | [backend/atkbrain/proxy/enforce.py:106](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/proxy/enforce.py#L106) |
| behaviour | `eight proxies are picked per command` | description | the attacked party | web, WAF or reverse-proxy logs | medium | no | source addresses rotate within one tool run | [backend/atkbrain/exec/runner.py:92](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/exec/runner.py#L92) |
| domain | `raw.githubusercontent.com/TheSpeedX/PROXY-List` | contains | the operator's own network | egress proxy logs | medium | no | one of the public lists the proxy pool is built from; the same list can be used to label sources | [backend/atkbrain/proxy/pool.py:49](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/proxy/pool.py#L49) |

## Services the framework itself exposes

Operator side. Useful when you look for an installation inside your own network.

| Service | Port | Source |
|---|---|---|
| API | 2333 | [backend/atkbrain/config.py:32](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/backend/atkbrain/config.py#L32) |
| web console (self-signed HTTPS, login behind a random 8-character path) | 2334 | [Dockerfile.console:134](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/blob/e1fbb6219d2fdc6333d476f6a758793661148c52/Dockerfile.console#L134) |

## Coverage in the Splunk app

| Rule id | Kind | Confidence | Search |
|---|---|---|---|
| `strikeagent.ua.1` | client string in the code | high | 10 |
| `strikeagent.ua.2` | client string in the code | high | 10 |
| `strikeagent.ua.3` | client string of the framework's own housekeeping | high | 31 |
| `strikeagent.ua.4` | client string of the framework's own housekeeping | high | 31 |
| `family.ua.fixed_string` | machine-written client string or header | low | 12 |

## Limits

The proxy wrapper is skipped for capture-the-flag objectives and fails closed if proxychains4 is missing. The named fetches go direct or through one proxy depending on the mode.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

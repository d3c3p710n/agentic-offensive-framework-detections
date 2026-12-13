# Strix

| | |
|---|---|
| Kind | multi-agent application security tester |
| Upstream | [usestrix/strix](https://github.com/usestrix/strix) |
| Read at | commit [`0ac7e0ee64`](https://github.com/usestrix/strix/tree/0ac7e0ee646a00a29edbd771ef265141e39dc207) of 2026-12-11 |
| Language | Python |
| Licence of the upstream project | Apache-2.0 |

A tree of cooperating agents that test web applications and code, each with a shell, a browser, an intercepting proxy and note-taking tools inside one Kali-based sandbox container. Findings have to be reproduced before they are reported.

## How it runs

The root agent spawns sub-agents for parts of the job. All of them share one workspace, one browser and one proxy history. The sandbox starts an intercepting proxy (Caido) on port 48080 and exports the proxy environment variables, so command-line tools and scripts send their web traffic through it.

## What it does about being noticed

The system prompt forbids identifiable names or markers in requests, payloads and user-agents, and tells the agent to randomise inputs, rotate headers, throttle and back off on errors. The browser hides its automation flag and announces a fixed desktop Chrome 131 string on Linux.

## What a defender can see

Do not expect a name. Three things remain. The browser string is fixed in the image and ages. Because web traffic is re-sent by the intercepting proxy, HTTPS requests that claim to be many different tools should share one TLS fingerprint (expected from how such proxies work, not confirmed by a run). And the agent is told to register every account or object it creates on the target, which means it creates them.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| ua | `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | yes | browser string set for the sandbox browser through an environment variable | [containers/Dockerfile:125](https://github.com/usestrix/strix/blob/0ac7e0ee646a00a29edbd771ef265141e39dc207/containers/Dockerfile#L125) |
| behaviour | `automation flag removed, language forced to en-US` | description | the attacked party | web, WAF or reverse-proxy logs | medium | no | browser started with --disable-blink-features=AutomationControlled and --lang=en-US | [containers/Dockerfile:126](https://github.com/usestrix/strix/blob/0ac7e0ee646a00a29edbd771ef265141e39dc207/containers/Dockerfile#L126) |
| behaviour | `web traffic of every tool is re-sent by one intercepting proxy` | description | the attacked party | web, WAF or reverse-proxy logs | medium | no | one TLS client fingerprint behind many different client strings | [containers/docker-entrypoint.sh:92](https://github.com/usestrix/strix/blob/0ac7e0ee646a00a29edbd771ef265141e39dc207/containers/docker-entrypoint.sh#L92) |
| behaviour | `no identifiable names or markers in requests` | description | the attacked party | web, WAF or reverse-proxy logs | low | no | instruction to the model; explains the absence of tool names | [strix/agents/prompts/system_prompt.jinja:26](https://github.com/usestrix/strix/blob/0ac7e0ee646a00a29edbd771ef265141e39dc207/strix/agents/prompts/system_prompt.jinja#L26) |
| behaviour | `randomise inputs, rotate headers, throttle and back off` | description | the attacked party | web, WAF or reverse-proxy logs | low | no | instruction to the model for its own scripts | [strix/agents/prompts/system_prompt.jinja:202](https://github.com/usestrix/strix/blob/0ac7e0ee646a00a29edbd771ef265141e39dc207/strix/agents/prompts/system_prompt.jinja#L202) |
| behaviour | `several scans in parallel` | description | the attacked party | web, WAF or reverse-proxy logs | low | no | instruction to the model | [strix/agents/prompts/system_prompt.jinja:170](https://github.com/usestrix/strix/blob/0ac7e0ee646a00a29edbd771ef265141e39dc207/strix/agents/prompts/system_prompt.jinja#L170) |

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| ffuf, sqlmap, nuclei, wapiti, arjun, httpx, katana, nmap | scanners the prompt tells the agent to prefer | [strix/agents/prompts/system_prompt.jinja:195](https://github.com/usestrix/strix/blob/0ac7e0ee646a00a29edbd771ef265141e39dc207/strix/agents/prompts/system_prompt.jinja#L195) |
| interactsh-client | installed in the sandbox image for out-of-band callbacks | [containers/Dockerfile:19](https://github.com/usestrix/strix/blob/0ac7e0ee646a00a29edbd771ef265141e39dc207/containers/Dockerfile#L19) |
| agent-browser | 0.26.0, the sandbox browser driver | [containers/Dockerfile:119](https://github.com/usestrix/strix/blob/0ac7e0ee646a00a29edbd771ef265141e39dc207/containers/Dockerfile#L119) |
| Caido | intercepting proxy on port 48080 inside the sandbox | [containers/docker-entrypoint.sh:24](https://github.com/usestrix/strix/blob/0ac7e0ee646a00a29edbd771ef265141e39dc207/containers/docker-entrypoint.sh#L24) |

## Coverage in the Splunk app

| Rule id | Kind | Confidence | Search |
|---|---|---|---|
| `family.ua.fixed_string` | machine-written client string or header | low | 12 |

## Limits

The prompt rules are followed at the model's discretion. Tools that ignore proxy variables connect directly.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

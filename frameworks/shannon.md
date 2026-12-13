# Shannon

| | |
|---|---|
| Kind | source-aware web application pentest pipeline |
| Upstream | [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) |
| Read at | commit [`ccd96a286f`](https://github.com/KeygraphHQ/shannon/tree/ccd96a286f635c6d1d7ccab1e353f7146ed81fc0) of 2026-12-02 |
| Language | TypeScript |
| Licence of the upstream project | AGPL-3.0 |

A white-box tester: it is given the application's source code and a running instance, reads the code first, then tries to exploit what it found against the live application. Work is a fixed pipeline run by a workflow engine, with five vulnerability agents and five exploitation agents working side by side.

## How it runs

Phases run in order: code review, reconnaissance, then five analysis agents (injection, XSS, authentication, SSRF, authorisation) and five matching exploitation agents in parallel, then a report. Live traffic comes from curl and from a Chromium browser driven through playwright-cli.

## What it does about being noticed

Before the browser is used, a configuration is written that removes the automation flags, hides navigator.webdriver, fakes browser plug-ins and replaces the headless browser string with a fixed desktop Chrome 124 string on Linux, at 1920x1080 with an en-US language header.

## What a defender can see

The replaced browser string is fixed in code, so its Chrome version falls further behind real browsers every month. The override changes the User-Agent header only: Chromium normally keeps sending its true brand and version in the sec-ch-ua client-hint headers, so the two disagree (expected Chromium behaviour, not confirmed by a run). Five exploitation agents at once produce parallel injection, XSS, login, SSRF and access-control probing from one source against one application.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| ua | `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36` | exact | the attacked party | web, WAF or reverse-proxy logs | high | yes | fixed browser string of the stealth browser configuration | [apps/worker/src/ai/playwright-config-writer.ts:68](https://github.com/KeygraphHQ/shannon/blob/ccd96a286f635c6d1d7ccab1e353f7146ed81fc0/apps/worker/src/ai/playwright-config-writer.ts#L68) |
| header | `Accept-Language: en-US,en;q=0.9` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | yes | extra header set on every browser request | [apps/worker/src/ai/playwright-config-writer.ts:66](https://github.com/KeygraphHQ/shannon/blob/ccd96a286f635c6d1d7ccab1e353f7146ed81fc0/apps/worker/src/ai/playwright-config-writer.ts#L66) |
| behaviour | `automation flags removed and navigator.webdriver deleted` | description | the attacked party | web, WAF or reverse-proxy logs | high | no | client-side bot checks based on those flags will not fire | [apps/worker/src/ai/playwright-config-writer.ts:60](https://github.com/KeygraphHQ/shannon/blob/ccd96a286f635c6d1d7ccab1e353f7146ed81fc0/apps/worker/src/ai/playwright-config-writer.ts#L60) |
| behaviour | `five exploitation agents run at the same time` | description | the attacked party | web, WAF or reverse-proxy logs | high | no | parallel probing of five vulnerability classes from one source | [apps/worker/src/ai/output-formatters.ts:173](https://github.com/KeygraphHQ/shannon/blob/ccd96a286f635c6d1d7ccab1e353f7146ed81fc0/apps/worker/src/ai/output-formatters.ts#L173) |

## Services the framework itself exposes

Operator side. Useful when you look for an installation inside your own network.

| Service | Port | Source |
|---|---|---|
| Temporal workflow engine (gRPC), bound to loopback in the compose file | 7233 | [docker-compose.yml:11](https://github.com/KeygraphHQ/shannon/blob/ccd96a286f635c6d1d7ccab1e353f7146ed81fc0/docker-compose.yml#L11) |
| Temporal web interface, bound to loopback in the compose file | 8233 | [docker-compose.yml:12](https://github.com/KeygraphHQ/shannon/blob/ccd96a286f635c6d1d7ccab1e353f7146ed81fc0/docker-compose.yml#L12) |

## Coverage in the Splunk app

| Rule id | Kind | Confidence | Search |
|---|---|---|---|
| `family.ua.fixed_string` | machine-written client string or header | low | 12 |

## Limits

Shannon needs the source code, so its probing is targeted and can be quiet compared with a scanner. A repository that already has its own playwright-cli configuration keeps it, and the override is not written.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

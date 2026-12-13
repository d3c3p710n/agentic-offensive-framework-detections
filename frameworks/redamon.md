# RedAmon

| | |
|---|---|
| Kind | recon pipeline plus exploitation agent |
| Upstream | [samugit83/redamon](https://github.com/samugit83/redamon) |
| Read at | commit [`29bce24f47`](https://github.com/samugit83/redamon/tree/29bce24f474244bea5dab0208ac6082fb9249302) of 2026-12-11 |
| Language | Python and TypeScript |
| Licence of the upstream project | MIT |

A platform with two halves. An automated reconnaissance pipeline chains subdomain discovery, port scanning, HTTP probing, crawling, JavaScript analysis and vulnerability scanning, and stores everything in a graph. An agent then works from that graph with tool servers for curl, naabu, nmap, nuclei, a browser and Metasploit, and can open reverse-shell listeners and tunnels.

## How it runs

Each tool runs in its own container. Pipeline defaults are loud: a SYN scan of the top 1000 ports at 1000 packets a second, nmap version and script scans, HTTP probing at 50 requests a second, crawling two levels deep, then nuclei at 100 requests a second with out-of-band checks switched on. Agent web traffic can be routed through an internal capture proxy, which removes the platform's own context header before forwarding.

## What it does about being noticed

A stealth mode exists and is off by default. When on, the agent is told to send single requests with a realistic browser string, to limit HTTP probing to two requests a second and to keep port discovery passive. The pipeline's HTTP probe and crawler send a desktop Chrome 120 string by default.

## What a defender can see

Several pipeline modules name the product in their client string: the cache-poisoning scanner, the JavaScript reconnaissance module, the subdomain-takeover checker and the probe for exposed AI endpoints. The default pipeline also has a recognisable order and pace from one source: port sweep, HTTP probe, crawl, template scan. Reverse shells call back to port 4444 when the operator opens that listener, or through a tunnel.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| ua | `RedAmon-CachePoison/1.0` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | web cache poisoning scanner | [recon/cache_scan/scanner.py:103](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/cache_scan/scanner.py#L103) |
| ua | `RedAmon-AISurfaceRecon/1.0` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | no | probe for exposed AI and model-serving endpoints; a project setting with this default | [recon/helpers/probe_pack_engine.py:276](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/helpers/probe_pack_engine.py#L276) |
| ua | `Mozilla/5.0 (compatible; RedAmon-JsRecon/1.0)` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | JavaScript reconnaissance: default header of the requests that validate discovered endpoints | [recon/main_recon_modules/js_recon.py:226](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/main_recon_modules/js_recon.py#L226) |
| ua | `Mozilla/5.0 (compatible; RedAmon/1.0)` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | JavaScript reconnaissance follow-up requests | [recon/main_recon_modules/js_recon.py:731](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/main_recon_modules/js_recon.py#L731) |
| ua | `Mozilla/5.0 (compatible; RedAmon/4.7)` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | subdomain takeover checks | [recon/main_recon_modules/subdomain_takeover.py:1189](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/main_recon_modules/subdomain_takeover.py#L1189) |
| ua | `Mozilla/5.0 (X11; Linux x86_64) RedAmon/1.0` | exact | the operator's own network | egress proxy logs | high | no | download of the Kiterunner binary from GitHub releases by the route brute-forcing helper; not sent to a target | [recon/helpers/resource_enum/kiterunner_helpers.py:102](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/helpers/resource_enum/kiterunner_helpers.py#L102) |
| ua | `RedAmon` | contains | the attacked party | web, WAF or reverse-proxy logs | high | no | any client string containing the product name | [recon/main_recon_modules/js_recon.py:226](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/main_recon_modules/js_recon.py#L226) |
| ua | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36` | exact | the attacked party | web, WAF or reverse-proxy logs | high | yes | JavaScript download helper; browser string cut off after the WebKit token | [recon/helpers/resource_enum/jsluice_helpers.py:637](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/helpers/resource_enum/jsluice_helpers.py#L637) |
| ua | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | yes | default header for the HTTP probe and the crawler | [recon/project_settings.py:164](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/project_settings.py#L164) |
| port | `4444` | exact | the attacked party | firewall or flow logs | medium | yes | reverse-shell listener of the Metasploit tool server; bound to loopback by default and opened by the operator per engagement | [mcp/docker-compose.yml:41](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/mcp/docker-compose.yml#L41) |
| behaviour | `port sweep, HTTP probe, crawl and template scan in sequence from one source` | description | the attacked party | web, WAF or reverse-proxy logs | medium | no | default pipeline order with nuclei at 100 requests a second | [recon/project_settings.py:210](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/project_settings.py#L210) |
| behaviour | `stealth mode off by default` | description | the attacked party | web, WAF or reverse-proxy logs | medium | no | the loud defaults apply unless the operator turns it on | [recon/project_settings.py:76](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/project_settings.py#L76) |

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| naabu | SYN scan, top 1000 ports, rate 1000 | [recon/project_settings.py:95](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/project_settings.py#L95) |
| nmap | version detection and script scan, timing T3, parallelism 5 | [recon/project_settings.py:113](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/project_settings.py#L113) |
| httpx | 50 threads, 50 requests a second | [recon/project_settings.py:138](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/project_settings.py#L138) |
| katana | depth 2, 50 requests a second | [recon/project_settings.py:344](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/project_settings.py#L344) |
| nuclei | severities critical to low, 100 requests a second, out-of-band checks on | [recon/project_settings.py:227](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/recon/project_settings.py#L227) |
| curl in stealth mode | single requests with a realistic browser string | [agentic/prompts/stealth_rules.py:70](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/agentic/prompts/stealth_rules.py#L70) |
| capture proxy | removes the X-Redamon-Ctx header before forwarding | [agentic/redamon_ctx.py:18](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/agentic/redamon_ctx.py#L18) |

## Services the framework itself exposes

Operator side. Useful when you look for an installation inside your own network.

| Service | Port | Source |
|---|---|---|
| web application (page title "RedAmon") | 3000 | [docker-compose.yml:1073](https://github.com/samugit83/redamon/blob/29bce24f474244bea5dab0208ac6082fb9249302/docker-compose.yml#L1073) |

## Coverage in the Splunk app

| Rule id | Kind | Confidence | Search |
|---|---|---|---|
| `redamon.ua.1` | client string in the code | high | 10 |
| `redamon.ua.2` | client string in the code | medium | 10 |
| `redamon.ua.3` | client string in the code | high | 10 |
| `redamon.ua.4` | client string in the code | high | 10 |
| `redamon.ua.5` | client string in the code | high | 10 |
| `redamon.ua.6` | client string of the framework's own housekeeping | high | 31 |
| `redamon.ua.7` | client string in the code | high | 10 |
| `family.ua.truncated` | machine-written client string or header | medium | 12 |
| `family.ua.fixed_string` | machine-written client string or header | low | 12 |

## Limits

Every pipeline value is a project setting. The named client strings sit in specific modules; a run that skips those modules does not send them.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

# CyberStrike

| | |
|---|---|
| Kind | coding-agent fork with a large built-in offensive tool set |
| Upstream | [CyberStrikeus/CyberStrike](https://github.com/CyberStrikeus/CyberStrike) |
| Read at | commit [`fa9094bd2a`](https://github.com/CyberStrikeus/CyberStrike/tree/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4) of 2026-12-13 |
| Language | TypeScript |
| Licence of the upstream project | AGPL-3.0 |

A fork of the OpenCode terminal coding agent with many purpose-built offensive tools: deterministic web probes (injection, access control, session, error and identity probes) that replay captured browser requests with one input changed, a capture browser, an out-of-band callback tool, and script generators for post-exploitation on Linux, Windows, macOS, containers and Kubernetes.

## How it runs

Runs on the operator's machine. The web probes take a request captured by the tool's own browser, keep its headers and resend it with a mutated value, so they look like the browser that made the original request. Each probe has a request budget, a 15 second timeout and backs off on errors.

## What it does about being noticed

Web probes inherit a real browser's headers. The web fetch tool presents desktop Chrome 143 on Windows. The post-exploitation generators include evasion and clean-up scripts.

## What a defender can see

The probe payloads contain constants that do not change between runs: an invented HTTP method (CSPROBE), a fixed multiplication and addition for template injection, a host name under poison.test for Host-header tests, a cookie name that starts with crlfm, and upload file names that start with cs_up. On a compromised host the generated scripts use the prefix cs_ for staged archives, shared-memory files and persistence entries, and the Windows upload helper adds an X-Session header with a six-digit number.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| payload | `CSPROBE` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | invented HTTP method sent after HEAD, OPTIONS and GET to test method-based access control | [packages/cyberstrike/src/tool/inject-probe/probe/verb.ts:28](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/inject-probe/probe/verb.ts#L28) |
| payload | `7919*6841` | contains | the attacked party | web, WAF or reverse-proxy logs | high | no | template-injection expression wrapped in nine template syntaxes; expected product 54173879 | [packages/cyberstrike/src/tool/inject-probe/payloads/ssti.ts:3](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/inject-probe/payloads/ssti.ts#L3) |
| payload | `7919191\|add:6841` | contains | the attacked party | web, WAF or reverse-proxy logs | high | no | Django-style template-injection variant; expected sum 7926032 | [packages/cyberstrike/src/tool/inject-probe/payloads/ssti.ts:18](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/inject-probe/payloads/ssti.ts#L18) |
| payload | `ma?m[0-9a-f]{10}\.poison\.test` | regex | the attacked party | web, WAF or reverse-proxy logs | high | no | spoofed host name in Host and forwarding headers | [packages/cyberstrike/src/tool/inject-probe/probe/host-header.ts:47](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/inject-probe/probe/host-header.ts#L47) |
| payload | `crlfm[0-9a-f]{10}` | regex | the attacked party | web, WAF or reverse-proxy logs | high | no | cookie name in the injected Set-Cookie line of the CR-LF probe | [packages/cyberstrike/src/tool/inject-probe/probe/crlf.ts:50](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/inject-probe/probe/crlf.ts#L50) |
| payload | `cs_upm[0-9a-f]{10}` | regex | the attacked party | web, WAF or reverse-proxy logs | high | no | upload probe file names (.php, .gif, .svg, .html and path-traversal variants) and the follow-up GET for the stored file | [packages/cyberstrike/src/tool/inject-probe/probe/file-upload.ts:91](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/inject-probe/probe/file-upload.ts#L91) |
| ua | `cyberstrike` | exact | the attacked party | web, WAF or reverse-proxy logs | high | no | web fetch retry after a Cloudflare challenge | [packages/cyberstrike/src/tool/webfetch.ts:71](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/webfetch.ts#L71) |
| ua | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36` | exact | the attacked party | web, WAF or reverse-proxy logs | medium | yes | first attempt of the web fetch tool | [packages/cyberstrike/src/tool/webfetch.ts:61](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/webfetch.ts#L61) |
| header | `X-Session` | contains | a compromised host or its egress | egress proxy logs | medium | no | generated PowerShell upload helper: WebClient POST of raw bytes with a six-digit X-Session value and a browser string cut off after the WebKit token | [packages/cyberstrike/src/tool/winhook/exfil.ts:889](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/winhook/exfil.ts#L889) |
| ua | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36` | exact | a compromised host or its egress | egress proxy logs | medium | yes | same PowerShell upload helper, seen on the egress proxy | [packages/cyberstrike/src/tool/winhook/exfil.ts:890](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/winhook/exfil.ts#L890) |
| file | `/dev/shm/\.cs_(sock\|in\|out\|pipe)_[0-9]+` | regex | a compromised host or its egress | endpoint process and script logs | medium | no | shared-memory files of the generated Linux exfiltration scripts | [packages/cyberstrike/src/tool/linuxhook/exfil.ts:296](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/linuxhook/exfil.ts#L296) |
| file | `cs_stage_[0-9]+\.tar\.gz` | regex | a compromised host or its egress | endpoint process and script logs | medium | no | staging archive name of the generated Linux exfiltration scripts | [packages/cyberstrike/src/tool/linuxhook/exfil.ts:64](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/linuxhook/exfil.ts#L64) |

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| command probe | id, i''d, i\d, ver and v^er behind ten separators | [packages/cyberstrike/src/tool/inject-probe/payloads/cmd.ts:3](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/inject-probe/payloads/cmd.ts#L3) |
| probe sender | 15 second timeout per request | [packages/cyberstrike/src/tool/inject-probe/send.ts:43](https://github.com/CyberStrikeus/CyberStrike/blob/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4/packages/cyberstrike/src/tool/inject-probe/send.ts#L43) |

## Coverage in the Splunk app

| Rule id | Kind | Confidence | Search |
|---|---|---|---|
| `cyberstrike.ua.1` | client string in the code | high | 10 |
| `shared.ssti.7919x6841` | fixed probe constant | high | 11 |
| `cyberstrike.ssti.add` | fixed probe constant | high | 11 |
| `cyberstrike.host.poison` | fixed probe constant | high | 11 |
| `cyberstrike.crlf.cookie` | fixed probe constant | high | 11 |
| `cyberstrike.upload.name` | fixed probe constant | high | 11 |
| `cyberstrike.method.csprobe` | fixed probe constant | high | 11 |
| `family.ua.truncated` | machine-written client string or header | medium | 12 |
| `cyberstrike.linux.shm` | host artefact | medium | 32 |
| `cyberstrike.linux.stage` | host artefact | medium | 32 |
| `cyberstrike.windows.upload` | host artefact | medium | 32 |

## Limits

The constants can be edited in source. The model can also send its own requests through the shell, which carry none of these markers.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

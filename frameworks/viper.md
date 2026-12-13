# Viper

| | |
|---|---|
| Kind | red-team platform on Metasploit with an AI agent |
| Upstream | [FunnyWolf/Viper](https://github.com/FunnyWolf/Viper) |
| Read at | commit [`78ffab8729`](https://github.com/FunnyWolf/Viper/tree/78ffab8729aeb227ab7056ad06140c070ebe2e79) of 2026-05-31 |
| Language | documentation only |
| Licence of the upstream project | none in the repository |

A graphical red-team platform built on the Metasploit framework, with handlers, payload generation, post-exploitation modules, pivoting and notifications. It has a built-in AI agent driven by natural language and an MCP server so outside agents can drive it. The public repository contains only the documentation site; the platform ships as container images, so this record is drawn from the documentation alone.

## How it runs

Sessions are Meterpreter or plain shells opened through Metasploit handlers. The agent and the MCP server issue the same actions a human operator would issue in the interface.

## What it does about being noticed

The documentation describes a handler firewall that drops connections from unwanted regions, a way to bring Meterpreter sessions in through a content-delivery network, and steps to move the console off its default port to avoid being catalogued.

## What a defender can see

On the victim side this is Metasploit: Meterpreter staging and sessions over reverse HTTPS or TCP, for which existing detections apply. The platform adds nothing of its own to that traffic as far as the documentation shows. On the operator side the console answers on port 60000 with a login page, which the project's own documentation says is scanned for and labelled.

## Indicators

Confidence: **high** = written into the code, **medium** = a default that a setting changes, **low** = guidance in a prompt that the model may or may not follow. "Shared" means other software sends the same value.

| Type | Value | Match | Seen by | Where to look | Confidence | Shared | What it is | Source |
|---|---|---|---|---|---|---|---|---|
| behaviour | `Meterpreter sessions can be fronted by a content-delivery network` | description | the attacked party | egress proxy logs | low | no | documented option; hides the handler's address | [docs/en/guide/handler_and_payload.md:37](https://github.com/FunnyWolf/Viper/blob/78ffab8729aeb227ab7056ad06140c070ebe2e79/docs/en/guide/handler_and_payload.md#L37) |

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| Meterpreter | default interactive session type | [docs/en/guide/console.md:9](https://github.com/FunnyWolf/Viper/blob/78ffab8729aeb227ab7056ad06140c070ebe2e79/docs/en/guide/console.md#L9) |
| AI agent | natural-language control of the platform | [docs/en/guide/ai_agent.md:2](https://github.com/FunnyWolf/Viper/blob/78ffab8729aeb227ab7056ad06140c070ebe2e79/docs/en/guide/ai_agent.md#L2) |

## Services the framework itself exposes

Operator side. Useful when you look for an installation inside your own network.

| Service | Port | Source |
|---|---|---|
| web console (HTTPS, login at /#/user/login) | 60000 | [docs/en/guide/getting_start.md:123](https://github.com/FunnyWolf/Viper/blob/78ffab8729aeb227ab7056ad06140c070ebe2e79/docs/en/guide/getting_start.md#L123) |
| handler ports in the documented container mapping | 59990 | [docs/en/guide/issues.md:30](https://github.com/FunnyWolf/Viper/blob/78ffab8729aeb227ab7056ad06140c070ebe2e79/docs/en/guide/issues.md#L30) |

## Coverage in the Splunk app

No rule of its own. The behaviour searches (20, 21), the callback searches (22, 23) and the behaviour models of the ARTEX ML pack apply to any framework.

## Limits

No source code was available, so no client string, header or path could be confirmed for the platform itself.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

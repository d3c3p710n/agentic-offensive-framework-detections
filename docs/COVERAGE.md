# Coverage

Number of rules of the Splunk app per framework and kind. An empty cell means the code holds nothing of that kind.

| Framework | Own client string | Probe constant | Shared artefact | Operator-side client string | Implant profile | Host artefact | Indicators recorded |
|---|---|---|---|---|---|---|---|
| [CAI (Cybersecurity AI)](../frameworks/cai.md) | 1 |  | 2 |  |  |  | 4 |
| [Cairn](../frameworks/cairn.md) |  |  |  |  |  |  | 3 |
| [CyberStrike](../frameworks/cyberstrike.md) | 1 | 6 | 1 |  |  | 3 | 12 |
| [CyberStrikeAI](../frameworks/cyberstrikeai.md) | 2 |  | 1 | 2 | 1 |  | 9 |
| [Decepticon](../frameworks/decepticon.md) | 1 |  | 1 | 2 |  |  | 5 |
| [DeepAudit](../frameworks/deepaudit.md) |  |  |  |  |  |  | 0 |
| [HexStrike AI](../frameworks/hexstrike-ai.md) | 3 |  |  |  |  |  | 3 |
| [PentAGI](../frameworks/pentagi.md) |  |  |  | 2 |  |  | 4 |
| [Pentest Swarm AI](../frameworks/pentest-swarm-ai.md) |  | 5 | 2 | 1 |  |  | 10 |
| [PentestAgent](../frameworks/pentestagent.md) |  |  | 1 |  |  |  | 3 |
| [PentestCode](../frameworks/pentestcode.md) | 1 | 2 | 2 |  |  |  | 7 |
| [PentestGPT](../frameworks/pentestgpt.md) |  |  |  |  |  |  | 1 |
| [RedAmon](../frameworks/redamon.md) | 6 |  | 2 | 1 |  |  | 12 |
| [Shannon](../frameworks/shannon.md) |  |  | 1 |  |  |  | 4 |
| [StrikeAgent AtkBrain-Flash](../frameworks/strikeagent.md) | 2 |  | 1 | 2 |  |  | 8 |
| [Strix](../frameworks/strix.md) |  |  | 1 |  |  |  | 6 |
| [Viper](../frameworks/viper.md) |  |  |  |  |  |  | 1 |

## Three groups

**Rules of their own (10):** CAI (Cybersecurity AI), CyberStrike, CyberStrikeAI, Decepticon, HexStrike AI, PentAGI, Pentest Swarm AI, PentestCode, RedAmon, StrikeAgent AtkBrain-Flash.

**Shared artefact rules only (3):** PentestAgent, Shannon, Strix. Their browser strings are fixed in the code, but other software sends the same or similar strings.

**No rule (4):** Cairn, DeepAudit, PentestGPT, Viper. These either wrap a general coding agent, audit source code without touching a target over the network, or were read from documentation only. What remains is behaviour and the stock identifiers of the tools they drive.

## Rules that apply to every framework

| Rule id | What it looks for | Search |
|---|---|---|
| `family.behaviour.class_spread` | four or more vulnerability classes probed from one source within 15 minutes | 20 |
| `family.behaviour.spread_scan` | one scan spread over five or more sources | 21 |
| `family.behaviour.callback` | server connects back to an address that probed it, or tries to and is blocked, on a default reverse-connection port | 22 |
| `family.behaviour.oob_dns` | server resolves a name under a public out-of-band callback pool | 23 |

The per-source behaviour models of the ARTEX ML pack (bursts and pauses, client rotation, tool mix, path variety) do not depend on ARTEX either; the rollup of this app reads their findings.

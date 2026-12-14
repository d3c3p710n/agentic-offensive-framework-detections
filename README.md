# Agentic offensive frameworks: detection content

Detection content for **LLM-driven offensive frameworks used against your own infrastructure**: what each framework leaves
in web, proxy, DNS, firewall and endpoint logs, where in its source code that comes from, and Splunk searches that look for it.

- **17 framework dossiers** in [`frameworks/`](frameworks/), each from a static reading of the public source at a pinned commit.
- **92 indicators**, every one with the file and line it comes from: [`data/indicators.csv`](data/indicators.csv), [`data/frameworks.json`](data/frameworks.json).
- **A Splunk app**, `aof_detections` 0.3.0: 24 reports (52 rules; signature, behaviour, callback, AI Toolkit and LLM triage searches). Source in [`splunk/aof_detections/`](splunk/aof_detections/), package in [`splunk/releases/`](splunk/releases/).
- **9 manual hunts**, read-only and self-contained: [`splunk/manual_hunts.conf`](splunk/manual_hunts.conf).
- **ARTEX** has its own field guide and machine-learning app: [`artex/`](artex/).

> **Status.** Nothing in this repository was produced by running a framework, and the SPL has not been executed in a Splunk
> instance. The matching logic was executed offline on test rows (105 checks). See [docs/VALIDATION.md](docs/VALIDATION.md).
> The searches were also measured on two days of synthetic logs in which the frameworks' traffic is modelled from the records,
> and changed where that showed a gap: [docs/EFFICACY.md](docs/EFFICACY.md). They were then reviewed from the attacker's side
> and changed again: [docs/REVIEW.md](docs/REVIEW.md).
> A match is a lead for an analyst. Approved penetration tests use the same tools and produce the same matches.

## The frameworks

| Framework | Kind | Read at | Indicators | Rules | Best lead |
|---|---|---|---|---|---|
| [CAI (Cybersecurity AI)](frameworks/cai.md) | agent framework with many security agent presets | [`6dc7925777`](https://github.com/aliasrobotics/cai/tree/6dc79257777f5f1c9500b4d2319935d34a47412e) | 4 | 3 | client strings fixed in its code |
| [Cairn](frameworks/cairn.md) | blackboard orchestrator over coding-agent CLIs | [`8e7e0ea675`](https://github.com/oritera/Cairn/tree/8e7e0ea67552383851dfcabfba0c4e9c8d007878) | 3 | 0 | no identifier of its own; several workers probing at once with stock Kali tools |
| [CyberStrike](frameworks/cyberstrike.md) | coding-agent fork with a large built-in offensive tool set | [`fa9094bd2a`](https://github.com/CyberStrikeus/CyberStrike/tree/fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4) | 12 | 11 | fixed probe constants, client strings fixed in its code, implant or host artefacts |
| [CyberStrikeAI](frameworks/cyberstrikeai.md) | AI attack platform with its own command-and-control and web shell manager | [`01a030797a`](https://github.com/Sycun/CyberStrikeAI/tree/01a030797a90aea53fa1542fead8a61acc93c376) | 9 | 6 | client strings fixed in its code, implant or host artefacts |
| [Decepticon](frameworks/decepticon.md) | autonomous red-team agent system | [`57e6788cc1`](https://github.com/BitterSecurity/Decepticon/tree/57e6788cc10915cdccad9acf0f2129d212ef71b5) | 5 | 4 | client strings fixed in its code |
| [DeepAudit](frameworks/deepaudit.md) | source-code audit platform | [`fdac4bd704`](https://github.com/lintsinghua/DeepAudit/tree/fdac4bd704b2589ca1555bf0733e4524020fd750) | 0 | 0 | nothing on the network: it audits source code in a sandbox |
| [HexStrike AI](frameworks/hexstrike-ai.md) | MCP tool server | [`d689933ff5`](https://github.com/0x4m4/hexstrike-ai/tree/d689933ff579d839c676c82b231f8e98326c5f04) | 3 | 3 | client strings fixed in its code |
| [PentAGI](frameworks/pentagi.md) | autonomous multi-agent pentest system | [`bfe9bf15a5`](https://github.com/vxcontrol/pentagi/tree/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b) | 4 | 2 | client strings of its own housekeeping (operator side) |
| [Pentest Swarm AI](frameworks/pentest-swarm-ai.md) | agent swarm with deterministic exploit verification | [`f21dce5940`](https://github.com/Armur-Ai/Pentest-Swarm-AI/tree/f21dce59403738fa06cfe1107f5bfb39c9a9cbd3) | 10 | 8 | fixed probe constants |
| [PentestAgent](frameworks/pentestagent.md) | agent with terminal, browser and HTTP tools | [`5bcf872186`](https://github.com/GH05TCREW/pentestagent/tree/5bcf872186c12583cb4295b3f6e7cda80e92b59a) | 3 | 1 | shared artefacts only: a machine-written browser string |
| [PentestCode](frameworks/pentestcode.md) | coding-agent fork with built-in pentest tools | [`6565a0cd60`](https://github.com/s0ld13rr/pentestcode/tree/6565a0cd60e3c807dcc1863b1bccbebd45c45d2c) | 7 | 5 | fixed probe constants, client strings fixed in its code |
| [PentestGPT](frameworks/pentestgpt.md) | supervisor and executor loop over coding-agent CLIs | [`e8b1bb77d1`](https://github.com/GreyDGL/PentestGPT/tree/e8b1bb77d1ac00329675cec3b060aba971ec1ac8) | 1 | 0 | no identifier of its own; the stock identifiers of the tools it drives |
| [RedAmon](frameworks/redamon.md) | recon pipeline plus exploitation agent | [`29bce24f47`](https://github.com/samugit83/redamon/tree/29bce24f474244bea5dab0208ac6082fb9249302) | 12 | 9 | client strings fixed in its code |
| [Shannon](frameworks/shannon.md) | source-aware web application pentest pipeline | [`ccd96a286f`](https://github.com/KeygraphHQ/shannon/tree/ccd96a286f635c6d1d7ccab1e353f7146ed81fc0) | 4 | 1 | shared artefacts only: a machine-written browser string |
| [StrikeAgent AtkBrain-Flash](frameworks/strikeagent.md) | multi-project hunting platform over the pi coding agent | [`e1fbb6219d`](https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash/tree/e1fbb6219d2fdc6333d476f6a758793661148c52) | 8 | 5 | client strings fixed in its code |
| [Strix](frameworks/strix.md) | multi-agent application security tester | [`0ac7e0ee64`](https://github.com/usestrix/strix/tree/0ac7e0ee646a00a29edbd771ef265141e39dc207) | 6 | 1 | shared artefacts only: a machine-written browser string |
| [Viper](frameworks/viper.md) | red-team platform on Metasploit with an AI agent | [`78ffab8729`](https://github.com/FunnyWolf/Viper/tree/78ffab8729aeb227ab7056ad06140c070ebe2e79) | 1 | 0 | Metasploit traffic; read from documentation only |

ARTEX is covered separately: [`artex/README.md`](artex/README.md).

## Using it

**Splunk.** Install `splunk/releases/aof_detections-0.3.0.tar.gz` (SHA-256 `cb62b103e85384744b580cff51071a81ffb869e1446a5be6612a87a985aafc3b`, 48,980 bytes) and follow the
[app README](splunk/aof_detections/README.md): self-tests first, then the data check, then the detections, then one alert.
For a one-off look, paste a search from [`splunk/manual_hunts.conf`](splunk/manual_hunts.conf); those write nothing.

**Other tools.** `data/indicators.csv` has one row per indicator with type, match mode, who sees it, confidence and source
line. `data/rules.csv` holds the app's rules with their patterns' descriptions and references.

**Reading order for one framework.** Its dossier says how it runs, what it does about being noticed, what a defender can
see and what the limits are. Start there before you trust a single indicator.

## What you will not find here

- No exploit code, no attack playbook, no advice on avoiding detection. The dossiers describe observable behaviour.
- No detection rates. Nothing was measured against a real run.
- No verdict on the projects or their authors. Most of these are open-source security-testing tools. The same properties
  that make them useful for an approved test make them usable against you.

## How this was made

Each framework was read at one commit. Facts went into a record ([`research/records/`](research/records/)); a script re-reads
every cited line from that commit and fails when the expected text is not there ([`research/build_records.py`](research/build_records.py)).
The Splunk app is generated from the records ([`tools/`](tools/)), so a rule cannot exist without a checked reference.
Details: [docs/METHOD.md](docs/METHOD.md). Coverage per framework: [docs/COVERAGE.md](docs/COVERAGE.md).
What the searches do on synthetic logs, and what was changed because of it: [docs/EFFICACY.md](docs/EFFICACY.md).
What a review of the searches from the attacker's side found, and what was changed because of it: [docs/REVIEW.md](docs/REVIEW.md).

The same content is presented at https://threatdossier.com/agentic-frameworks/.

## Licence

[MIT](LICENSE). It covers what this repository adds: the records, the generator, the tests, the Splunk app and the
documents. The frameworks keep their own licences; the short strings quoted from their code (client strings, constants,
default options) are quoted to identify them.

Built with Mythos 5.2.

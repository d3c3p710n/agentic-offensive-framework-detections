# Method

## What was read

17 public repositories, each at one commit (listed in every dossier and in `data/frameworks.json`). For one of them, Viper, the
public repository holds documentation only; its dossier says so.

## What was recorded

For each framework: how it executes commands, what it does about being noticed, and three kinds of fact, each with a
reference `path:line` at the pinned commit.

- **Indicators**: something another party can observe. Each has a type (client string, header, path, payload, domain, port,
  file, behaviour), a match mode, who sees it (the attacked party, the operator's own network, a compromised host), a log
  source and a confidence:
  - **high**: written into the code path that sends it;
  - **medium**: a default that a setting or a model decision changes;
  - **low**: guidance in a prompt, which the model may or may not follow.
  Indicators that other software also sends are marked as shared.
  The match mode says how to read the value: `exact`, `prefix`, `contains`, `regex` (a regular expression), `range` (an
  inclusive range of port numbers) or `description` (a behaviour put into words; there is no string to match).
- **Tool defaults**: the options with which the framework calls scanners and other tools.
- **Exposed services**: ports of the framework's own consoles and listeners.

## How the references are checked

`research/build_records.py` re-reads every cited line from the pinned commit and compares it with the text the record expects
there. The build stops on any mismatch. Result for this release: 92 indicators, 55 tool defaults and 16
exposure facts, 0 mismatches.

## From records to rules

`tools/gen.py` generates the Splunk app from the records. A rule that points at an indicator which is not in the records
stops the build. Client-string rules are generated from every non-shared client-string indicator. Probe-constant rules were
written by hand against the payload definitions in the code and carry the references of the indicators they implement.
Behaviour and callback rules apply to any framework and name the records that motivated them.

## What this method cannot do

- It reads code. It does not observe traffic. Request rates, concurrency, TLS fingerprints and client hints in the dossiers
  are what the code implies.
- The model decides most commands at run time. A dossier describes defaults and built-in tools, not everything a run can do.
- A commit is a snapshot. Identifiers change; each dossier gives the commit so you can compare.
- Absence of a rule is not absence of risk. See [COVERAGE.md](COVERAGE.md).

## Scope and conduct

Nothing was executed, no target was contacted, and no framework was operated. Credentials found in default configurations
are not reproduced. The content describes what a defender can observe and leaves out anything whose only use is to operate
or improve an attack tool.

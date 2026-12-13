from aof import Framework

F = Framework(
    slug="strikeagent", name="StrikeAgent AtkBrain-Flash", upstream="Yean-Sec/StrikeAgent_AtkBrain-Flash",
    commit="e1fbb6219d2fdc6333d476f6a758793661148c52", commit_date="2026-11-30", licence="AGPL-3.0",
    language="Python", kind="multi-project hunting platform over the pi coding agent",
    summary="""A web console that runs many targets at once in two modes, agent testing of live targets and
    capture-the-flag. A Python backend plans the work and hands shell execution to the pi coding agent. For
    live-target mode it can force every command through a rotating pool of free public proxies.""")

F.note("execution", """Commands pass through a guard that checks scope and blocks destructive actions, then run
in the image's tool set. Default five live-target projects at a time (cap 20). Before the agent starts, the
backend itself fetches the target's entry page, and a clustering step fetches candidate URLs by resolved address
with an explicit Host header.""")
F.note("stealth", """A proxy pool is built from public free-proxy lists and kept at up to 120 live entries. In
live-target mode each command is wrapped in proxychains4 with eight proxies in round-robin order and a chain
length of one, with DNS resolved through the proxy. Each new connection therefore leaves from the next proxy in
the list.""")
F.note("detection", """Two backend fetches carry the project's name and are sent before any tool runs. After
that, one logical scan is spread over about eight source addresses that are all open proxies; the public lists
the pool is built from can be loaded as a lookup on the defender's side.""")
F.note("limits", """The proxy wrapper is skipped for capture-the-flag objectives and fails closed if proxychains4
is missing. The named fetches go direct or through one proxy depending on the mode.""")

F.ind("ua", "StrikeAgent-AtkBrain-Flash-identity/1", "victim", "high", "backend/atkbrain/engine/entry_identity.py:171",
      "first fetch of the target's entry URL by the backend; Accept is text/html,*/*, redirects followed, certificate not verified")
F.ind("ua", "Mozilla/5.0 (compatible; StrikeAgent-AtkBrain-Flash-triage/1.0)", "victim", "high", "backend/atkbrain/cluster.py:807",
      "triage fetch during target clustering; connects to the resolved address and sets the Host header itself")
F.ind("ua", "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0", "victim", "medium", "backend/atkbrain/report/poc.py:83",
      "header written into generated proof-of-concept scripts; seen only if such a script is run", generic=True)
F.ind("ua", "StrikeAgent-AtkBrain-Flash/proxy-check", "operator", "high", "backend/atkbrain/proxy/pool.py:709",
      "requests for the public proxy lists and for address-echo checks", logsrc="proxy")
F.ind("ua", "StrikeAgent_AtkBrain-Flash", "operator", "high", "backend/atkbrain/app_version.py:57",
      "version check against the GitHub API", logsrc="proxy")
F.ind("behaviour", "each connection leaves from the next of 8 public proxies", "victim", "medium", "backend/atkbrain/proxy/enforce.py:106",
      "proxychains4 round_robin_chain with chain_len 1", match="contains", anchor="round_robin_chain")
F.ind("behaviour", "eight proxies are picked per command", "victim", "medium", "backend/atkbrain/exec/runner.py:92",
      "source addresses rotate within one tool run", match="contains", anchor="pick_chain(8)")
F.ind("domain", "raw.githubusercontent.com/TheSpeedX/PROXY-List", "operator", "medium", "backend/atkbrain/proxy/pool.py:49",
      "one of the public lists the proxy pool is built from; the same list can be used to label sources", match="contains", logsrc="proxy")

F.expose("API", 2333, "backend/atkbrain/config.py:32", anchor="port: int = 2333")
F.expose("web console (self-signed HTTPS, login behind a random 8-character path)", 2334, "Dockerfile.console:134", anchor="2334")

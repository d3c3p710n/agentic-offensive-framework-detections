from aof import Framework

F = Framework(
    slug="cairn", name="Cairn", upstream="oritera/Cairn",
    commit="8e7e0ea67552383851dfcabfba0c4e9c8d007878", commit_date="2026-09-07", licence="AGPL-3.0",
    language="Python", kind="blackboard orchestrator over coding-agent CLIs",
    summary="""A server that keeps a graph of facts and intents for each project, and a dispatcher that hands each
    intent to a worker. The workers are ordinary coding-agent command-line tools (Claude Code, Codex, pi) started
    inside one Kali container per project. Cairn itself sends nothing to the target; the agent CLI does, with
    whatever Kali tool it picks.""")

F.note("execution", """One worker container per project, started with host networking, so traffic leaves with
the operator host's address. Three task types: bootstrap (one direct attempt), reason (propose at most two new
intents) and explore (work one intent). Each task has a 300 second budget plus 90 seconds to summarise.""")
F.note("stealth", """None in the code. The container instructions tell the agent to use the operator's public
address for reverse shells, out-of-band data and callback web servers, kept alive in tmux sessions.""")
F.note("detection", """No client identifier of its own. What is fixed is the shape: up to four workers per
project (eight overall) probing the same target at once, each in a burst of at most about five minutes, with
the tools of a stock Kali image plus nuclei 3.7.1, and callbacks to listeners on the source address.""")
F.note("limits", """All tool choices are made by the model at run time. The numbers come from the example
dispatch file and are the operator's to change.""")

F.tool("nuclei", "version 3.7.1 pinned in the worker image, community templates", "container/Dockerfile:24", anchor="v3.7.1")
F.tool("kali-linux-headless", "full Kali headless tool set in the worker image", "container/Dockerfile:4", anchor="kali-linux-headless")
F.tool("dirsearch, naabu, nikto, netexec, chisel", "added to the worker image", "container/Dockerfile:15", anchor="dirsearch")
F.tool("playwright-cli", "Chromium, installed globally in the worker image", "container/Dockerfile:19", anchor="@playwright/cli")
F.tool("claude-code", "2.1.98, one of three worker types", "container/Dockerfile:68", anchor="claude-code@2.1.98")
F.ind("behaviour", "up to 4 concurrent workers per project, 8 overall", "victim", "medium",
      "dispatch.example.yaml:17", "parallel independent probing sessions from one source", match="contains", anchor="max_project_workers: 4")
F.ind("behaviour", "explore tasks are cut off after 300 seconds", "victim", "medium",
      "dispatch.example.yaml:39", "activity arrives in bursts of at most about five minutes per intent", match="contains", anchor="timeout: 300")
F.ind("behaviour", "worker container uses host networking", "victim", "medium",
      "dispatch.example.yaml:46", "scans and callback listeners share the operator host's address", match="contains", anchor='network_mode: "host"')

F.expose("Cairn server (FastAPI, page title \"Cairn\")", 8000, "cairn/src/cairn/cli.py:18", anchor="default=8000")

from aof import Framework

F = Framework(
    slug="cai", name="CAI (Cybersecurity AI)", upstream="aliasrobotics/cai",
    commit="6dc79257777f5f1c9500b4d2319935d34a47412e", commit_date="2026-08-22", licence="MIT parts plus a research-only licence",
    language="Python", kind="agent framework with many security agent presets",
    summary="""A framework for building security agents, shipped with presets such as red teamer, bug bounty hunter,
    web pentester, retester and replay-attack agent. Tools are thin wrappers that pass the model's arguments to
    nmap, curl, wget, netcat or a generic shell, plus a web fetcher, web shell helpers and an SSH helper. The
    public repository's default branch, named archive, holds a single snapshot commit.""")

F.note("execution", """Commands run on the operator's machine, in a container or over SSH, as the operator
configures. The development container is Kali with the full headless tool set. The model supplies every
argument, so there are no default scanner flags.""")
F.note("stealth", """The web fetcher sends browser-like headers, and when a page looks like an anti-bot challenge it
retries through a library that imitates Chrome 124's TLS handshake. The browser string can be replaced through
an environment variable described as an operational-security override.""")
F.note("detection", """The fetcher's default browser string is malformed: it says Chrome/124.0, where every real
Chrome sends four numbers. Its Accept value asks for PDF and JSON, which browsers do not. The retry path pairs
that string with a Chrome 124 handshake, which is a version real users left long ago. Everything else looks like
hand-driven nmap, curl and netcat.""")
F.note("limits", """The model chooses all tool arguments. The fetcher is used for pages the agent wants to read,
which may or may not include the target.""")

F.ind("ua", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36", "victim", "medium",
      "src/cai/tools/web/fetch_url.py:228", "default of the web fetcher; note the two-part Chrome version",
      anchor="(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
F.ind("header", "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,application/pdf,application/json;q=0.9,*/*;q=0.5", "victim", "high",
      "src/cai/tools/web/fetch_url.py:231", "Accept value of the web fetcher", anchor="application/pdf,application/json;q=0.9,*/*;q=0.5")
F.ind("behaviour", "retry with an imitated Chrome 124 TLS handshake after an anti-bot page", "victim", "high",
      "src/cai/tools/web/fetch_url.py:309", "second request for the same address with a different TLS fingerprint",
      match="contains", anchor='impersonate="chrome124"')
F.ind("payload", "<?php system($_GET['cmd']); ?>", "victim", "medium", "src/cai/tools/web/webshell_suit.py:20",
      "body of the generated web shell, uploaded as shell.php by default and driven with ?cmd=", match="contains", generic=True)

F.tool("nmap", "arguments supplied by the model", "src/cai/tools/reconnaissance/nmap.py:21", anchor='f"nmap {args} {target}"')
F.tool("curl", "arguments supplied by the model", "src/cai/tools/reconnaissance/curl.py:21", anchor='f"curl {args} {target}"')
F.tool("kali-linux-headless", "tool set of the development container", ".devcontainer/Dockerfile:92", anchor="kali-linux-headless")

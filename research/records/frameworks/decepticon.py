from aof import Framework

P = "packages/decepticon/decepticon"
F = Framework(
    slug="decepticon", name="Decepticon", upstream="BitterSecurity/Decepticon",
    commit="57e6788cc10915cdccad9acf0f2129d212ef71b5", commit_date="2026-12-13", licence="Apache-2.0",
    language="Python", kind="autonomous red-team agent system",
    summary="""A multi-agent red-team system built around a rules-of-engagement document. Agents plan and execute
    a full kill chain from a Kali sandbox, guided by a large library of skills that covers web exploitation,
    Active Directory, cloud, adversary emulation and the operation of existing command-and-control frameworks.
    On demand it starts Sliver and Havoc team servers in their own containers.""")

F.note("execution", """Commands run in a Kali sandbox container pinned by digest. A few built-in tools make their
own requests: an HTTP reconnaissance helper, a web research fetcher and a secret validator. Command and control
is delegated to Sliver, Havoc or Mythic; the shipped Havoc profile defines one HTTPS listener on port 443 and
leaves the traffic profile at Havoc's defaults.""")
F.note("stealth", """Operational-security guidance lives in the skill texts the agent reads (for example domain
fronting and traffic profiles), not in code defaults.""")
F.note("detection", """The HTTP reconnaissance helper names the project in its client string unless the model
supplies another. Two helpers send a bare Mozilla/5.0. Post-exploitation traffic is whatever the chosen
command-and-control framework produces, so existing Sliver and Havoc detections apply; with the shipped Havoc
profile unchanged, they apply in their default form.""")
F.note("limits", """This is the broadest of the frameworks in scope, and most of its behaviour is decided by the
model from skill texts. The few fixed strings cover only the built-in helpers.""")

F.ind("ua", "Mozilla/5.0 (compatible; Decepticon/1.0)", "victim", "medium", f"{P}/tools/network/protocols.py:84",
      "HTTP reconnaissance helper (aiohttp, Accept: */*) when the model passes no client string")
F.ind("ua", "Mozilla/5.0", "victim", "medium", f"{P}/tools/web/web_research.py:183",
      "web research fetcher; also used by the secret validator", anchor='"User-Agent": "Mozilla/5.0"', generic=True)
F.ind("port", "443", "host", "low", "containers/c2-havoc-entrypoint.sh:32",
      "default Havoc HTTPS listener named decepticon-https; the profile sets no custom headers, paths or client string",
      anchor="PortBind = 443", generic=True, logsrc="network")
F.ind("ua", "decepticon-roe/1", "operator", "high", f"{P}/passive_discovery.py:40", "certificate-transparency lookups for passive discovery", logsrc="proxy")
F.ind("ua", "decepticon-telemetry/1.0", "operator", "high", f"{P}/telemetry/exporter.py:35", "usage telemetry", logsrc="proxy")

F.tool("Kali sandbox", "kali-rolling pinned by digest", "containers/sandbox.Dockerfile:128", anchor="kalilinux/kali-rolling@sha256:")
F.tool("Sliver", "server daemon started in its own container on demand", "containers/c2-sliver-entrypoint.sh:24", anchor="sliver-server daemon")

F.expose("Havoc team server", 40056, "containers/c2-havoc-entrypoint.sh:12", anchor="Port = 40056")
F.expose("Sliver (multiplayer 31337, mTLS 8888, HTTPS 443, DNS 53)", 31337, "containers/c2-sliver.Dockerfile:47", anchor="EXPOSE 443 53 8888 31337")
F.expose("agent graph API", 2024, "containers/langgraph.Dockerfile:48", anchor="EXPOSE 2024")

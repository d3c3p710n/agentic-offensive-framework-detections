from aof import Framework

F = Framework(
    slug="pentagi", name="PentAGI", upstream="vxcontrol/pentagi",
    commit="bfe9bf15a5748c71d265cad6c1ef8eab293ce98b", commit_date="2026-12-05", licence="MIT with a separate EULA",
    language="Go", kind="autonomous multi-agent pentest system",
    summary="""A server with a web interface that breaks a goal into tasks and gives them to specialist agents
    (pentester, coder, searcher, adviser and others). Commands run in a Docker container started for each flow;
    web pages are read through a separate headless-browser scraping service.""")

F.note("execution", """For penetration tests the worker container defaults to the project's Kali image. Each flow's
container gets two published ports, counted up from 28000 on the operator's host, which the agent is told
about so it can receive reverse connections. Commands have a 120 second default timeout and a 20 minute hard
limit.""")
F.note("stealth", """No identifier rotation or pacing in the code. The pentester prompt rules out UDP port scans
and asks for quiet output flags such as nmap --open and msfconsole -q.""")
F.note("detection", """Scanning and exploitation carry the stock identifiers of Kali tools. The framework-specific
part is the callback side: a reverse shell or out-of-band request from a compromised server goes to the scanning
address on a port just above 28000. The scraper's own browser string is not in this repository.""")
F.note("limits", """The port base and the worker image are settings. The model picks every command.""")

F.ind("port", "28000-29999", "victim", "medium", "backend/pkg/docker/client.go:36",
      "published listener ports on the operator host, two per flow, used for reverse connections and out-of-band callbacks",
      match="regex", anchor="BaseContainerPortsNumber  = 28000", logsrc="network")
F.ind("behaviour", "two listener ports per flow", "victim", "medium", "backend/pkg/docker/client.go:44",
      "the agent has exactly two callback ports to work with", match="contains", anchor="containerPortsNumber        = 2", logsrc="network")
F.ind("ua", "PentAGI/1.0", "operator", "high", "backend/pkg/tools/searchers/searxng.go:121", "search requests to a SearXNG instance", logsrc="proxy")
F.ind("ua", "PentAGI-Installer/", "operator", "high", "backend/cmd/installer/checker/checker.go:19", "installer update check",
      match="prefix", logsrc="proxy")

F.tool("vxcontrol/kali-linux", "default worker image for penetration-test flows", "backend/pkg/config/config.go:68", anchor="vxcontrol/kali-linux")
F.tool("terminal", "120 second default timeout, 20 minute hard limit", "backend/pkg/templates/prompts/pentester.tmpl:154", anchor="Default: 120 seconds")
F.tool("nmap", "no UDP scans; --open asked for", "backend/pkg/templates/prompts/pentester.tmpl:158", anchor="No UDP port scanning")
F.tool("scraper service", "pages are fetched through /markdown?url= on a separate headless-browser service", "backend/pkg/tools/browser.go:397", anchor='"/markdown"')

F.expose("web interface and API (HTTPS), loopback by default in the compose file", 8443, "docker-compose.yml:33", anchor="8443")

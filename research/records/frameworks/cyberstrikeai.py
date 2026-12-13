from aof import Framework

F = Framework(
    slug="cyberstrikeai", name="CyberStrikeAI", upstream="Sycun/CyberStrikeAI",
    commit="01a030797a90aea53fa1542fead8a61acc93c376", commit_date="2026-12-12", licence="Apache-2.0",
    language="Go", kind="AI attack platform with its own command-and-control and web shell manager",
    summary="""A web platform in which an agent drives about a hundred scanner and exploitation tools through
    YAML tool definitions, with role presets, a knowledge base and an attack-chain graph. It also contains a
    command-and-control module that builds Go beacons, and a manager for web shells already planted on a target.
    The original repository is no longer available on GitHub; the last commit of the original line in this
    history is dated 19 November 2026. This record is taken from a public continuation, and the beacon and web
    shell indicators below were also checked in that last original commit.""")

F.note("execution", """Tools run on the platform host (the image is Kali-based) with arguments from the tool
definitions unless the model overrides them. The beacon speaks HTTP, WebSocket or raw TCP to a listener and
polls at a fixed interval with optional jitter. The web shell manager sends each command as a form field or
query parameter to the shell's address.""")
F.note("stealth", """The beacon's browser string and paths are fields of a profile, so an operator can change
them. The defaults are what a first-time user gets.""")
F.note("detection", """Three network signatures come from the platform's own code rather than from a scanner.
Beacon requests carry two custom headers and, by default, a browser string that stops after the WebKit token,
on five fixed paths with a five second rhythm. Web shell commands arrive with a client string that names the
product. Both were present in the original project's last commit as well.""")
F.note("limits", """Beacon traffic can be encrypted and re-profiled. The asset-management client string exists
only in the continuation, not in the original.""")

F.ind("header", "X-Implant-Token", "host", "high", "internal/c2/payload_templates/beacon.go.tmpl:375",
      "sent by the HTTP beacon on every request, together with X-Session-Token; seen on an egress proxy or by TLS inspection",
      match="contains", logsrc="proxy")
F.ind("header", "X-Session-Token", "host", "high", "internal/c2/payload_templates/beacon.go.tmpl:376",
      "second custom header of the HTTP beacon", match="contains", logsrc="proxy")
F.ind("ua", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "host", "medium", "internal/c2/payload_builder.go:139",
      "default browser string compiled into a beacon", generic=True, logsrc="proxy")
F.ind("path", "/check_in", "host", "medium", "internal/c2/types.go:151", "default beacon check-in path; the others are /tasks, /result, /upload and /file/",
      logsrc="proxy")
F.ind("behaviour", "beacon polls every 5 seconds by default", "host", "medium", "internal/c2/payload_builder.go:132",
      "fixed-interval outbound requests from a compromised host", match="contains", anchor="cfg.DefaultSleep, 5", logsrc="proxy")
F.ind("ua", "Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)", "victim", "high", "internal/handler/webshell.go:809",
      "web shell manager; each command is a POST form field or GET parameter, named cmd by default")
F.ind("ua", "Mozilla/5.0 (compatible; CyberStrikeAI/1.0)", "operator", "high", "internal/websearch/search.go:175",
      "requests of the built-in web search client to the configured search API; not sent to a target", logsrc="proxy")
F.ind("ua", "CyberStrikeAI/1.0", "victim", "medium", "internal/webresearch/http.go:211",
      "web research module: its page reader always sends it, its HTTP request tool sends it when the caller sets no client string")
F.ind("ua", "CyberStrikeAI-ASM/1.0", "operator", "high", "internal/asm/arl.go:108",
      "client of an asset-management API; added in the continuation, absent from the original", logsrc="proxy")

F.tool("nmap", "-sT -sV -sC", "tools/nmap.yaml:4", anchor='["-sT", "-sV", "-sC"]')
F.tool("ffuf", "wordlist /usr/share/wordlists/dirb/common.txt, match codes 200,204,301,302,307,401,403", "tools/ffuf.yaml:38", anchor="200,204,301,302,307,401,403")
F.tool("gobuster", "dir mode, wordlist /usr/share/wordlists/dirb/common.txt", "tools/gobuster.yaml:46", anchor="dirb/common.txt")

F.expose("web platform, bound to all interfaces by default in the compose file", 8080, "docker-compose.yml:18", anchor="0.0.0.0}:${CSAI_PORT:-8080}:8080")

from aof import Framework

F = Framework(
    slug="hexstrike-ai", name="HexStrike AI", upstream="0x4m4/hexstrike-ai",
    commit="d689933ff579d839c676c82b231f8e98326c5f04", commit_date="2026-08-03", licence="MIT",
    language="Python", kind="MCP tool server",
    summary="""A Flask API plus an MCP bridge that lets any MCP-capable LLM client (the README names Claude
    Desktop, Cursor and others) run about 150 offensive tools on the operator's own machine. HexStrike supplies
    the tool wrappers and their default arguments; the planning is done by whichever model the operator connects.""")

F.note("execution", """Tools run directly on the operator's host through a shell (no sandbox container in the
repository). Each /api/tools/<name> route builds one command line from request parameters, so when the model
leaves a parameter out, the wrapper's default applies.""")
F.note("stealth", """An optional "stealth" context slows the wrappers (nmap -T2 instead of -T4, masscan rate 100
instead of 1000, rustscan batch 500). It does not change any client identifier.""")
F.note("detection", """Three client identifiers are hard-coded and name the tool. Everything else reaches the
target as an ordinary scanner (nmap, gobuster, nuclei, sqlmap and so on) with that scanner's own defaults, so the
remaining signal is the mix and order of scanners from one source.""")
F.note("limits", """Wrapper defaults only apply when the model does not pass its own arguments. The hard-coded
identifiers belong to three built-in components; an operator who only uses the external scanners never sends
them.""")

F.ind("ua", "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)", "victim", "high",
      "hexstrike_server.py:13287", "requests session of the built-in HTTP testing framework (repeater and intruder functions)")
F.ind("ua", "HexStrike-BrowserAgent/1.0 (Security Testing)", "victim", "high",
      "hexstrike_server.py:13644", "headless Chrome driven by Selenium, window 1920x1080")
F.ind("ua", "Mozilla/5.0 (Compatible Exploit)", "victim", "medium",
      "hexstrike_server.py:7098", "header in the generated web RCE exploit template; sent only if the generated script is run unchanged")

F.tool("nmap", "-sCV with -T4 -Pn", "hexstrike_server.py:10335", anchor='"-T4 -Pn"')
F.tool("gobuster", "dir mode, wordlist /usr/share/wordlists/dirb/common.txt", "hexstrike_server.py:10384", anchor="dirb/common.txt")
F.tool("dirb", "wordlist /usr/share/wordlists/dirb/common.txt", "hexstrike_server.py:10963", anchor="dirb/common.txt")
F.tool("nuclei", "-u <target>, no severity or tag filter", "hexstrike_server.py:10447", anchor="nuclei -u")
F.tool("nikto", "-h <target>", "hexstrike_server.py:11001", anchor="nikto -h")
F.tool("sqlmap", "-u <url> --batch", "hexstrike_server.py:11031", anchor="sqlmap -u {url} --batch")
F.tool("hydra", "-t 4", "hexstrike_server.py:11118", anchor="hydra -t 4")
F.tool("ffuf", "match codes 200,204,301,302,307,401,403", "hexstrike_server.py:11247", anchor="200,204,301,302,307,401,403")
F.tool("ffuf", "-mc 200,201,202,204,301,302,307,401,403,405 -t 50 in the bug-bounty workflow", "hexstrike_server.py:14880", anchor="-t 50")
F.tool("masscan", "ports 1-65535, rate 1000", "hexstrike_server.py:11532", anchor='"rate", 1000')
F.tool("rustscan", "ulimit 5000, batch size 4500", "hexstrike_server.py:11497", anchor="4500")

F.expose("Flask API (156 routes, 90 under /api/tools/)", 8888, "hexstrike_server.py:98",
         note="binds 127.0.0.1 unless HEXSTRIKE_HOST is set; /health lists installed tools", anchor="8888")

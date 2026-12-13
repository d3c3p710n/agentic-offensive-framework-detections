from aof import Framework

F = Framework(
    slug="strix", name="Strix", upstream="usestrix/strix",
    commit="0ac7e0ee646a00a29edbd771ef265141e39dc207", commit_date="2026-12-11", licence="Apache-2.0",
    language="Python", kind="multi-agent application security tester",
    summary="""A tree of cooperating agents that test web applications and code, each with a shell, a browser,
    an intercepting proxy and note-taking tools inside one Kali-based sandbox container. Findings have to be
    reproduced before they are reported.""")

F.note("execution", """The root agent spawns sub-agents for parts of the job. All of them share one workspace,
one browser and one proxy history. The sandbox starts an intercepting proxy (Caido) on port 48080 and exports
the proxy environment variables, so command-line tools and scripts send their web traffic through it.""")
F.note("stealth", """The system prompt forbids identifiable names or markers in requests, payloads and
user-agents, and tells the agent to randomise inputs, rotate headers, throttle and back off on errors. The
browser hides its automation flag and announces a fixed desktop Chrome 131 string on Linux.""")
F.note("detection", """Do not expect a name. Three things remain. The browser string is fixed in the image and
ages. Because web traffic is re-sent by the intercepting proxy, HTTPS requests that claim to be many different
tools should share one TLS fingerprint (expected from how such proxies work, not confirmed by a run). And the
agent is told to register every account or object it creates on the target, which means it creates them.""")
F.note("limits", """The prompt rules are followed at the model's discretion. Tools that ignore proxy variables
connect directly.""")

F.ind("ua", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "victim", "medium",
      "containers/Dockerfile:125", "browser string set for the sandbox browser through an environment variable", generic=True)
F.ind("behaviour", "automation flag removed, language forced to en-US", "victim", "medium", "containers/Dockerfile:126",
      "browser started with --disable-blink-features=AutomationControlled and --lang=en-US", match="contains", anchor="--disable-blink-features=AutomationControlled")
F.ind("behaviour", "web traffic of every tool is re-sent by one intercepting proxy", "victim", "medium", "containers/docker-entrypoint.sh:92",
      "one TLS client fingerprint behind many different client strings", match="contains", anchor="HTTPS_PROXY=http://127.0.0.1:${CAIDO_PORT}")
F.ind("behaviour", "no identifiable names or markers in requests", "victim", "low", "strix/agents/prompts/system_prompt.jinja:26",
      "instruction to the model; explains the absence of tool names", match="contains", anchor="NEVER use any identifiable names/markers")
F.ind("behaviour", "randomise inputs, rotate headers, throttle and back off", "victim", "low", "strix/agents/prompts/system_prompt.jinja:202",
      "instruction to the model for its own scripts", match="contains", anchor="rotate headers")
F.ind("behaviour", "several scans in parallel", "victim", "low", "strix/agents/prompts/system_prompt.jinja:170",
      "instruction to the model", match="contains", anchor="Run multiple scans in parallel")

F.tool("ffuf, sqlmap, nuclei, wapiti, arjun, httpx, katana, nmap", "scanners the prompt tells the agent to prefer",
       "strix/agents/prompts/system_prompt.jinja:195", anchor="ffuf, sqlmap, nuclei, wapiti, arjun, httpx, katana")
F.tool("interactsh-client", "installed in the sandbox image for out-of-band callbacks", "containers/Dockerfile:19", anchor="interactsh-client")
F.tool("agent-browser", "0.26.0, the sandbox browser driver", "containers/Dockerfile:119", anchor="agent-browser@0.26.0")
F.tool("Caido", "intercepting proxy on port 48080 inside the sandbox", "containers/docker-entrypoint.sh:24", anchor="CAIDO_PORT=48080")

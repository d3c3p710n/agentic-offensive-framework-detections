from aof import Framework

F = Framework(
    slug="redamon", name="RedAmon", upstream="samugit83/redamon",
    commit="29bce24f474244bea5dab0208ac6082fb9249302", commit_date="2026-12-11", licence="MIT",
    language="Python and TypeScript", kind="recon pipeline plus exploitation agent",
    summary="""A platform with two halves. An automated reconnaissance pipeline chains subdomain discovery, port
    scanning, HTTP probing, crawling, JavaScript analysis and vulnerability scanning, and stores everything in a
    graph. An agent then works from that graph with tool servers for curl, naabu, nmap, nuclei, a browser and
    Metasploit, and can open reverse-shell listeners and tunnels.""")

F.note("execution", """Each tool runs in its own container. Pipeline defaults are loud: a SYN scan of the top 1000
ports at 1000 packets a second, nmap version and script scans, HTTP probing at 50 requests a second, crawling
two levels deep, then nuclei at 100 requests a second with out-of-band checks switched on. Agent web traffic can
be routed through an internal capture proxy, which removes the platform's own context header before
forwarding.""")
F.note("stealth", """A stealth mode exists and is off by default. When on, the agent is told to send single
requests with a realistic browser string, to limit HTTP probing to two requests a second and to keep port
discovery passive. The pipeline's HTTP probe and crawler send a desktop Chrome 120 string by default.""")
F.note("detection", """Several pipeline modules name the product in their client string: the cache-poisoning
scanner, the JavaScript reconnaissance module, the subdomain-takeover checker and
the probe for exposed AI endpoints. The default pipeline also has a recognisable order and pace from one
source: port sweep, HTTP probe, crawl, template scan. Reverse shells call back to port 4444 when the operator opens that listener, or through a tunnel.""")
F.note("limits", """Every pipeline value is a project setting. The named client strings sit in specific modules;
a run that skips those modules does not send them.""")

F.ind("ua", "RedAmon-CachePoison/1.0", "victim", "high", "recon/cache_scan/scanner.py:103", "web cache poisoning scanner")
F.ind("ua", "RedAmon-AISurfaceRecon/1.0", "victim", "medium", "recon/helpers/probe_pack_engine.py:276",
      "probe for exposed AI and model-serving endpoints; a project setting with this default")
F.ind("ua", "Mozilla/5.0 (compatible; RedAmon-JsRecon/1.0)", "victim", "high", "recon/main_recon_modules/js_recon.py:226", "JavaScript reconnaissance: default header of the requests that validate discovered endpoints")
F.ind("ua", "Mozilla/5.0 (compatible; RedAmon/1.0)", "victim", "high", "recon/main_recon_modules/js_recon.py:731", "JavaScript reconnaissance follow-up requests")
F.ind("ua", "Mozilla/5.0 (compatible; RedAmon/4.7)", "victim", "high", "recon/main_recon_modules/subdomain_takeover.py:1189", "subdomain takeover checks")
F.ind("ua", "Mozilla/5.0 (X11; Linux x86_64) RedAmon/1.0", "operator", "high", "recon/helpers/resource_enum/kiterunner_helpers.py:102",
      "download of the Kiterunner binary from GitHub releases by the route brute-forcing helper; not sent to a target", logsrc="proxy")
F.ind("ua", "RedAmon", "victim", "high", "recon/main_recon_modules/js_recon.py:226",
      "any client string containing the product name", match="contains")
F.ind("ua", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "victim", "high", "recon/helpers/resource_enum/jsluice_helpers.py:637",
      "JavaScript download helper; browser string cut off after the WebKit token", generic=True)
F.ind("ua", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", "victim", "medium",
      "recon/project_settings.py:164", "default header for the HTTP probe and the crawler", generic=True)
F.ind("port", "4444", "victim", "medium", "mcp/docker-compose.yml:41",
      "reverse-shell listener of the Metasploit tool server; bound to loopback by default and opened by the operator per engagement",
      anchor="4444:4444", generic=True, logsrc="network")
F.ind("behaviour", "port sweep, HTTP probe, crawl and template scan in sequence from one source", "victim", "medium",
      "recon/project_settings.py:210", "default pipeline order with nuclei at 100 requests a second", match="contains", anchor="'NUCLEI_RATE_LIMIT': 100")
F.ind("behaviour", "stealth mode off by default", "victim", "medium", "recon/project_settings.py:76",
      "the loud defaults apply unless the operator turns it on", match="contains", anchor="'STEALTH_MODE': False")

F.tool("naabu", "SYN scan, top 1000 ports, rate 1000", "recon/project_settings.py:95", anchor="'NAABU_RATE_LIMIT': 1000")
F.tool("nmap", "version detection and script scan, timing T3, parallelism 5", "recon/project_settings.py:113", anchor="'NMAP_TIMING_TEMPLATE': 'T3'")
F.tool("httpx", "50 threads, 50 requests a second", "recon/project_settings.py:138", anchor="'HTTPX_RATE_LIMIT': 50")
F.tool("katana", "depth 2, 50 requests a second", "recon/project_settings.py:344", anchor="'KATANA_RATE_LIMIT': 50")
F.tool("nuclei", "severities critical to low, 100 requests a second, out-of-band checks on", "recon/project_settings.py:227", anchor="'NUCLEI_INTERACTSH': True")
F.tool("curl in stealth mode", "single requests with a realistic browser string", "agentic/prompts/stealth_rules.py:70", anchor="MUST include a realistic User-Agent header")
F.tool("capture proxy", "removes the X-Redamon-Ctx header before forwarding", "agentic/redamon_ctx.py:18", anchor="header before forwarding upstream")

F.expose("web application (page title \"RedAmon\")", 3000, "docker-compose.yml:1073", anchor="${WEBAPP_PORT:-3000}:3000")

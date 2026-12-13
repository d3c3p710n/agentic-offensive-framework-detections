from aof import Framework

F = Framework(
    slug="shannon", name="Shannon", upstream="KeygraphHQ/shannon",
    commit="ccd96a286f635c6d1d7ccab1e353f7146ed81fc0", commit_date="2026-12-02", licence="AGPL-3.0",
    language="TypeScript", kind="source-aware web application pentest pipeline",
    summary="""A white-box tester: it is given the application's source code and a running instance, reads the
    code first, then tries to exploit what it found against the live application. Work is a fixed pipeline run
    by a workflow engine, with five vulnerability agents and five exploitation agents working side by side.""")

F.note("execution", """Phases run in order: code review, reconnaissance, then five analysis agents (injection,
XSS, authentication, SSRF, authorisation) and five matching exploitation agents in parallel, then a report.
Live traffic comes from curl and from a Chromium browser driven through playwright-cli.""")
F.note("stealth", """Before the browser is used, a configuration is written that removes the automation flags,
hides navigator.webdriver, fakes browser plug-ins and replaces the headless browser string with a fixed
desktop Chrome 124 string on Linux, at 1920x1080 with an en-US language header.""")
F.note("detection", """The replaced browser string is fixed in code, so its Chrome version falls further behind
real browsers every month. The override changes the User-Agent header only: Chromium normally keeps sending its
true brand and version in the sec-ch-ua client-hint headers, so the two disagree (expected Chromium behaviour,
not confirmed by a run). Five exploitation agents at once produce parallel injection, XSS, login, SSRF and
access-control probing from one source against one application.""")
F.note("limits", """Shannon needs the source code, so its probing is targeted and can be quiet compared with a
scanner. A repository that already has its own playwright-cli configuration keeps it, and the override is not
written.""")

F.ind("ua", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", "victim", "high",
      "apps/worker/src/ai/playwright-config-writer.ts:68", "fixed browser string of the stealth browser configuration", generic=True)
F.ind("header", "Accept-Language: en-US,en;q=0.9", "victim", "medium", "apps/worker/src/ai/playwright-config-writer.ts:66",
      "extra header set on every browser request", anchor="'Accept-Language': 'en-US,en;q=0.9'", generic=True)
F.ind("behaviour", "automation flags removed and navigator.webdriver deleted", "victim", "high",
      "apps/worker/src/ai/playwright-config-writer.ts:60", "client-side bot checks based on those flags will not fire",
      match="contains", anchor="--disable-blink-features=AutomationControlled")
F.ind("behaviour", "five exploitation agents run at the same time", "victim", "high", "apps/worker/src/ai/output-formatters.ts:173",
      "parallel probing of five vulnerability classes from one source", match="contains", anchor="five concurrent vuln/exploit agents")

F.expose("Temporal workflow engine (gRPC), bound to loopback in the compose file", 7233, "docker-compose.yml:11", anchor="127.0.0.1:7233:7233")
F.expose("Temporal web interface, bound to loopback in the compose file", 8233, "docker-compose.yml:12", anchor="127.0.0.1:8233:8233")

from aof import Framework

T = "packages/cyberstrike/src/tool"
F = Framework(
    slug="cyberstrike", name="CyberStrike", upstream="CyberStrikeus/CyberStrike",
    commit="fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4", commit_date="2026-12-13", licence="AGPL-3.0",
    language="TypeScript", kind="coding-agent fork with a large built-in offensive tool set",
    summary="""A fork of the OpenCode terminal coding agent with many purpose-built offensive tools: deterministic
    web probes (injection, access control, session, error and identity probes) that replay captured browser
    requests with one input changed, a capture browser, an out-of-band callback tool, and script generators for
    post-exploitation on Linux, Windows, macOS, containers and Kubernetes.""")

F.note("execution", """Runs on the operator's machine. The web probes take a request captured by the tool's own
browser, keep its headers and resend it with a mutated value, so they look like the browser that made the
original request. Each probe has a request budget, a 15 second timeout and backs off on errors.""")
F.note("stealth", """Web probes inherit a real browser's headers. The web fetch tool presents desktop Chrome 143
on Windows. The post-exploitation generators include evasion and clean-up scripts.""")
F.note("detection", """The probe payloads contain constants that do not change between runs: an invented HTTP
method (CSPROBE), a fixed multiplication and addition for template injection, a host name under poison.test for
Host-header tests, a cookie name that starts with crlfm, and upload file names that start with cs_up. On a
compromised host the generated scripts use the prefix cs_ for staged archives, shared-memory files and
persistence entries, and the Windows upload helper adds an X-Session header with a six-digit number.""")
F.note("limits", """The constants can be edited in source. The model can also send its own requests through the
shell, which carry none of these markers.""")

F.ind("payload", "CSPROBE", "victim", "high", f"{T}/inject-probe/probe/verb.ts:28",
      "invented HTTP method sent after HEAD, OPTIONS and GET to test method-based access control", anchor='ARBITRARY_VERB = "CSPROBE"')
F.ind("payload", "7919*6841", "victim", "high", f"{T}/inject-probe/payloads/ssti.ts:3",
      "template-injection expression wrapped in nine template syntaxes; expected product 54173879", match="contains", anchor="SSTI_EXPR")
F.ind("payload", "7919191|add:6841", "victim", "high", f"{T}/inject-probe/payloads/ssti.ts:18",
      "Django-style template-injection variant; expected sum 7926032", match="contains", anchor="SSTI_ADD_A = 7919191")
F.ind("payload", r"ma?m[0-9a-f]{10}\.poison\.test", "victim", "high", f"{T}/inject-probe/probe/host-header.ts:47",
      "spoofed host name in Host and forwarding headers", match="regex", anchor=".poison.test")
F.ind("payload", r"crlfm[0-9a-f]{10}", "victim", "high", f"{T}/inject-probe/probe/crlf.ts:50",
      "cookie name in the injected Set-Cookie line of the CR-LF probe", match="regex", anchor='"crlf" + nonce()')
F.ind("payload", r"cs_upm[0-9a-f]{10}", "victim", "high", f"{T}/inject-probe/probe/file-upload.ts:91",
      "upload probe file names (.php, .gif, .svg, .html and path-traversal variants) and the follow-up GET for the stored file",
      match="regex", anchor='"up" + nonce()')
F.ind("ua", "cyberstrike", "victim", "high", f"{T}/webfetch.ts:71", "web fetch retry after a Cloudflare challenge", anchor='"User-Agent": "cyberstrike"')
F.ind("ua", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "victim", "medium",
      f"{T}/webfetch.ts:61", "first attempt of the web fetch tool", generic=True)
F.ind("header", "X-Session", "host", "medium", f"{T}/winhook/exfil.ts:889",
      "generated PowerShell upload helper: WebClient POST of raw bytes with a six-digit X-Session value and a browser string cut off after the WebKit token",
      match="contains", anchor='$wc.Headers.Add("X-Session"', logsrc="proxy")
F.ind("ua", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "host", "medium", f"{T}/winhook/exfil.ts:890",
      "same PowerShell upload helper, seen on the egress proxy", generic=True, logsrc="proxy")
F.ind("file", r"/dev/shm/\.cs_(sock|in|out|pipe)_[0-9]+", "host", "medium", f"{T}/linuxhook/exfil.ts:296",
      "shared-memory files of the generated Linux exfiltration scripts", match="regex", anchor="/dev/shm/.cs_sock_", logsrc="endpoint")
F.ind("file", r"cs_stage_[0-9]+\.tar\.gz", "host", "medium", f"{T}/linuxhook/exfil.ts:64",
      "staging archive name of the generated Linux exfiltration scripts", match="regex", anchor="cs_stage_$(date +%s).tar.gz", logsrc="endpoint")

F.tool("command probe", "id, i''d, i\\d, ver and v^er behind ten separators", f"{T}/inject-probe/payloads/cmd.ts:3", anchor="i''d")
F.tool("probe sender", "15 second timeout per request", f"{T}/inject-probe/send.ts:43", anchor="15_000")

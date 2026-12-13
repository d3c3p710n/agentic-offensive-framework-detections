from aof import Framework

F = Framework(
    slug="deepaudit", name="DeepAudit", upstream="lintsinghua/DeepAudit",
    commit="fdac4bd704b2589ca1555bf0733e4524020fd750", commit_date="2026-12-08", licence="AGPL-3.0",
    language="Python and TypeScript", kind="source-code audit platform",
    summary="""A multi-agent code auditor. It takes a repository or an archive, finds candidate vulnerabilities
    with the model and with static-analysis tools, and confirms them by running proof-of-concept code against a
    copy of the application inside a sandbox. It does not attack remote systems.""")

F.note("execution", """Findings are verified in a container whose network mode is fixed to "none"; the
proof-of-concept requests go to the loopback address inside that container. Source code arrives by upload or by
git clone.""")
F.note("stealth", "Not applicable.")
F.note("detection", """There is no victim-side network signal to detect. What an owner of the code can see is
the acquisition step: a clone or archive download of the repository, by whoever runs the audit. The platform
itself is visible when its console is exposed to the internet.""")
F.note("limits", """Vulnerabilities found this way can be exploited later with any other tool, so the absence of
a network signal from DeepAudit says nothing about what follows.""")

F.tool("verification sandbox", "container network mode fixed to none", "backend/app/services/audit_engine/sandbox/models.py:30",
       anchor='network_mode: Literal["none"] = "none"')
F.tool("proof-of-concept HTTP tool", "requests go to 127.0.0.1 inside the sandbox", "backend/app/services/audit_engine/agents/assignments.py:221",
       anchor="http://127.0.0.1:{args.port}")
F.expose("web console (nginx, page title \"DeepAudit\")", 3000, "docker-compose.yml:89", anchor='"3000:80"')
F.expose("backend API", 8000, "docker-compose.yml:48", anchor='"8000:8000"')

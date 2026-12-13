# DeepAudit

| | |
|---|---|
| Kind | source-code audit platform |
| Upstream | [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit) |
| Read at | commit [`fdac4bd704`](https://github.com/lintsinghua/DeepAudit/tree/fdac4bd704b2589ca1555bf0733e4524020fd750) of 2026-12-08 |
| Language | Python and TypeScript |
| Licence of the upstream project | AGPL-3.0 |

A multi-agent code auditor. It takes a repository or an archive, finds candidate vulnerabilities with the model and with static-analysis tools, and confirms them by running proof-of-concept code against a copy of the application inside a sandbox. It does not attack remote systems.

## How it runs

Findings are verified in a container whose network mode is fixed to "none"; the proof-of-concept requests go to the loopback address inside that container. Source code arrives by upload or by git clone.

## What it does about being noticed

Not applicable.

## What a defender can see

There is no victim-side network signal to detect. What an owner of the code can see is the acquisition step: a clone or archive download of the repository, by whoever runs the audit. The platform itself is visible when its console is exposed to the internet.

## Indicators

None. The code holds nothing that reaches a target's logs under a name of its own.

## Tools it drives and their defaults

| Tool | Default in the code | Source |
|---|---|---|
| verification sandbox | container network mode fixed to none | [backend/app/services/audit_engine/sandbox/models.py:30](https://github.com/lintsinghua/DeepAudit/blob/fdac4bd704b2589ca1555bf0733e4524020fd750/backend/app/services/audit_engine/sandbox/models.py#L30) |
| proof-of-concept HTTP tool | requests go to 127.0.0.1 inside the sandbox | [backend/app/services/audit_engine/agents/assignments.py:221](https://github.com/lintsinghua/DeepAudit/blob/fdac4bd704b2589ca1555bf0733e4524020fd750/backend/app/services/audit_engine/agents/assignments.py#L221) |

## Services the framework itself exposes

Operator side. Useful when you look for an installation inside your own network.

| Service | Port | Source |
|---|---|---|
| web console (nginx, page title "DeepAudit") | 3000 | [docker-compose.yml:89](https://github.com/lintsinghua/DeepAudit/blob/fdac4bd704b2589ca1555bf0733e4524020fd750/docker-compose.yml#L89) |
| backend API | 8000 | [docker-compose.yml:48](https://github.com/lintsinghua/DeepAudit/blob/fdac4bd704b2589ca1555bf0733e4524020fd750/docker-compose.yml#L48) |

## Coverage in the Splunk app

No rule of its own. The behaviour searches (20, 21), the callback searches (22, 23) and the behaviour models of the ARTEX ML pack apply to any framework.

## Limits

Vulnerabilities found this way can be exploited later with any other tool, so the absence of a network signal from DeepAudit says nothing about what follows.

---

Read statically at the pinned commit; nothing was run. Method: [docs/METHOD.md](../docs/METHOD.md).

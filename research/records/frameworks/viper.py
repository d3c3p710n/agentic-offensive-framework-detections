from aof import Framework

F = Framework(
    slug="viper", name="Viper", upstream="FunnyWolf/Viper",
    commit="78ffab8729aeb227ab7056ad06140c070ebe2e79", commit_date="2026-05-31", licence="none in the repository",
    language="documentation only", kind="red-team platform on Metasploit with an AI agent",
    summary="""A graphical red-team platform built on the Metasploit framework, with handlers, payload generation,
    post-exploitation modules, pivoting and notifications. It has a built-in AI agent driven by natural language
    and an MCP server so outside agents can drive it. The public repository contains only the documentation
    site; the platform ships as container images, so this record is drawn from the documentation alone.""")

F.note("execution", """Sessions are Meterpreter or plain shells opened through Metasploit handlers. The agent and
the MCP server issue the same actions a human operator would issue in the interface.""")
F.note("stealth", """The documentation describes a handler firewall that drops connections from unwanted regions,
a way to bring Meterpreter sessions in through a content-delivery network, and steps to move the console off
its default port to avoid being catalogued.""")
F.note("detection", """On the victim side this is Metasploit: Meterpreter staging and sessions over reverse HTTPS
or TCP, for which existing detections apply. The platform adds nothing of its own to that traffic as far as the
documentation shows. On the operator side the console answers on port 60000 with a login page, which the
project's own documentation says is scanned for and labelled.""")
F.note("limits", """No source code was available, so no client string, header or path could be confirmed for the
platform itself.""")

F.tool("Meterpreter", "default interactive session type", "docs/en/guide/console.md:9", anchor="meterpreter enhanced command line is used by default")
F.tool("AI agent", "natural-language control of the platform", "docs/en/guide/ai_agent.md:2", anchor="built-in AI agent")
F.ind("behaviour", "Meterpreter sessions can be fronted by a content-delivery network", "victim", "low",
      "docs/en/guide/handler_and_payload.md:37", "documented option; hides the handler's address", match="contains", anchor="CDN Connection for Meterpreter", logsrc="proxy")
F.expose("web console (HTTPS, login at /#/user/login)", 60000, "docs/en/guide/getting_start.md:123", anchor=":60000")
F.expose("handler ports in the documented container mapping", 59990, "docs/en/guide/issues.md:30", anchor="59990-60000:59990-60000")

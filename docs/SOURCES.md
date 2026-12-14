# Sources

## Framework repositories

| Framework | Repository | Commit | Date |
|---|---|---|---|
| CAI (Cybersecurity AI) | https://github.com/aliasrobotics/cai | `6dc79257777f5f1c9500b4d2319935d34a47412e` | 2026-08-22 |
| Cairn | https://github.com/oritera/Cairn | `8e7e0ea67552383851dfcabfba0c4e9c8d007878` | 2026-09-07 |
| CyberStrike | https://github.com/CyberStrikeus/CyberStrike | `fa9094bd2a4aeb4ed2dbf413302cfd49a7b9d2a4` | 2026-12-13 |
| CyberStrikeAI | https://github.com/Sycun/CyberStrikeAI | `01a030797a90aea53fa1542fead8a61acc93c376` | 2026-12-12 |
| Decepticon | https://github.com/BitterSecurity/Decepticon | `57e6788cc10915cdccad9acf0f2129d212ef71b5` | 2026-12-13 |
| DeepAudit | https://github.com/lintsinghua/DeepAudit | `fdac4bd704b2589ca1555bf0733e4524020fd750` | 2026-12-08 |
| HexStrike AI | https://github.com/0x4m4/hexstrike-ai | `d689933ff579d839c676c82b231f8e98326c5f04` | 2026-08-03 |
| PentAGI | https://github.com/vxcontrol/pentagi | `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b` | 2026-12-05 |
| Pentest Swarm AI | https://github.com/Armur-Ai/Pentest-Swarm-AI | `f21dce59403738fa06cfe1107f5bfb39c9a9cbd3` | 2026-12-12 |
| PentestAgent | https://github.com/GH05TCREW/pentestagent | `5bcf872186c12583cb4295b3f6e7cda80e92b59a` | 2026-11-08 |
| PentestCode | https://github.com/s0ld13rr/pentestcode | `6565a0cd60e3c807dcc1863b1bccbebd45c45d2c` | 2026-12-01 |
| PentestGPT | https://github.com/GreyDGL/PentestGPT | `e8b1bb77d1ac00329675cec3b060aba971ec1ac8` | 2026-07-14 |
| RedAmon | https://github.com/samugit83/redamon | `29bce24f474244bea5dab0208ac6082fb9249302` | 2026-12-11 |
| Shannon | https://github.com/KeygraphHQ/shannon | `ccd96a286f635c6d1d7ccab1e353f7146ed81fc0` | 2026-12-02 |
| StrikeAgent AtkBrain-Flash | https://github.com/Yean-Sec/StrikeAgent_AtkBrain-Flash | `e1fbb6219d2fdc6333d476f6a758793661148c52` | 2026-11-30 |
| Strix | https://github.com/usestrix/strix | `0ac7e0ee646a00a29edbd771ef265141e39dc207` | 2026-12-11 |
| Viper | https://github.com/FunnyWolf/Viper | `78ffab8729aeb227ab7056ad06140c070ebe2e79` | 2026-05-31 |

## Other references

- ProjectDiscovery, interactsh: default public servers `oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun`, `oast.me` (https://github.com/projectdiscovery/interactsh and https://projectdiscovery.io/blog/interactsh-v1, 24 January 2022); `interact.sh` is the older public server.
- Splunk, Search Reference, `tstats` (child datasets with `nodename`, `fillnull_value`, comparisons in the WHERE clause): https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.4/search-commands/tstats
- Splunk, Search Reference, `join` (the subsearch of a join keeps 50,000 results and runs for 60 seconds by default; `max=0`): https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.4/search-commands/join
- Splunk, Search Manual, About subsearches (a time range written in the main search does not apply to a subsearch): https://help.splunk.com/en/splunk-enterprise/search/search-manual/9.3/subsearches/about-subsearches
- Splunk, Search Manual, Specify time modifiers in your search (a time range in a saved search overrides the one it is run with): https://help.splunk.com/en/splunk-enterprise/search/search-manual/9.3/specify-time-ranges/specify-time-modifiers-in-your-search
- Splunk, Search Reference, `mvexpand`: https://help.splunk.com/en/splunk-cloud-platform/spl-search-reference/10.4.2604/search-commands/mvexpand
- Client strings in IIS W3C logs carry a plus sign for every space: Screaming Frog, An SEO's Guide To W3C Log Files, https://www.screamingfrog.co.uk/an-seos-guide-to-w3c-log-files/ ; field names: Microsoft, W3C Logging, https://learn.microsoft.com/windows/desktop/Http/w3c-logging
- Splunk AI Toolkit documentation: DensityFunction, `fit`, `apply`, the `ai` command.
- Splunk Common Information Model: Web, Network Resolution, Network Traffic, Endpoint.

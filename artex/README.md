# ARTEX

ARTEX has its own field guide: **Operation ARTEX Freeze**, https://threatdossier.com/operation-artex-freeze/

- 29 manual Splunk hunts for web, identity, endpoint, network and cloud logs, with the telemetry each one needs:
  https://threatdossier.com/operation-artex-freeze/artex-manual-searches.conf
- The ARTEX ML pack for the Splunk AI Toolkit, app id `artex_ml_detections`, defender edition 1.0.1. The archive in this folder, `artex_ml_detections-1.0.1-defender.tar.gz`, is a byte-for-byte copy of the file published there (SHA-256 `da769d2d088dcda92ee9fdfbd9607250161f6c815af2912c3ba70c1388b5d391`, 34,702 bytes).

## How the two apps work together

The ARTEX ML pack measures how a source behaves in 15-minute windows: bursts and pauses, client strings that change between
bursts, unrelated tool families from one address, path variety, error rates. None of that is specific to ARTEX. Frameworks
that drive many stock tools from one address produce the same kind of windows.

The rollup of `aof_detections` (report 50) reads the ML pack's findings through the macro `aof_ml_hits` and counts each model
(M1, M2, M3, A1) as one behaviour rule. Two models on one source, or one model together with an artefact rule, raise the
source to the medium tier. Set `aof_ml_summary_index` to the index the ML pack writes to.

# Tools

Everything generated in this repository comes from the records in `research/records/` through these scripts.
Python 3.10 or later, standard library only.

| Script | What it does |
|---|---|
| `../research/build_records.py` | Loads the records, re-reads every cited source line at the pinned commit, writes `data/frameworks.json`. |
| `gen.py` | Generates the Splunk app `splunk/aof_detections` (macros, searches, lookups, self-test rows) from `data/frameworks.json`. |
| `manual.py` | Builds the read-only manual hunts from the same matching text as the app. |
| `../tests/test_app.py` | Lint, self-tests, row-level runs of every search and hunt, deliberate-fault checks. |
| `app_docs.py` | Writes the app's README and search reference, packages the app as a reproducible archive. |
| `build_repo.py` | Writes this repository's README, the dossiers, `docs/`, `data/*.csv` and the manual hunts file. |
| `splmini.py`, `splx.py` | A small model of SPL used by the tests. It is not Splunk; see `docs/VALIDATION.md`. |
| `build_all.sh` | Runs all of the above in order. |
| `export_site.py` | Writes the data module that the ThreatDossier page renders. |

```
./tools/build_all.sh /path/to/clones            # repositories of the frameworks, <repo>.git or <repo>
./tools/build_all.sh /path/to/clones --fetch    # fetch a missing pinned commit from GitHub (that commit only)
```

The frameworks' repositories are read with `git show`. Nothing from them is checked out or executed.

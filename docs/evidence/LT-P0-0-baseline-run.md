# LT-P0-0 — Baseline pytest run record (EMO-Cyber-Agent @ 3b32afc)

- **Date (UTC):** 2026-12-07 (runs spanned 2026-12-07T13:49Z → 13:58Z)
- **Task:** live-testing programme, P0-0 (baseline run, evidence file, README count correction)
- **Subject:** `SE-Emam/EMO-Cyber-Agent`, commit `3b32afc005b13a11854a646d55d0f3420b8b7391`
  (`feat: audit completion engine with control catalog v1 (0.3.0)`, 2026-10-14), clean clone of `main`
  (`3b32afc` was `origin/main` at clone time).
- **Mode:** read-only against the public repo. Nothing was pushed, no licence change, no repo comment.
  No test was skipped, deselected, weakened or deleted; the only tracked files changed are `README.md`
  and this record.

## 1. Environment

| Item | Value |
|---|---|
| OS | Ubuntu 22.04.5 LTS, Linux 7.3.4 x86_64 (container) |
| Interpreter | CPython **3.12.16** (uv-managed; `requires-python = ">=3.11"` satisfied) |
| Install | `uv venv --python 3.12 .venv` + `uv pip install -e '.[all]'` (all extras) |
| Artifacts | `uv build` → `dist/emo_cyber-0.3.0-py3-none-any.whl`, `dist/emo_cyber-0.3.0.tar.gz` |
| Env hygiene | `PYTHONPATH` unset for the run (the CI runner has none; a pre-set `PYTHONPATH` breaks the release venv fixtures) |
| Key deps resolved | pydantic 2.14.4, pydantic-settings 2.16.4, typer 0.29.3, rich 14.3.4, pyyaml 6.0.4, jsonschema 4.26.0, mcp 1.30.0, fastapi 0.165.2, uvicorn 0.55.0, pytest 8.4.2, pytest-asyncio 0.26.0 |
| Absent tools | `gitleaks`, `semgrep`, `trivy`, `osv-scanner`, `docker`, `pipx` (see skips), and the host binaries `opencode`, `pi`, `hermes`, `jan`, `anythingllm` |

Dependency versions are those PyPI served on 2026-12-07 for the ranges pinned in `pyproject.toml`;
the project does not lock them, so a future run can resolve different versions.

## 2. Command (verbatim, canonical run)

```bash
git clone https://github.com/SE-Emam/EMO-Cyber-Agent.git && cd EMO-Cyber-Agent   # at 3b32afc
uv venv --python 3.12 .venv && uv pip install -e '.[all]' && uv build
env -u PYTHONPATH .venv/bin/python -m pytest -q --tb=short -rs \
    --junitxml=junit-canonical.xml -p no:cacheprovider
```

`-rs` only prints skip reasons and `--junitxml` only captures machine-readable counts; no selection,
no deselect, no expected-outcome edits. As in `POST-T021-regression.md` §1, the console output on this
box again ended without a trailing counts line, so the junit XML is the authoritative count record.

## 3. Result

| Metric | Value |
|---|---|
| Collected | **2,747** |
| **Passed** | **2,728** (canonical run) / **2,729** (with the two environment gaps closed, §6) |
| Failed | **5** (canonical) / **4** (supplementary, different four) |
| Errors | 0 |
| Skipped | **14** (all declared, §4) |
| Exit code | **1** (`PYTEST_EXIT=1`) |
| Wall time | 116.8 s (canonical); 107.2 s and 129.1 s for the two repeats |

Per area (canonical run):

| Area | Collected | Passed |
|---|---|---|
| `tests/release` | 51 | 47 |
| `tests/unit` | 2,696 | 2,681 |
| `tests/contract` | 0 (directory holds `README.md` only) | 0 |

The suite was run three times end to end in this environment (107.2 s, 116.8 s, 129.1 s). Passed count
was 2,729 / 2,728 / 2,729 across those runs; the variance is one flaky test, §7.

## 4. Declared skips (14) — none introduced by this run

| # | Test | Reason recorded by the test |
|---|---|---|
| 1–5 | `tests/unit/subagent/test_e2e_matrix.py::test_vendor_environment[anythingllm, hermes, jan, opencode, pi]` | NOT EXECUTED: no host binary on PATH |
| 6–9 | `tests/unit/test_mcp_http_clients.py::test_host_http_probe[opencode, pi, hermes, jan]` | NOT-ENVIRONMENT-TESTED: binary not on PATH |
| 10 | `tests/unit/test_report_templates.py::test_g11_l1_trusted_requires_authenticated_provenance` | G11-L1 DEFERRED (trusted-registry provenance is self-asserted; fix needs loader-context authentication) |
| 11–14 | `tests/unit/test_toolchain.py::test_real_tools_optional[semgrep, trivy, osv-scanner, gitleaks]` | scanner binary not installed (optional) |

## 5. Failures in the canonical run (5) and what each means

| Test | Symptom | Classification |
|---|---|---|
| `tests/release/test_installation.py::test_pipx_install_and_run_from_outside_project` | `pipx is required for the release gate` | Environment gap. Closed in the supplementary run by installing pipx 1.19.3 into `~/.local/bin`. |
| `tests/release/test_release_integrity.py::test_sha256sums_verifies_in_clean_environment` | wheel hash `0e9d7c62…` ≠ committed `627cad2c…` | Artifact identity. A locally rebuilt wheel is not byte-identical to the shipped one. |
| `tests/release/test_release_integrity.py::test_manifest_hash_matches_dist_identity` | same hash pair | Artifact identity, as above. |
| `tests/release/test_release_manifest.py::test_manifest_artifacts_match_dist_files` | size 769,933 ≠ 769,934 | Artifact identity, as above. |
| `tests/unit/test_cli.py::test_signal_handling_sigint` | `assert -9 in (130, -2)` | Flake, §7. Present in the canonical run; absent from one of the three repeats. |

None of the five is a product-code failure. The first four are release-provenance gates that compare `dist/`
against the committed `release/SHA256SUMS` + `release/release-manifest.json`, and a fresh clone cannot
satisfy them: see §6.

## 6. Supplementary run — shipped artifacts from PyPI, pipx on PATH

`dist/` was replaced with the artifacts published on PyPI for 0.3.0 (wheel sha256 `627cad2c1e9f…`,
sdist sha256 `af840d1e4500…`) and pipx 1.19.3 was put on PATH. Result: **2,747 collected, 2,729 passed,
14 skipped, 4 failed** (129.1 s). The pipx gate and the two wheel-identity gates turned green; the four
remaining reds are:

1. `test_sha256sums_verifies_in_clean_environment` — `emo_cyber-0.3.0.tar.gz`
2. `test_manifest_hash_matches_dist_identity` — sdist hash
3. `test_manifest_artifacts_match_dist_files` — sdist size
4. `tests/unit/test_cli.py::test_signal_handling_sigint` — flake, §7

### 6.1 Finding: the committed sdist entry does not describe any published or reproducible sdist

| Source | sdist sha256 | size |
|---|---|---|
| `release/SHA256SUMS` + manifest | `7de07b495640…ffe20925e` | 952,159 |
| PyPI 0.3.0 (`emo_cyber-0.3.0.tar.gz`) | `af840d1e4500…f25ff2f864` | 952,617 |
| Local `uv build` (uv 0.13.8, linux) | `4897898ad4fa…13833a8c45` | 952,595 |

The wheel entry, by contrast, matches PyPI exactly (`627cad2c…`, 769,934 bytes). Comparing contents:
the published sdist and the local rebuild contain **the same 781 files with byte-identical contents**
(zero differing files), and the locally built wheel differs from the published wheel only in
`dist-info/RECORD` and `dist-info/WHEEL`. So the code shipped equals the code in the tree; what does
not line up is the committed sdist hash, which appears to come from a build that was never published.
Either regenerate `release/SHA256SUMS`/`release-manifest.json` from the artifacts actually uploaded, or
publish the artifact those hashes describe. Until then the release gates cannot be green from a clone.
**Resolved in the follow-up patch:** `docs/evidence/PROVENANCE-0.3.0-artifact-identity.md`.

## 7. Finding: `test_signal_handling_sigint` is flaky in full-suite runs

- Full suite: failed in 3 of 5 end-to-end runs (including the canonical one), with `assert -9 in (130, -2)`
  — the child `cyber-agent mcp` process did not exit within the test's 10 s window after SIGINT, so the
  test killed it.
- Standalone: passed 4 of 4 times (`pytest tests/unit/test_cli.py::test_signal_handling_sigint`).
- Reading of the test: it spawns `python -c "...app(['mcp'])"`, waits 5 s, sends SIGINT, waits 10 s, then
  `kill()`s. It measures process-start and shutdown latency against wall-clock budgets, so a loaded
  machine can trip it. It is a test-robustness defect, not evidence of a broken SIGINT path — but a
  baseline gate cannot treat a test that is red one run in two as green.

## 8. README claim audit (code-level checks made against the same tree)

| README claim | Check performed | Verdict |
|---|---|---|
| "2,738 tests green / Full suite passing" | this run: 2,747 collected, 2,729 passed, 4 failed, 14 skipped | **Contradicted — corrected in this patch** |
| "36/36 schemas valid" | `python scripts/validate_schemas.py` → 36 × `OK`; `docs/schemas/*.json` count = 36 | Holds (note: the script only proves each schema parses as JSON, not that instances validate) |
| "7 MCP tools" + the 7 names listed | in-process `tools/list` → 7 tools, exact names match | Holds |
| "the last opt-in" | host mapping (`subagent/hosts_anythingllm.py`) marks **two** tools opt-in: `cyber_extensions` and `cyber_threat_intel` | **Contradicted — corrected in this patch** |
| "requires Python >= 3.11" | `requires-python = ">=3.11"`; CLI reports 3.12.16 | Holds |
| Exit codes 0–7 with the stated meanings | `cli/main.py` `EXIT_*` constants 0–7 match the list exactly (plus 130 for interrupt) | Holds |
| Commands `doctor \| audit \| review \| verify \| status \| report \| extensions \| mcp` | `cyber-agent --help` lists exactly these 8 | Holds |
| `audit` takes `--mode quick\|standard\|deep`, `--focus`, `--format human\|json`, `--output` | `cyber-agent audit --help` | Holds |
| "no `--shell`, `--exec`, `--grant`, `--sudo`, `--allow-write`, `--bypass-policy` flags" | not present in the CLI surface | Holds |
| Quick start (`doctor`, `audit . --format json`) | both executed; `doctor` exit 0, `audit` exit 0 with a JSON result envelope | Holds |
| "full suite (pytest, ~2 min)" | 107–129 s | Holds |
| macOS row "full suite 2720 passed / 0 failed" | `POST-T021-regression.md` records 2,726 collected / 2,720 passed / 6 skipped on 2026-10-08/09, Python 3.14.5 — a different commit, before the 0.3.0 audit engine | Holds as history; annotated in this patch so it is not read as the current count |
| Docker runtime claims (unprivileged, read-only FS, no caps, no network) | not verifiable here (no docker in this environment) | **Not checked** |
| Platform parity table (Linux/Windows/macOS/Android, 234/234 checks) | evidence files exist for each row; not re-executed here | **Not checked** (historical evidence, not re-proven) |
| "no network calls, no execution" for threat-intel | no HTTP/socket client in `src/emo_cyber_agent/threat_intel/` | Holds at source level |

## 9. What this run does not cover

- Docker/compose targets (`make docker-*`) and the container boundary claims.
- Live host interop (OpenCode, Pi, Hermes, Jan, AnythingLLM) and the four optional scanner binaries.
- Windows and macOS behaviour; the platform-parity numbers remain historical evidence.
- Anything about `review`/`verify` beyond their unit contracts: `audit` on this tree returns
  `controls_total: 0`, `findings: []`, and the `partial-evidence-collection-only` limitation — i.e. the
  audit engine still collects evidence without producing classified findings.

## 10. Reproduce

```bash
git clone https://github.com/SE-Emam/EMO-Cyber-Agent.git && cd EMO-Cyber-Agent
git checkout 3b32afc
uv venv --python 3.12 .venv && uv pip install -e '.[all]' && uv build
env -u PYTHONPATH .venv/bin/python -m pytest -q --tb=short -rs \
    --junitxml=junit.xml -p no:cacheprovider
```

Expect 2,747 collected; the passed count depends on the four release-provenance gates and the SIGINT
flake described above.

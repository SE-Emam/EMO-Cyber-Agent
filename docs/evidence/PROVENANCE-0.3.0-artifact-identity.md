# Release artifact identity, 0.3.0 — sdist hash correction

- **Date (UTC):** 2026-12-07
- **Commit:** `3b32afc` (0.3.0), on top of the P0-0 baseline record (`LT-P0-0-baseline-run.md`)
- **Trigger:** P0-0 found three `tests/release` gates red on a fresh clone. Two of them were pure
  rebuild non-determinism; one was a real defect in the committed release record.

## 1. What was wrong

`release/SHA256SUMS` and `release/release-manifest.json` recorded the 0.3.0 sdist as
`7de07b49…` / 952,159 bytes. No artifact with that hash exists anywhere:

| Source | sdist sha256 | size |
|---|---|---|
| Committed record (before this patch) | `7de07b495640a126f6be90b8a0b178a7ec73bd4e740d8a5ac7bf661ffe20925e` | 952,159 |
| Published on PyPI for 0.3.0 | `af840d1e45000ecba6fcee1150cfc1aeb515e174d0a1a46949e2fcf25ff2f864` | 952,617 |
| Local `uv build` (uv 0.13.8, linux x86_64) | `4897898ad4fa0cf98ceecfc1f32946e88363520a1b587993e2afa013833a8c45` | 952,595 |

The wheel entry was correct: `627cad2c…` / 769,934 bytes matches the wheel on PyPI exactly. So the
release was generated with the real wheel and a different sdist build, and the sdist was rebuilt before
upload without regenerating the sums.

The source content is not in question. The published sdist and a local rebuild contain the same 781 files
with byte-identical contents (zero differing files), and a locally built wheel differs from the published
wheel only in `dist-info/RECORD` and `dist-info/WHEEL`. Only the archive bytes, and therefore the hash,
differ.

## 2. What this patch changes

- `release/release-manifest.json`: `artifacts.sdist.sha256` and `artifacts.sdist.size` now describe the
  artifact that was actually published (`af840d1e…`, 952,617).
- `release/SHA256SUMS`: the sdist line follows the manifest, and the manifest's own line is recomputed
  from the corrected file (`2c1dade9…`).

No other file, field, or artifact changed. The wheel entry, the dependency snapshot, the gate results and
the build metadata are untouched.

## 3. Why this branch and not the other one

Two fixes were possible: republish the sdist that `7de07b49…` describes, or record the sdist that was
actually published. The first needs an upload to PyPI and a release decision; the second needs a commit.
Since nobody holds the `7de07b49…` bytes, recording the published artifact is the only fix that makes the
committed record true today. If the project would rather have the hash history unchanged, the alternative
is to publish a fresh 0.3.1 with regenerated sums.

## 4. What the manifest still describes, and what it no longer does

`build_timestamp` (2026-10-14T02:15:53Z), `build_tool` (uv 0.11.7, aarch64-apple-darwin) and
`platform` (Darwin-arm64) describe the wheel build that the manifest was generated from. They do not
describe how the published sdist was built; PyPI does not record that either. This patch does not invent
a value for it. Anyone who needs the sdist's build provenance has to rebuild it and compare contents, as
in §5.

## 5. How to make the release gates green from a clone

The gates compare `dist/` against the committed record, so `dist/` must hold the artifacts the record
describes:

```bash
git clone https://github.com/SE-Emam/EMO-Cyber-Agent.git && cd EMO-Cyber-Agent
git checkout 3b32afc
python -m pip download emo-cyber==0.3.0 --no-deps --no-binary :all: -d dist   # sdist
python -m pip download emo-cyber==0.3.0 --no-deps --only-binary :all: -d dist # wheel
python -m pytest tests/release -q
```

`uv build` alone will not do: a local rebuild is not byte-identical, which is expected and is not a
defect.

## 6. Residual issues this patch does not fix

- `release/effective_artifact_verification.json` still records a **0.1.0** verification, with absolute
  paths from the maintainer's Desktop (`/Users/emamabdullaziz/Desktop/...`). It is stale and it leaks a
  local path into the repo. Flagged, not changed here.
- The wheel's byte identity is reproducible only on the machine that built it; there is no
  `SOURCE_DATE_EPOCH` pinning anywhere in the build, so a future release will hit the same class of
  mismatch. Pinning the build would make the gates checkable from any machine.
- The manifest's `test_result` field records "2741 passed, 6 skipped" for 0.3.0, i.e. a fully green run
  with 6 skips. On this Linux box the same suite yields 14 skips, because 8 host-binary probes
  (OpenCode, Pi, Hermes, Jan, AnythingLLM and their HTTP variants) skip without those binaries. That is an
  environment difference, not a contradiction, but it means the committed green record cannot be
  reproduced without the host tooling.

## 7. Verification of this patch

Full suite at `3b32afc` + this patch, Python 3.12.16, with the published artifacts in `dist/` and pipx on
PATH: **2,747 collected, 2,731 passed, 14 skipped, 2 failed**, exit 1, 121.6 s.

- `tests/release`: **51 of 51 pass** - the artifact-integrity, manifest and installation gates are green,
  which is what this patch is for.
- The two remaining reds are flakes, both green when run standalone twice in a row:
  `tests/unit/test_cli.py::test_signal_handling_sigint` (see section 7 of `LT-P0-0-baseline-run.md`) and
  `tests/unit/test_mcp_http_security.py::test_concurrent_rapid_calls_no_crosstalk`
  (`ConnectionResetError: [Errno 104] Connection reset by peer` under full-suite load).

A local `uv build` still leaves the three artifact-identity gates red, because a rebuild is not
byte-identical. That is expected; section 5 is the way to run them.

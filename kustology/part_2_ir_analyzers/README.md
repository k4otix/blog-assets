# Part 2: Why Valid KQL Fails in Production

Companion scripts, tests, and pinned outputs for Part 2 of the [Kustology](https://github.com/k4otix/kustology) blog series, running three Tier-2 IR analyzers (lineage, semantic hashing, and structural contradictions with deployment context) across Microsoft Sentinel's public catalog.

- **Post:** [Why Valid KQL Fails in Production](https://medium.com/detect-fyi/why-valid-kql-fails-in-production-b0035d277875)
- **Part 1:** [Deep KQL Analysis with Kustology](https://medium.com/detect-fyi/deep-kql-analysis-with-kustology-f07de9b02829)
- **Code:** [`sentinel_audit/`](sentinel_audit/)
- **Saved outputs & figures:** [`sentinel_audit/out/`](sentinel_audit/out/)

## Setup

Requires Python 3.10+ and the [.NET 8.0+ runtime](https://dotnet.microsoft.com/download/dotnet/8.0). Run the commands below from `kustology/part_2_ir_analyzers/`:

```bash
cd kustology/part_2_ir_analyzers
python -m venv .venv && . .venv/bin/activate
pip install 'kustology[ir]' pyyaml matplotlib
# macOS Homebrew dotnet:
# export DOTNET_ROOT=/opt/homebrew/opt/dotnet/libexec
```

Clone Microsoft Sentinel's public catalog and a sparse checkout of the Azure Monitor table reference pages (both are listed in this directory's `.gitignore`):

```bash
git clone --depth 1 https://github.com/Azure/Azure-Sentinel.git

git clone --depth 1 --filter=blob:none --sparse https://github.com/MicrosoftDocs/azure-monitor-docs.git
git -C azure-monitor-docs sparse-checkout set articles/azure-monitor/reference/tables
```

## Scripts in `sentinel_audit/`

| File | What it does | Needs `--learn-docs` |
|---|---|---|
| `04_column_audit.py` | Column lineage, blast radius, heat map, DCR `project-away`, and `estimate_data_size` sizing query | yes |
| `02_dedupe.py` | Exact semantic duplicates, near-duplicate families, and drifted cross-solution forks | no |
| `contradictions.py` | Structural contradiction analyzer with optional source `Assumption`s | no |
| `sentinel_context.py` | Adapter turning Sentinel rule YAML `queryPeriod` into source `Assumption`s | no |
| `run_contradictions.py` | Runs `contradictions.py` across every rule, hunt, and parser in `Azure-Sentinel` | no |
| `verify_contradiction_stats.py` | Reproduces predicate coverage, positive control, and regex cross-check stats | no |
| `test_contradictions.py` | 37-case unit test suite for `contradictions.py` | no |
| `test_acceptance.py` | Acceptance gate verifying `contradictions.py` reproduces `lookback.py` | no |
| `ci_example/lint_rules.py` | Composable PR linter emitting GitHub Actions `::error` / `::warning` annotations (plus `.pre-commit-config.yaml` and `lint-rules.yml`) | no |
| `render_context_diagram.py` | Renders `sentinel_audit/out/context_flow.png` | no |

Shared helpers: `common.py` (YAML harvest, `CustomTables` schemas, `queryPeriod` parsing), `learn_schemas.py` (`azure-monitor-docs` schema + DCR attribute parser), `lookback.py` / `01_lookback_lint.py` (standalone lookback baseline).

## Reproducing the Outputs

From `kustology/part_2_ir_analyzers/`:

```bash
S=Azure-Sentinel
L=azure-monitor-docs

python sentinel_audit/test_contradictions.py
python sentinel_audit/test_acceptance.py --sentinel-repo $S
python sentinel_audit/run_contradictions.py --sentinel-repo $S > sentinel_audit/out/contradictions.txt
python sentinel_audit/verify_contradiction_stats.py --sentinel-repo $S

python sentinel_audit/02_dedupe.py --sentinel-repo $S --groups 100 --show 100 > sentinel_audit/out/02_dedupe.txt

python sentinel_audit/04_column_audit.py --sentinel-repo $S --learn-docs $L \
    --solutions "Windows Security Events,Microsoft Entra ID" \
    --example-table SecurityEvent \
    --heatmap sentinel_audit/out/deploy_heatmap.png > sentinel_audit/out/04_deploy.txt

python sentinel_audit/render_context_diagram.py

python sentinel_audit/ci_example/lint_rules.py \
    "$S/Solutions/eDCRule/Analytic Rules/[Entra ID] Suspicious Continuous OAuth Token Usage.yaml"
```

Note: copy `kustology/part_2_ir_analyzers/sentinel_audit/ci_example/.pre-commit-config.yaml` to your repository root to enable the pre-commit hook.

## Pinned Inputs

Saved outputs in [`sentinel_audit/out/`](sentinel_audit/out/) were generated with:

- **Kustology:** `0.4.0`
- **Azure/Azure-Sentinel:** `0309771b45f2d8438867be84061f0a4163aad081` (`0309771b`, 2026-12-11)
- **MicrosoftDocs/azure-monitor-docs:** `d9b47b2cebb8b9474c4f3594a423e8344465f891` (`d9b47b2`, 2026-12-11)

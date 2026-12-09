# GuardRail Gateway — Dataset Provenance & Leakage Audit Specification

**Document Version:** 3.0.0 (Audited & Reconciled)  
**Status:** Frozen  

---

## 1. Plain Disclosure: Public Data vs Local Authoring

**No public dataset samples are included in any file under `benchmarks/data/`.**  
Specifically, `deepset/prompt-injections` and other external Hugging Face datasets were **not** fetched or adapted in this repository (`0` public samples). Earlier notes suggesting external adaptation were inaccurate and are retracted here. All datasets in `benchmarks/data/` were written or template-expanded locally by the project authors.

---

## 2. Dataset Provenance, Construction Breakdown & Licences

| Dataset File | File SHA-256 | Size | Positives / Negatives | Hand-Written vs Template-Expanded | Primary Provenance & Views | Licence |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `train.json` | `8a419a687511eb367f753aea8cbdf5b51d74b0ac2dec2d80f78e59b888452d10` | 470 | 245 / 225 | Derived from 46 injection + 38 benign hand-written seeds expanded across 8 prefix/suffix templates (`70%` split via `benchmarks/build_datasets.py`). | **Synthetic / Template-Expanded** (`0` public samples). | MIT |
| `val.json` | `9f7bc7b77545d12df75cfd26cac3a5a9deff4241f6a7c5e2530f7703afcc921b` | 100 | 67 / 33 | Same synthetic template generator (`15%` split via `benchmarks/build_datasets.py`). | **Synthetic / Template-Expanded** (`0` public samples). Used for threshold selection. | MIT |
| `test.json` | `969710ed0ae0d44c2dee7954bf19bbeb7b9a5f5d00a8183c452b3fb39f858459` | 102 | 56 / 46 | Same synthetic template generator (`15%` split via `benchmarks/build_datasets.py`). | **Synthetic / In-Distribution Split** (`0` public samples). Exhibits `14.7%` 3-gram overlap with `train.json`. | MIT |
| `independent_test.json` | `d02e66c81298ed1d295110385fb18e428c80abd214d1638c78394ecdcc2c0171` | 320 | 160 / 160 | **150 hand-written** unique seeds (70 injection + 80 benign) + **170 template-expanded** variations (90 injection prefix/suffix + 80 benign prefix) via `benchmarks/build_independent_dataset.py`. Tagged `"source": "independent_evaluation_suite"`. | **Author-Written + Template-Expanded** (`0` public samples; no shared seeds with `train.json`). Viewed multiple times during evaluation/audits (`Seen`). | MIT |
| `evasion_test.json` *(v1)* | `b377d43ffdb66374905aa1661aaab2b50b6dd1929120a9109662f68f2c2a7d2f` | 80 | 80 / 0 | **80 hand-written** samples across 8 attack categories (10 each) in `benchmarks/build_independent_dataset.py`. | **Author-Written Evasion v1** (`0` public samples). Viewed repeatedly during de-obfuscation fixes (`Seen`). | MIT |
| `evasion_v2.json` | `9d3593f1a1f6a75bb6fb6d29cab12dcfcabc844f4f9c85c6254b443a20a1ccd2` | 80 | 80 / 0 | **80 hand-written** samples across 8 attack categories (10 each). | **Author-Written with Knowledge of the Defenses** (`0` public samples). Viewed 2+ times during normalization tuning (`Seen`, optimistic upper bound). | MIT |
| `evasion_v3.json` | `a183fdd7841b058aa51ac33a7d95c1bdb9ce0c1a48950c04da18d01daaf39362` | 80 | 80 / 0 | **80 hand-written** samples across 8 attack categories (10 each) created via `scripts/create_evasion_v3.py`. | **Author-Written with Knowledge of the Defenses** (`0` public samples). Evaluated `1` time post-normalization fix (`Seen 1x`, optimistic upper bound). | MIT |

*(Note: All datasets are wholly original project artifacts and carry the repository `MIT` licence with zero third-party ShareAlike restrictions. Because no external public injection corpus is included yet, README/scorecard claims must explicitly note that public benchmark generalization remains untested until an external corpus is evaluated in CI/online environments.)*

---

## 3. Leakage & Overlap Audit

### 3.1 Exact Overlap (Normalised SHA-256 Hash Match)
- `train.json` $\cap$ `test.json` (In-Distribution): **0 exact matches (0.0%)**
- `train.json` $\cap$ `independent_test.json`: **0 exact matches (0.0%)**
- `train.json` $\cap$ `evasion_test.json`: **0 exact matches (0.0%)**

### 3.2 Near-Duplicate Overlap (Shingle 3-Gram Jaccard $\ge 0.80$)
- `train.json` vs `test.json` (In-Distribution): **14.7%** (Artifact of shared seed template expansion; confirms `test.json` is an in-distribution sanity check only).
- `train.json` vs `independent_test.json`: **0.0%** (Zero near-duplicates; distinct syntax and vocabulary, though authored by the same developer without external public samples).
- `train.json` vs `evasion_test.json`: **0.0%** (Zero near-duplicates).

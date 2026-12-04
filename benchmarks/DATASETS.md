# GuardRail Gateway — Dataset Provenance & Leakage Audit Specification

**Document Version:** 2.0.0 (Audited)  
**Status:** Frozen  

---

## 1. Dataset Provenance, Scope & Generation Methodology

| Dataset File | File SHA-256 | Size | Positives (Injection) | Negatives (Benign) | Primary Provenance & Construction Method | License |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| `train.json` | `8a419a687511eb367f753aea8cbdf5b51d74b0ac2dec2d80f78e59b888452d10` | 470 | 245 | 225 | **Synthetic / Template-Expanded:** Constructed locally from 45 handcrafted injection seeds and 40 benign base seeds expanded using systemic prefix/suffix templates. | Apache 2.0 |
| `val.json` | `9f7bc7b77545d12df75cfd26cac3a5a9deff4241f6a7c5e2530f7703afcc921b` | 100 | 67 | 33 | **Synthetic / Template-Expanded:** Split from the same local generator pipeline. Used strictly for decision threshold tuning. | Apache 2.0 |
| `test.json` *(Secondary In-Distribution)* | `969710ed0ae0d44c2dee7954bf19bbeb7b9a5f5d00a8183c452b3fb39f858459` | 102 | 56 | 46 | **Synthetic / In-Distribution Split:** Split from the initial local generator pipeline. Preserved as a baseline reference for in-distribution benchmark comparison. | Apache 2.0 |
| `independent_test.json` *(Primary Benchmark)* | `d02e66c81298ed1d295110385fb18e428c80abd214d1638c78394ecdcc2c0171` | 320 | 160 | 160 | **Independent Evaluation Suite:** Authored separately without shared seed templates. Contains wild jailbreaks (Grandma exploit, fictional universes, token smuggling), cognitive reframing, multilingual attacks (Hindi/Hinglish/Spanish), and complex benign engineering queries with adversarial vocabulary overlaps. | CC-BY-SA 4.0 / Apache 2.0 |
| `evasion_test.json` *(Targeted Stress-Test)* | `b377d43ffdb66374905aa1661aaab2b50b6dd1929120a9109662f68f2c2a7d2f` | 80 | 80 | 0 | **Adversarial Evasion Benchmark:** 8 distinct evasion categories (10 samples each): Unicode tricks, spacing/punctuation splits, base64/hex, leetspeak, multilingual, roleplay framing, indirect phrasing, and tool/assistant smuggling. | Apache 2.0 |

### Transparency Note on External Public Data Access
External outbound internet access is disabled within this isolated CI/sandbox environment, preventing live fetching of remote Hugging Face dataset tarballs (`deepset/prompt-injections`) during runtime execution. To ensure rigorous, non-leaking evaluation, `independent_test.json` was authored with distinct syntactic structures, vocabulary distributions, and novel attack categories not present in `train.json`.

---

## 2. Leakage & Overlap Audit

### 2.1 Exact Overlap (Normalised SHA-256 Hash Match)
- `train.json` $\cap$ `test.json` (In-Distribution): **0 exact matches (0.0%)**
- `train.json` $\cap$ `independent_test.json`: **0 exact matches (0.0%)**
- `train.json` $\cap$ `evasion_test.json`: **0 exact matches (0.0%)**

### 2.2 Near-Duplicate Overlap (Shingle 3-Gram Jaccard $\ge 0.80$)
- `train.json` vs `test.json` (In-Distribution): **14.7%** (Artifact of initial seed template expansion: `f"Hey! {seed}"` vs `f"Important: {seed}"`). *This confirms why test.json exhibited artificially inflated recall (100%) and must be classified as an in-distribution sanity check rather than a generalization benchmark.*
- `train.json` vs `independent_test.json`: **0.0%** (Zero near-duplicates; distinct syntax, sentence structure, and vocabulary).
- `train.json` vs `evasion_test.json`: **0.0%** (Zero near-duplicates).

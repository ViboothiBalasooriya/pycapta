# Literature Reference Verification Log

This audit tracks bibliographic completeness and verification status for all references used in [CHAPTER_02_LITERATURE_REVIEW.md](CHAPTER_02_LITERATURE_REVIEW.md). **No authors, titles, years, DOIs, or URLs were fabricated.**

> **Important Verification Note:** All `[1]`–`[18]` entries were transcribed verbatim from the authoritative 23-page PyCAPTA project proposal PDF (pp. 21–22). Because this workspace session did not perform live external publisher/DOI lookups for every entry, items marked *Manual external check required* should be confirmed against USENIX / IEEE / ACM / Elsevier / arXiv before final thesis binding.

---

## 1. Proposal References (`[1]`–`[18]`) Verification Matrix

| Ref | First Author / Org | Year | Type / Venue | Verification Status (against Proposal PDF) | Missing / Check Before Final Submission |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `[1]` | J. Spracklen et al. | 2025 | 34th USENIX Security Symposium | Transcribed verbatim from proposal | Missing DOI/URL; verify final proceedings pages (`pp. 3687–3706`). |
| `[2]` | Y. Liu et al. | 2026 | `arXiv:2605.09594` | Transcribed verbatim from proposal | Preprint — manual check for peer-reviewed venue update and arXiv ID accuracy. |
| `[3]` | C.-Y. Hsu et al. | 2026 | `arXiv:2605.29354` | Transcribed verbatim from proposal | Preprint — manual check for peer-reviewed venue update and arXiv ID accuracy. |
| `[4]` | A. Raj and S. Sahu | 2026 | `arXiv:2608.23897` | Transcribed verbatim from proposal | Preprint — manual check for peer-reviewed venue update and arXiv ID accuracy. |
| `[5]` | X. Sun et al. | 2024 | IEEE/ACM ASE 2024 | Transcribed verbatim (DOI present) | Verify DOI `10.1145/3691620.3695493` resolves cleanly. |
| `[6]` | R. Shariffdeen et al. | 2025 | IEEE/ACM ICSE-SEIP 2025 | Transcribed verbatim (DOI present) | Missing page numbers; verify DOI `10.1109/ICSE-SEIP66354.2025.00024`. |
| `[7]` | T. Iqbal et al. | 2025 | *Journal of Information Security and Applications*, vol. 90 | Transcribed verbatim (DOI present) | Verify DOI `10.1016/j.jisa.2025.104032`. |
| `[8]` | W. Guo et al. | 2026 | 35th USENIX Security Symposium | Transcribed verbatim from proposal | Missing DOI/URL; verify final proceedings pages (`pp. 1827–1845`). |
| `[9]` | S. Park et al. | 2026 | Proc. ACM Software Engineering (FSE) | Transcribed verbatim (DOI present) | Missing volume/issue/article number; verify DOI `10.1145/3808217`. |
| `[10]` | S. Pang et al. | 2026 | `arXiv:2606.19063` | Transcribed verbatim from proposal | Preprint — manual check for peer-reviewed venue update and arXiv ID accuracy. |
| `[11]` | B. Li et al. | 2024 | IEEE TSE, vol. 50, no. 6 | Transcribed verbatim (DOI present) | Verify DOI `10.1109/TSE.2024.3393504`. |
| `[12]` | S. Farshidi et al. | 2025 | `arXiv:2508.05693` | Transcribed verbatim from proposal | Preprint — manual check for peer-reviewed venue update and arXiv ID accuracy. |
| `[13]` | W. Guo et al. | 2023 | IEEE/ACM ASE 2023 | Transcribed verbatim (DOI present) | Missing page numbers; verify DOI `10.1109/ASE56229.2023.00135`. |
| `[14]` | S. T. Mehedi et al. | 2026 | IEEE TIFS, vol. 21 | Transcribed verbatim (DOI present) | Verify DOI `10.1109/TIFS.2026.3654388`. |
| `[15]` | PyPI Docs | n.d. | Official documentation URL | Transcribed verbatim from proposal | Re-verify live URL and access date before final submission. |
| `[16]` | W. Woodruff et al. | 2024 | PEP 740 official URL | Transcribed verbatim from proposal | Re-verify PEP status (Final/Accepted/Provisional) and access date. |
| `[17]` | SLSA | v1.2 | Official specification URL | Transcribed verbatim from proposal | Re-verify spec version (`v1.2`) and live URL before submission. |
| `[18]` | PyPI Docs | n.d. | Official JSON API URL | Transcribed verbatim from proposal | Re-verify live URL and access date before submission. |

---

## 2. Additional Citations Needed (Not Present in Proposal `[1]`–`[18]`)

These foundational references are **intentionally omitted from the bibliography** until the research team supplies and verifies exact bibliographic details:

1. **Dependency confusion attacks** (primary empirical/disclosure citation for Section 2.3).
2. **Sentence-BERT / `all-MiniLM-L6-v2`** (embedding model architecture citation for Section 2.7 and Chapter 3/5).
3. **TF-IDF & cosine similarity** (standard information-retrieval textbook or original paper citation for Section 2.7 and baseline comparison).
4. **Statistical methodology citations** for Chapter 3:
   - Wilson score 95% confidence interval.
   - McNemar's paired test / exact binomial variant.
   - Holm-Bonferroni multiple-comparison correction.
5. **Software packaging standards** (optional official URLs if cited in Chapters 4–5):
   - PEP 503 (Simple Repository API / canonicalized package names).
   - PEP 440 (Version Identification and Dependency Specification).
   - Model Context Protocol (MCP) specification.

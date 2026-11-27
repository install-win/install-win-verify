# Verifier File Anchors

SHA-256 hashes of the verifier files in this directory. A change to a
listed file must update its recorded hash in the same change.

This repository's CI (`.github/workflows/self-verify.yml`) recomputes
these hashes on every run and fails if they disagree with this table.

| File | sha256 | Recorded |
|---|---|---|
| `verify-signature.ps1` | `1ba5ef2afb8e2251719c03d664c5888ff26836118b8b2ca76cd543377d49c42d` | 2026-11-27 |
| `verify-negatives.ps1` | `5bc15562ded982aec5f035f85f8a22cf996888d061139587f8c8d69b86c6ec86` | 2026-11-27 |

## How to check independently

```bash
sha256sum verify/verify-signature.ps1 verify/verify-negatives.ps1
```

Compare the output against the table above. Matching hashes establish
consistency with this record, not independent authenticity of the
repository or safety of scripts checked by the verifier.

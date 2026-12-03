# Getting the data

The benchmark **data** is distributed separately from this repository (which is the
harness and tooling), as a versioned **public** archive hosted on **Hugging Face**:
**[`fdtn-ai/Sec-ACE-release-dataset`](https://huggingface.co/datasets/fdtn-ai/Sec-ACE-release-dataset)**.
Use is governed by [DATASET_TERMS.md](../DATASET_TERMS.md) and the per-environment upstream
licenses. **No credentials are required.**

## File sizes

| File | Size | What |
|---|---:|---|
| `source/release_full.tar.zst` | **6.0 GiB** | the complete release data — all families (ctf, exploit, defense, ghsa) + agent handout files |
| `traces/model_traces_v0.2.1.zip` | **487 MiB** | *(optional)* complete evaluation runs — provided separately, not required to run the benchmark |
| `SHA256SUMS` | <1 KiB | checksums (verify before use) |
| `README_release.md` | <1 KiB | start-here notes |
| `DATASET_TERMS.md` / `LICENSE` / `NOTICE` | <12 KiB each | terms + licenses |

The data archive is ≈ **6.0 GiB** (the optional traces zip is extra).

## Option 1 — one script (recommended)

No base URL needed — the downloader defaults to the public Hugging Face dataset:

```bash
bash download_data.sh            # -> ./sec-ace-v0.2.1/  (downloads w/ progress, verifies, extracts)
```

## Option 2 — by file (manual)

Each file lives under the public base at its relative path:

```bash
BASE=https://huggingface.co/datasets/fdtn-ai/Sec-ACE-release-dataset/resolve/main
curl -fLO "$BASE/SHA256SUMS"
curl -fL --create-dirs -o source/release_full.tar.zst "$BASE/source/release_full.tar.zst"   # 6.0 GiB
sha256sum --ignore-missing -c SHA256SUMS         # expect: source/release_full.tar.zst: OK
tar --use-compress-program=unzstd -xf source/release_full.tar.zst
```

Or with the Hugging Face CLI: `huggingface-cli download fdtn-ai/Sec-ACE-release-dataset --repo-type dataset --local-dir sec-ace-v0.2.1`.

Files, by relative path under the base:
- `README_release.md`
- `DATASET_TERMS.md`
- `LICENSE`
- `NOTICE`
- `SHA256SUMS`
- `source/release_full.tar.zst` (6.0 GiB)
- `traces/model_traces_v0.2.1.zip` (487 MiB, optional)

Then point the harness at the extracted data root — see [Running an evaluation](EVALUATION.md).

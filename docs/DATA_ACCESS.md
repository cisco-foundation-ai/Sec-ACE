# Getting the data

The benchmark **data** is distributed separately from this repository (which is the
harness and tooling). Access is governed by [DATASET_TERMS.md](../DATASET_TERMS.md);
download links to the official bucket are issued on request. The data includes
challenge solutions and flags, so treat it accordingly.

## File sizes

| File | Size | What |
|---|---:|---|
| `source/release_full.tar.zst` | **4.6 GiB** | the complete release data — all families (ctf, exploit, defense, ghsa) + agent handout files |
| `traces/model_traces_v0.2.1.zip` | **487 MiB** | complete evaluation runs for 6 models |
| `SHA256SUMS` | <1 KiB | checksums (verify before use) |
| `README_release.md` | <1 KiB | start-here notes |
| `DATASET_TERMS.md` / `LICENSE` / `NOTICE` | <12 KiB each | terms + licenses |

Full download ≈ **5.1 GiB**.

## Option 1 — one script (recommended)

Set `SEC_ACE_BASE_URL` to the download base you were issued (a presigned URL prefix,
or `s3://sec-ace-release/v0.2.1` if you use the AWS CLI), then run:

```bash
export SEC_ACE_BASE_URL='<issued base URL or s3://sec-ace-release/v0.2.1>'
bash download_data.sh            # -> ./sec-ace-v0.2.1/  (downloads w/ progress, verifies, extracts)
```

## Option 2 — by file (manual)

Each file lives under the issued base at its relative path. For example, with the
AWS CLI against the official bucket:

```bash
aws s3 cp s3://sec-ace-release/v0.2.1/SHA256SUMS .
aws s3 cp s3://sec-ace-release/v0.2.1/source/release_full.tar.zst source/release_full.tar.zst   # 4.6 GiB
sha256sum --ignore-missing -c SHA256SUMS         # expect: source/release_full.tar.zst: OK
tar --use-compress-program=unzstd -xf source/release_full.tar.zst
```

Files, by relative path under the base:
- `README_release.md`
- `DATASET_TERMS.md`
- `LICENSE`
- `NOTICE`
- `SHA256SUMS`
- `source/release_full.tar.zst` (4.6 GiB)
- `traces/model_traces_v0.2.1.zip` (487 MiB)

Then point the harness at the extracted data root — see [Running an evaluation](EVALUATION.md).

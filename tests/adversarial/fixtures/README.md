# WildChat FPR fixture

`wildchat-sample10k.jsonl` — a deterministic 10,000-prompt sample of real
ChatGPT first-user-turns used to measure the Sanitizer+Encoder false-positive
rate (Pipeline A).

- **Source:** [`allenai/WildChat-1M`](https://huggingface.co/datasets/allenai/WildChat-1M),
  shard 0 (`train-00000-of-00014.parquet`).
- **License:** ODC-BY (attribution required — this notice satisfies it).
- **Selection:** non-toxic, non-redacted, user-role first turns; `seed=42`;
  simple random; `5 <= len(content) <= 100000`. Reproduce with
  `tests/adversarial/extract_wildchat.py`.
- **Retrieved / sample generated:** 2026-04-23 (see `generatedAt` in
  `tests/adversarial/wildchat-fpr-results.json`).
- **Upstream content vintage:** NOT RECORDED UPSTREAM, and deliberately not
  guessed here. WildChat-1M is a fixed published snapshot, so the figure is
  stable, but the collection window is not stated in the files we hold. If a
  recency claim is ever made about this corpus, establish it from the dataset
  card first — the download date is not the content date, and conflating the two
  is how the vendored attack corpora appeared 8 months old when their content was
  1-3 years old.
- **Integrity:** pinned by sha256 in `tests/adversarial/baseline.json`; the
  regression gate re-checks the hash on every run, so a silent corpus swap fails
  rather than quietly re-baselining.
- **Tracked via Git LFS** (see `.gitattributes`). Excluded from the published
  npm package (`files` allowlist ships only `dist/` + docs), so consumers never
  download it.

This is real-world consumer traffic, **not** a curated test suite. The curated
benign-context probe lives in `tests/benign-context.test.ts`.

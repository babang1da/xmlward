# Fuzz log

Built-in mutator (`xmlward fuzz SEED_DIR ITERATIONS RNG_SEED`, see `tests/fuzz.sh`), seeds: 3,000 files from the W3C suite plus the hostile samples. Each input runs the
streaming parser one-shot and in 1/2/3/5/7/16/61/250-byte chunks (must give identical events), and every fourth input also runs DOM, serializers, C14N, JSON, XPath and `check`.

| date | binary | iterations | seeds | panics | stream mismatches |
|---|---|---|---|---|---|
| 2026-12-20 | pre-release (unproved build) | 800,000 | 7919, 15838 | 0 | 0 |
| 2026-12-20 | final proved O3 build | 1,000,000 | 104729, 209458 | 0 | 0 |

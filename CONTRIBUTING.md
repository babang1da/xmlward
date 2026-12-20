# Contributing

Small, focused pull requests are welcome. Keep three things true: the binary stays one static file with no dependencies, hostile input
never panics or hangs (every limit is configurable and on by default), and behaviour matches libxml2's `xmllint` unless there is a security reason.

```sh
scripts/fetch-toolchain.sh          # once: about 1.3 GB, verifies two independent builds of the Rattle compiler
XW_UNPROVED=1 scripts/build.sh      # bin/xmlward in about a minute (drop the variable to also run the proof check, a few minutes)
tests/run.sh                        # regression tests, must print "failed 0" (set XMLLINT=... for the differential tests)
tests/fetch-conformance.sh && python3 tests/conformance.py .conformance/xmlconf --cmd "bin/xmlward --noout --no-ns --loaddtd"
tests/fuzz.sh 200000                # mutation fuzzing, must report "no panic"
```

- Add a case to `tests/run.sh` for every new message or option. A parser fix needs a conformance or fuzz case.
- Parser code must not index a slice without a bounds argument: a panic aborts the process, which is a denial of service on untrusted input.
- Never add FFI: it removes the proof (see README, "What proved means").
- English only. Bugs and ideas: use the issue templates. Security reports: see the issue template config.

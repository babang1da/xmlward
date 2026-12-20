# xmlward: a memory-safe xmllint replacement (XML parser, XPath, C14N, XXE and entity-bomb protection) in one static binary

**xmlward** parses, queries, formats and security-checks XML like `xmllint`, but it is written in [Rattle](https://github.com/anthropics/rattle)
and built with the compiler's memory-safety proof check, it never reads external entities or the network unless you ask, and it has hard limits
against entity-expansion bombs, deep nesting and oversized tokens. One ~1.1 MB static Linux binary, no libxml2, no dependencies.
Use it where you parse untrusted XML: SAML, SVG, RSS/Atom, SOAP, sitemaps, Office files.

![xmlward: speed on a 97 MB OpenStreetMap file](docs/social-preview.png)

![xmlward check on three hostile samples](docs/hero.svg)

```sh
curl -fsSL https://raw.githubusercontent.com/babang1da/xmlward/main/install.sh | sh     # sha256-checked release binary

xmlward --noout file.xml                  # well-formed? (exit 0 / 4), streams in constant memory
xmlward check response.xml                # XXE, entity bombs, external DTDs, SAML wrapping hints ... (exit 3 on threats)
xmlward --xpath '//item[@id="3"]/title/text()' feed.xml
xmlward --format --encode ISO-8859-1 in.xml
xmlward --c14n in.xml                     # also --exc-c14n
xmlward --json in.xml                     # XML to JSON (--json-ordered keeps order)
xmlward stream dump.xml --count page      # multi-GB files, constant memory (also --extract, --text, --stats)
xmlward mcp                               # MCP server for agents (SKILL.md for Claude Code)
```

## Why

libxml2 sits under browsers, PHP, Python's lxml, office suites and git hosts, and has a steady stream of CVEs. Its own README now says the project is
"written by hobbyists and maintained by volunteers" and that it is "NOT recommended" to use it for untrusted data
([README](https://gitlab.gnome.org/GNOME/libxml2/-/blob/master/README.md)). In May 2025 the maintainer announced that security issues would no longer
get embargoes or special handling because the load was unsustainable for an unpaid volunteer
([GitLab issue 913](https://gitlab.gnome.org/GNOME/libxml2/-/issues/913), reported by [LWN](https://lwn.net/Articles/1025971/)).
xmlward is a different implementation, not a patch for libxml2.

## What you get

| | |
|---|---|
| Parser | XML 1.0 (5th ed.) + Namespaces 1.0, UTF-8, UTF-16 (BOM or not), ISO-8859-1, windows-1252, ASCII; entities, CDATA, comments, PIs, DOCTYPE with internal subset, optional local external subset; chunked streaming parser |
| Secure by default | no external entities, no DTD loading, no network (there is no network code); limits: depth 256, 1024 attributes, 10 MB per token, 10 MB total entity expansion, 40 nested entities, 10k entity declarations, 20M DOM nodes; all configurable, `--huge` raises them |
| xmllint flags | `--noout --format --noblanks --xpath --c14n --c14n11 --exc-c14n --encode --nonet --huge --nocdata --dropdtd --loaddtd --strict-namespace --stream -o --timing --quiet`; messages in xmllint's `file:line: parser error : ...` layout; output byte-identical to xmllint 2.15 on the benchmark files |
| Extras | `--json`, `check`, `stream`, `mcp`, `--forbid-dtd`, `--forbid-entities`, `--max-*` limits, `--no-ns` |
| XPath 1.0 | all axes except `namespace::`, predicates, unions, the full core function library; prefixes on the root element are bound automatically, `--ns p=uri` adds more |

## Correctness: W3C XML Conformance Test Suite

[xmlts20130923](https://www.w3.org/XML/Test/) (`tests/fetch-conformance.sh` checks the sha256), XML 1.0 5th edition, `valid`/`invalid`
tests must be accepted and `not-wf` tests rejected. XML 1.1 tests and tests that only apply to editions 1-4 are skipped. 1,926 tests:

| | well-formedness | not-wf rejected | valid/invalid accepted | Namespaces 1.0 suite (48) |
|---|---|---|---|---|
| **xmlward `--loaddtd`** (local external files) | **100.00%** (1926/1926) | 993/993 | 933/933 | 48/48 |
| **xmlward, secure defaults** | 96.94% (1867/1926) | 934/993 | 933/933 | 48/48 |
| libxml2 2.15.4 `xmllint --loaddtd` | 99.43% (1915/1926) | 982/993 | 933/933 | 48/48 |
| libxml2 2.15.4 `xmllint` defaults | 96.83% (1865/1926) | 932/993 | 933/933 | 48/48 |

The 59 secure-default misses are `not-wf` tests whose error sits in an external DTD or entity file that a parser which does not read external files
cannot see; that is the price of not loading them, and libxml2 pays it too. What the number does not cover: it checks accept/reject, not the parsed
content, and no DTD or schema validation is implemented. Reproduce: `python3 tests/conformance.py .conformance/xmlconf --cmd "bin/xmlward --noout --no-ns --loaddtd" --ns-cmd "bin/xmlward --noout --strict-namespace --loaddtd"`.
Raw results and failure lists: `docs/conformance/`.

## Robustness

- **Hostile samples** (`tests/gen_malicious.py`, written for this project): billion laughs, quadratic blowup, recursive and parameter-entity bombs, XXE
  (file, http, php://), blind/out-of-band XXE, external DTDs, XInclude, 100,000-deep nesting, 200,000 attributes, 30 MB attribute, 5 MB name, invalid UTF-8/UTF-16,
  SAML signature wrapping and comment injection, SVG scripts. Each one ends in well under a second with a clean error or a `check` finding; memory stays under 40 MB.
- **Fuzzing** (`tests/fuzz.sh`, built-in mutator over the W3C files and the hostile samples; runs every code path: parse, DOM, serializer, C14N, JSON, XPath, check):
  1,000,000 mutated inputs (see the last run in `docs/FUZZ.md`), zero panics. Every input is also parsed in 1/2/3/5/7/16/61/250-byte chunks and must give the same events
  as a one-shot parse (0 mismatches).
- `tests/run.sh`: 94 regression tests including differential comparison with xmllint.

## Benchmark (honest version)

Real files, one process per run, `nice -n 10`, single-threaded tools, best of 3. Host: 8-core AMD EPYC shared with other jobs, load average about 7 to 10 during the run
(so absolute numbers are noisy; ratios held across runs). xmllint is Debian's libxml2 2.15.4 build; lxml bundles libxml2 2.14.6; Python lxml/ElementTree rows include
interpreter start-up (~30 ms). Reproduce with `bench/fetch-data.py` then `bench/run.py`; raw data in `bench/results.json`.

Read this first: xmlward's `parse` row streams (it never builds a tree, like `xmlward --noout`), while xmllint `--noout`, lxml and ElementTree build one, so
that row compares different work. The like-for-like rows are `stream` (xmllint `--stream`), and `--format`, XPath, `--c14n`, where xmlward builds a tree too.

Wall time in seconds (best of 3) / peak memory in MB. Files: wiki 124 MB, osm 97 MB, svg 48 MB. Load average before/after: 6.8, 9.8, 11.8 / 10.6, 8.1, 9.9.

**Wikipedia slice**

| task | xmlward | xmllint (libxml2) | Python lxml | ElementTree |
|---|---|---|---|---|
| parse (build the tree, no output) | 0.47 s / 19 MB | 1.28 s / 340 MB | 1.38 s / 356 MB | 2.28 s / 398 MB |
| stream (no tree, count elements) | 0.44 s / 19 MB | 0.85 s / 19 MB | 1.80 s / 356 MB | 2.26 s / 19 MB |
| --format | 1.14 s / 168 MB | 1.54 s / 267 MB | 1.83 s / 518 MB | 4.34 s / 526 MB |
| XPath count | 1.08 s / 206 MB | 2.05 s / 352 MB | 1.90 s / 368 MB | - |
| --c14n | 1.23 s / 321 MB | 2.04 s / 575 MB | 2.27 s / 591 MB | - |

**OpenStreetMap**

| task | xmlward | xmllint (libxml2) | Python lxml | ElementTree |
|---|---|---|---|---|
| parse (build the tree, no output) | 0.72 s / 19 MB | 4.36 s / 1638 MB | 6.17 s / 1651 MB | 6.51 s / 1019 MB |
| stream (no tree, count elements) | 0.83 s / 19 MB | 1.91 s / 19 MB | 7.49 s / 1652 MB | 5.51 s / 32 MB |
| --format | 2.11 s / 463 MB | 5.98 s / 1427 MB | 7.07 s / 1633 MB | 14.39 s / 1019 MB |
| XPath count | 1.94 s / 567 MB | 5.42 s / 1663 MB | 6.86 s / 1677 MB | - |
| --c14n | 2.38 s / 667 MB | 6.79 s / 1842 MB | 8.59 s / 1856 MB | - |

**big SVG**

| task | xmlward | xmllint (libxml2) | Python lxml | ElementTree |
|---|---|---|---|---|
| parse (build the tree, no output) | 0.14 s / 19 MB | 0.62 s / 117 MB | 0.66 s / 131 MB | 0.83 s / 103 MB |
| stream (no tree, count elements) | 0.15 s / 19 MB | 0.38 s / 19 MB | 0.99 s / 131 MB | 0.79 s / 21 MB |
| --format | 0.37 s / 68 MB | 0.85 s / 118 MB | 1.09 s / 223 MB | 1.51 s / 104 MB |
| XPath count | 0.38 s / 67 MB | 0.96 s / 120 MB | 0.89 s / 134 MB | - |
| --c14n | 1.20 s / 113 MB | 1.97 s / 210 MB | 1.49 s / 224 MB | - |

![time](bench/summary-time.png)
![memory](bench/summary-mem.png)

In this run xmlward was faster than libxml2 on every row, by 1.2x (SVG c14n vs lxml: lxml 1.49 s vs xmlward 1.20 s, the smallest margin) up to about 3x for tree-building tasks
on the OpenStreetMap file, with 1.6 to 3.5x less memory on the tree-building rows. I do not claim this generalises: libxml2 is mature C that has been tuned for 25 years, my files are three inputs
on one loaded machine, and the Debian build is not necessarily the fastest libxml2 build. Charts were drawn with [plot](https://github.com/babang1da/rattle-plot).

## What "proved" means here

`scripts/build.sh` builds with `rattle-run --proved --release`: the Rattle compiler checked the whole program (parser, DTD handling, DOM, XPath, serialisers, MCP server)
and returned a verdict, a machine-checked memory-safety result relative to Rattle's x86-64 Linux model, in the Rust dialect, with no handwritten contracts and no FFI.
It does **not** mean the parser is correct: functional correctness is only as good as the conformance suite, the tests and the fuzzing above. It does not mean a panic cannot
happen (a bad index aborts the process; fuzzing found none, but that is evidence, not proof), and it is not a security audit: Rattle is a research preview that says it is
"not security audited" and "should not be used for deployment or verification of untrusted or malicious code". The compiler is an unofficial prebuilt binary,
checked against a second independent build ([docs/TOOLCHAIN.md](docs/TOOLCHAIN.md)). Treat xmlward as defence in depth, not as a guarantee.

## Limits and differences from xmllint

- No DTD validation (`--valid`), XSD, RelaxNG, Schematron, XInclude, XSLT, catalogs, HTML mode, XML 1.1; unsupported flags exit 1 with a message.
- Entity references are always substituted (like `--noent`); xmllint's default keeps `&name;` nodes. `--format`/default output re-emits the DOCTYPE internal subset verbatim.
- Output encodings: UTF-8, UTF-16, ISO-8859-1, ASCII. Input encodings: UTF-8, UTF-16, ISO-8859-1, windows-1252, ASCII (others are rejected with a clear error).
- Namespace errors are warnings unless `--strict-namespace`, as in xmllint. XPath has no `namespace::` axis and `id()` matches `id`/`xml:id` attributes only.
- `--loaddtd` is unsafe on untrusted input: it reads local files named by the document (relative paths only, never `file:`/absolute paths/URLs).
- Linux x86-64 only (a Rattle limit); use Docker or WSL elsewhere.

## `xmlward check`

Reports (severity, code, line): external general/parameter entities and their targets (file, http, php://, expect:), uses of them in content, external DTD subsets, entity expansion
bombs (computed size and nesting depth, without expanding), quadratic blowup, deep nesting, attribute floods, XInclude, XSLT stylesheets, SVG scripts/event handlers/`javascript:` URLs,
remote `schemaLocation`, duplicate ID values, XML-DSig references that point outside their own ancestors or at names that occur several times (signature wrapping), comments splitting
text (SAML NameID truncation), `xml-stylesheet`. Exit 0 clean, 3 threats, 4 not well-formed; `--json` for machines. The hints are heuristics: they say where to look, not that an attack succeeded.

## JSON mapping

`--json`: text-only element becomes a string, empty element `null`, attributes `"@name"`, mixed text `"#text"` (concatenated, so order of mixed content is lost), repeated children arrays.
`--json-ordered`: `{"name", "ns", "attrs", "children": [...]}` in document order, text as strings; comments and PIs dropped in both.

## Build and layout

```sh
scripts/fetch-toolchain.sh    # once, 1.3 GB, verifies two independent builds of the compiler
scripts/build.sh              # bin/xmlward with the proof check (about 3 minutes on 2 threads); XW_UNPROVED=1 skips it
tests/run.sh && tests/fuzz.sh 100000
```

`src/`: `xml.rs` types and options, `parse.rs` input, encodings, content, tags, `dtd.rs` DOCTYPE/entities/attribute defaults, `dom.rs` tree, serializer, C14N, JSON,
`xpath.rs`, `check.rs`, `stream.rs`, `cli.rs`, `mcp.rs`, `fuzz.rs`. `bench/`, `tests/`, `docs/` (toolchain, conformance results, launch kit). MIT licensed; see [NOTICE.md](NOTICE.md).

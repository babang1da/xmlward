# Third-party material

- **Rattle toolchain** (not distributed here): Apache-2.0, `anthropics/rattle`. See `docs/TOOLCHAIN.md`. The standard library is linked into the binary.
- **`src/json.rs`** (JSON reader used by the MCP server) is copied from `babang1da/rattle-plot` (same owner, MIT).
- **W3C XML Conformance Test Suite** (`xmlts20130923`): not redistributed. `tests/fetch-conformance.sh` downloads it from w3.org and checks its sha256.
  The suite is (c) W3C and its contributors under the W3C Software and Document License.
- **libxml2 / xmllint** (MIT): used only as a comparison reference by `tests/` and `bench/`; not part of xmlward, not redistributed.
- **Benchmark inputs** are downloaded by `bench/fetch-data.py`, never committed: Simple English Wikipedia dump (CC BY-SA 4.0 / GFDL, Wikimedia Foundation),
  OpenStreetMap data (c) OpenStreetMap contributors, ODbL 1.0, and `File:Koppen-Geiger Map Cfc present.svg` from Wikimedia Commons, CC BY 4.0.
- The hostile samples in `tests/gen_malicious.py` are original code written from public descriptions of the attack classes.
- Everything else (parser, DTD handling, DOM, XPath, C14N, JSON mapping, threat checks, MCP server, fuzzer) is original code.

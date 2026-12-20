# Launch kit (nothing here has been published; the owner decides)

Numbers marked `{...}` come from `bench/results.json` and `docs/conformance/*.json`; keep them in sync with the README.

## GitHub description (<= 350 characters)

Memory-safe xmllint replacement in one static binary, written in Rattle. XML 1.0 + namespaces, XPath 1.0, C14N, XML to JSON, constant-memory streaming, and a `check` mode for XXE, entity bombs and SAML signature wrapping. Secure by default, 100% on the W3C well-formedness suite (opt-in DTD loading), MCP server for agents.

## Topics (20)

`xml` `xmllint` `libxml2` `xml-parser` `xpath` `xxe` `billion-laughs` `xml-security` `saml` `canonical-xml` `c14n` `xml-to-json` `streaming` `memory-safety` `rattle` `cli` `mcp` `mcp-server` `security-tools` `claude-code`

## X post

libxml2's own README says: not recommended for untrusted data, security reports are best effort (maintained by volunteers).

I wrote an xmllint replacement in Rattle (Anthropic's proof-checked language): one static binary, no external entities or network by default, hard limits on depth/entity expansion.

- W3C XML suite: {100%} of {1,926} well-formedness tests (opt-in DTD loading), {96.9%} by default
- {x} faster than xmllint on a {97} MB OSM file, {y} MB instead of {z} MB
- `xmlward check` flags XXE, bombs, SAML wrapping

{repo link} + hero.svg

## Show HN

**Title:** Show HN: xmlward, an xmllint replacement in Rattle (XML parser with XXE and entity-bomb limits)

**Text:**
I wanted an XML tool I could point at untrusted files (SAML responses, SVGs, RSS, office XML) without thinking about libxml2's CVE stream. libxml2's README now says it is written by hobbyists, maintained by volunteers, and "NOT recommended" for untrusted data, and the maintainer announced in May 2025 that security issues get no special treatment (GitLab issue 913).

xmlward is one ~1 MB static binary in Rattle, the research language Anthropic published in December. It parses XML 1.0 + namespaces (UTF-8/16, entities, CDATA, DOCTYPE), and speaks xmllint's flags: `--noout --format --xpath --c14n --encode`, plus `--json` and `xmlward check`, which reports XXE attempts, entity bombs, external DTDs, SVG scripts, duplicate IDs and signature-wrapping hints. External entities and the network do not exist unless you pass `--loaddtd` (local files only, never network). Limits on depth, attributes, entity expansion and token size are on by default and configurable.

Numbers (all reproducible, see bench/): {conformance}; {bench summary}. libxml2 is faster at {honest exception, if any}.

What "proved" means: the compiler checked memory safety of the whole program relative to Rattle's model; it does not prove the parser is correct, and the compiler is a research preview that says it is not security audited. Fuzzing: {n} mutated inputs, no panic, and a differential check that streaming in 1-byte chunks gives the same events as one-shot parsing.

Not there: DTD/XSD/RelaxNG validation, XInclude, XSLT, HTML mode, XPath 2.0. Feedback welcome, especially documents where it disagrees with xmllint.

## r/netsec, r/programming (shorter)

**Title:** I replaced xmllint's parser with a memory-safe one written in Rattle and tested it on the W3C suite, hostile samples and 800k fuzz inputs

Body: first three paragraphs of the Show HN text, then the table from the README and the link. Say plainly that the toolchain is an unofficial prebuilt compiler verified against a second independent build (docs/TOOLCHAIN.md).

## Where it fits (one line each, for replies)

- "Why not defusedxml?" It wraps parsers that still use libxml2/expat; this is the parser.
- "Why not Rust quick-xml/roxmltree?" Good libraries, not xmllint-compatible CLIs, and no threat report.
- "Is Rattle safe?" Research preview, not security audited; the proof is memory safety relative to its model, not absence of logic bugs.

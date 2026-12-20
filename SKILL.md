---
name: xmlward
description: Parse, validate, query, convert and security-check XML (SAML, SVG, RSS, SOAP, sitemaps, Office files) with the `xmlward` binary, a memory-safe xmllint replacement. Use for XPath queries, pretty-printing, canonical XML, XML to JSON, streaming huge files, and before trusting an untrusted XML document (XXE, entity bombs, signature wrapping).
---

# xmlward: XML without libxml2

`xmlward` is one static binary. It never reads external entities or the network unless you pass `--loaddtd`, and it has hard limits
(depth, attributes, entity expansion, token size) that turn bombs into a clean error with exit code 4.

## Common jobs

- Is it well-formed? `xmlward --noout file.xml` (exit 0 yes, 4 no; errors are `file:LINE: parser error : message`, with the line and a caret).
- Is it safe? `xmlward check file.xml` (or `--json`). Exit 0 clean, 3 threats found, 4 not well-formed. Findings have severity, code, line and message:
  XXE, parameter-entity exfiltration, billion laughs, external DTD, XInclude, SVG scripts, duplicate IDs and signature-wrapping hints, comment-split text.
- Query: `xmlward --xpath '//item[@id="3"]/title/text()' file.xml` (XPath 1.0). Prefixes declared on the root are bound automatically; add more with `--ns p=uri`.
  Exit 11 means the node-set was empty, 10 a syntax error.
- To JSON: `xmlward --json file.xml` (text-only elements become strings, attributes `@name`, repeated children arrays) or `--json-ordered` (lossless).
- Pretty-print: `xmlward --format file.xml`. Canonical form: `--c14n` or `--exc-c14n`. Encoding: `--encode ISO-8859-1`.
- Huge files, constant memory: `xmlward stream dump.xml --count page`, `--extract page --limit 10`, `--text title`, `--stats`.
- Stdin: use `-` as the file name.

## Rules

- Treat exit code 3 from `check` as "do not feed this to a default-configured parser". Report the findings to the user.
- Do not pass `--loaddtd` to untrusted input; it reads local files named by the document.
- Limits can be raised for trusted data: `--huge`, `--max-depth N`, `--max-expansion BYTES`, `--max-token BYTES`.
- Not supported: DTD/XSD/RelaxNG validation, XInclude, XSLT, HTML mode, XPath 2.0, the `namespace::` axis. For those use another tool.
- MCP: if the tools `xml_check`, `xml_xpath`, `xml_to_json`, `xml_format`, `xml_c14n` are available, call them with `xml` (text) or `path` instead of the CLI.

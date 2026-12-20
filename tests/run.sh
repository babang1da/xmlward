#!/usr/bin/env bash
# Regression tests: exit codes, messages, limits, output formats. Usage: tests/run.sh [path/to/xmlward]
# If the reference xmllint is on PATH (or $XMLLINT), output of the default, --format and --c14n modes is compared with it.
set -u
here=$(cd "$(dirname "$0")" && pwd); P=${1:-$here/../bin/xmlward}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; cd "$tmp"
python3 "$here/gen_malicious.py" mal >/dev/null
pass=0; fail=0
ok() { pass=$((pass+1)); }
bad() { fail=$((fail+1)); echo "FAIL $1"; shift; [ $# -gt 0 ] && echo "$*" | head -6; }
# t NAME EXPECTED_EXIT "needle" ARGS...   (stdout+stderr searched for the needle)
t() {
  name=$1; want=$2; needle=$3; shift 3
  "$P" "$@" > .out 2>&1; rc=$?; out=$(tr -d "\\000" < .out)
  if [ "$rc" = "$want" ] && { [ -z "$needle" ] || printf '%s' "$out" | grep -qF -- "$needle"; }; then ok; else bad "$name (exit $rc, wanted $want, needle: $needle)" "$out"; fi
}
w() { printf '%b' "$2" > "$1"; }

w a.xml '<a><b id="1">x</b><b id="2">y &amp; z</b><!--c--></a>'
t "wellformed"        0 ""                             --noout a.xml
w bad1.xml '<a><b></a>'
t "mismatch"          4 "Opening and ending tag mismatch: b line 1 and a" --noout bad1.xml
w bad2.xml '<a x="1" x="2"/>'
t "dup attr"          4 "Attribute x redefined"        --noout bad2.xml
w bad3.xml '<a>&nope;</a>'
t "undefined entity"  4 "Entity 'nope' not defined"    --noout bad3.xml
w bad4.xml '<a x=1/>'
t "unquoted attr"     4 "AttValue"                     --noout bad4.xml
t "empty file"        4 "Document is empty"            --noout mal/empty.xml
t "missing file"      4 "Can't open"                   --noout nonexistent.xml
t "no args"           1 "usage"
t "unknown option"    1 "Unknown option"               --bogus a.xml
t "unsupported opt"   1 "not supported"                --valid a.xml
t "version"           0 "xmlward"                      version
w ns.xml '<a:b xmlns:c="x"/>'
t "ns error is soft"  0 "namespace error"              --noout ns.xml
t "ns strict"         4 "Namespace prefix a on b"      --noout --strict-namespace ns.xml
t "no-ns"             0 ""                             --noout --no-ns ns.xml
# ---- output
w f.xml '<?xml version="1.0"?>\n<a>\n  <b>x</b>\n  <c>\n   <d/>\n  </c>\n  <e> </e><f>t<g/></f>\n</a>\n'
t "format"            0 "    <d/>"                     --format f.xml
t "default output"    0 '<e> </e><f>t<g/></f>'        f.xml
t "c14n"              0 '<b id="1">x</b>'              --c14n a.xml
t "c14n empty tags"   0 '<d></d>'                      --c14n f.xml
w ns2.xml '<r xmlns="u" xmlns:p="v"><p:a p:x="1" y="2"/></r>'
t "exc-c14n"          0 '<r xmlns="u"><p:a xmlns:p="v" y="2" p:x="1"></p:a></r>' --exc-c14n ns2.xml
t "json"              0 '"@id": "1"'                   --json a.xml
t "json-ordered"      0 '"children"'                   --json-ordered a.xml
t "encode latin1"     0 'encoding="ISO-8859-1"'        --encode ISO-8859-1 a.xml
w u.xml '<a>caf\xc3\xa9 \xf0\x9f\x98\x80</a>'
t "ascii refs"        0 '&#xE9; &#x1F600;'             u.xml
t "utf-8 passthrough" 0 'caf'                          --encode UTF-8 u.xml
t "unsupported enc"   4 "unsupported encoding"         --encode KLINGON u.xml
printf '\xff\xfe<\x00a\x00>\x00h\x00i\x00<\x00/\x00a\x00>\x00' > u16.xml
t "utf-16 input"      0 '<a>hi</a>'                    u16.xml
printf '<?xml version="1.0" encoding="ISO-8859-1"?><a>caf\xe9</a>' > l1.xml
t "latin-1 input"     0 'caf'                          --encode UTF-8 l1.xml
w cr.xml '<a x="1\r\n2">l1\r\nl2\rl3</a>'
t "newline normalisation" 0 '<a x="1 2">l1' cr.xml
w cd.xml '<a><![CDATA[<x> & ]]></a>'
t "cdata kept"        0 '<![CDATA[<x> & ]]>'           cd.xml
t "nocdata"           0 '&lt;x&gt; &amp; '             --nocdata cd.xml
# ---- xpath
t "xpath nodes"       0 '<b id="2">y &amp; z</b>'     --xpath '//b[@id=2]' a.xml
t "xpath count"       0 '2'                            --xpath 'count(//b)' a.xml
t "xpath string"      0 'xy & z'                       --xpath 'string(/a)' a.xml
t "xpath attr"        0 'id="1"'                       --xpath '//b[1]/@id' a.xml
t "xpath boolean"     0 'true'                         --xpath 'boolean(//b)' a.xml
t "xpath fn"          0 'Y &'                          --xpath 'translate(substring-before(//b[2],"z"),"xy","XY")' a.xml
t "xpath axes"        0 '<b id="1">x</b>'              --xpath '//b[2]/preceding-sibling::b' a.xml
t "xpath empty"       11 "XPath set is empty"          --xpath '//zzz' a.xml
t "xpath syntax"      10 "XPath error"                 --xpath '//[' a.xml
w x.xml '<r xmlns:p="u"><p:q>k</p:q></r>'
t "xpath ns auto2"    0 'k'                            --xpath 'string(//p:q)' x.xml
t "xpath ns flag"     0 'k'                            --ns z=u --xpath 'string(//z:q)' x.xml
t "xpath position"    0 'x'                            --xpath 'string(//b[position()=1])' a.xml
t "xpath union"       0 '5'                            --xpath 'count(//b | //comment() | //@id)' a.xml
# ---- secure defaults
t "billion laughs"    4 "entity expansion limit"       --noout mal/billion_laughs.xml
t "quadratic blowup"  4 "entity expansion limit"       --noout mal/quadratic_blowup.xml
t "recursive entity"  4 "loop"                         --noout mal/recursive_entity.xml
t "deep nesting"      4 "Excessive depth"              --noout mal/deep_nesting.xml
t "deep nesting, raised limit" 4 "Premature end"   --noout --max-depth 2000000 mal/deep_nesting_unclosed.xml
t "many attributes"   4 "too many attributes"          --noout mal/many_attributes.xml
t "huge attribute"    4 "exceeds the size limit"    --noout mal/huge_attribute_value.xml
t "limit override"    0 ""                             --noout --max-expansion 100000000 mal/billion_laughs_small.xml
t "forbid dtd"        4 "DOCTYPE is not allowed"       --noout --forbid-dtd mal/xxe_file.xml
t "forbid entities"   4 "entity declarations"          --noout --forbid-entities mal/billion_laughs_small.xml
out=$("$P" mal/xxe_file.xml 2>&1); if printf '%s' "$out" | grep -q 'root:'; then bad "xxe must not read files"; else ok; fi
out=$("$P" --loaddtd --noout mal/xxe_file.xml 2>&1); [ $? = 0 ] && ok || bad "loaddtd refuses absolute paths without crashing" "$out"
t "invalid utf-8"     4 "not proper UTF-8"             --noout mal/invalid_utf8.xml
t "nul byte"          4 "invalid Char"                 --noout mal/nul_byte.xml
t "utf-16 bad"        4 ""                             --noout mal/utf16_lone_surrogate.xml
# ---- check
t "check clean"       0 "no threats found"             check mal/clean_rss.xml
t "check xxe"         3 "XXE attempt"                  check mal/xxe_file.xml
t "check xxe param"   3 "blind XXE"                    check mal/xxe_param_oob.xml
t "check bomb"        3 "billion-laughs"               check mal/billion_laughs.xml
t "check ext dtd"     3 "external DTD subset"          check mal/external_dtd.xml
t "check saml dup id" 3 "duplicate ID"                 check mal/saml_wrapping.xml
t "check saml sig"    3 "sig-wrapping"                 check mal/saml_signature_outside.xml
t "check saml comment" 3 "comment splits"              check mal/saml_comment_injection.xml
t "check svg"         3 "svg-script"                   check mal/svg_script.svg
t "check xinclude"    3 "XInclude"                     check mal/xinclude.xml
t "check json"        3 '"code":"xxe"'                 check --json mal/xxe_file.xml
t "check notwf"       4 "not well-formed"              check bad1.xml
# ---- stream
python3 - <<'PY'
with open('big.xml', 'w') as f:
    f.write('<?xml version="1.0"?><root>')
    for i in range(20000): f.write('<item id="%d"><name>n%d</name></item>' % (i, i))
    f.write('</root>')
PY
t "stream count"      0 '20000'                        stream big.xml --count item
t "stream stats"      0 'elements: 40001'              stream big.xml --stats
t "stream text"       0 'n19999'                       stream big.xml --text name
t "stream extract"    0 '<item id="3"><name>n3</name></item>' stream big.xml --extract item --limit 5
t "stream limit"      0 ''                             stream big.xml --extract item --limit 1
t "stream notwf"      4 "Premature end"                stream mal/deep_nesting_unclosed.xml --count a --max-depth 5000000
# ---- MCP
out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"xml_xpath","arguments":{"xml":"<a><b>1</b></a>","xpath":"count(//b)"}}}' | "$P" mcp)
for n in xml_check xml_c14n '1 result(s)'; do printf '%s' "$out" | grep -qF "$n" && ok || bad "mcp: $n" "$out"; done
# ---- differential against the reference xmllint when available
X=${XMLLINT:-$(command -v xmllint || true)}
if [ -n "$X" ] && [ -x "$X" ]; then
  for f in a.xml f.xml u.xml cr.xml cd.xml; do
    for opt in "" "--format" "--noblanks"; do
      if cmp -s <("$X" $opt $f 2>&1) <("$P" $opt $f 2>&1); then ok; else bad "differs from xmllint: $opt $f"; fi
    done
  done
else echo "(xmllint not found: skipping the differential tests)"; fi
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]

#!/bin/sh
# Download the W3C XML Conformance Test Suite (xmlts20130923) into .conformance/ and verify its sha256.
set -eu
dest=${1:-.conformance}
url=https://www.w3.org/XML/Test/xmlts20130923.tar.gz
sum=9b61db9f5dbffa545f4b8d78422167083a8568c59bd1129f94138f936cf6fc1f
mkdir -p "$dest"
curl -fsSL "$url" -o "$dest/xmlts.tar.gz"
echo "$sum  $dest/xmlts.tar.gz" | sha256sum -c -
tar xzf "$dest/xmlts.tar.gz" -C "$dest"
echo "suite in $dest/xmlconf"

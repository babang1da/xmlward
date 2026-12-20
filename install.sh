#!/bin/sh
# xmlward installer: puts one static binary on your PATH, and (optionally) the Claude Code skill and MCP entry.
#   curl -fsSL https://raw.githubusercontent.com/babang1da/xmlward/main/install.sh | sh
# Options (env): XW_REPO=babang1da/xmlward  XW_VERSION=latest  XW_BIN_DIR=$HOME/.local/bin  XW_NO_SKILL=1  XW_MCP=1
# Linux x86-64 only (Rattle targets x86-64 Linux; macOS/Windows: use Docker or WSL).
set -eu
REPO=${XW_REPO:-babang1da/xmlward}
VER=${XW_VERSION:-latest}
BIN_DIR=${XW_BIN_DIR:-$HOME/.local/bin}
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || { echo "xmlward: needs Linux x86-64 (use Docker or WSL elsewhere)" >&2; exit 1; }
if [ "$VER" = latest ]; then base="https://github.com/$REPO/releases/latest/download"; else base="https://github.com/$REPO/releases/download/$VER"; fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
echo "xmlward: downloading $base/xmlward-linux-x86_64"
curl -fsSL "$base/xmlward-linux-x86_64" -o "$tmp/xmlward"
curl -fsSL "$base/xmlward-linux-x86_64.sha256" -o "$tmp/xmlward.sha256"
want=$(cut -d' ' -f1 "$tmp/xmlward.sha256"); got=$(sha256sum "$tmp/xmlward" | cut -d' ' -f1)
[ "$want" = "$got" ] || { echo "xmlward: checksum mismatch, not installing" >&2; exit 1; }
mkdir -p "$BIN_DIR"; install -m 0755 "$tmp/xmlward" "$BIN_DIR/xmlward"
echo "xmlward: installed $BIN_DIR/xmlward ($("$BIN_DIR/xmlward" version))"
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) echo "xmlward: add $BIN_DIR to your PATH";; esac
if [ -z "${XW_NO_SKILL:-}" ] && [ -d "$HOME/.claude" ]; then
  mkdir -p "$HOME/.claude/skills/xmlward"
  curl -fsSL "https://raw.githubusercontent.com/$REPO/main/SKILL.md" -o "$HOME/.claude/skills/xmlward/SKILL.md" && echo "xmlward: installed Claude Code skill (~/.claude/skills/xmlward)"
fi
if [ -n "${XW_MCP:-}" ] && command -v claude >/dev/null 2>&1; then
  claude mcp add xmlward -- "$BIN_DIR/xmlward" mcp && echo "xmlward: registered MCP server 'xmlward'"
fi
echo "xmlward: try   xmlward check suspicious.xml"

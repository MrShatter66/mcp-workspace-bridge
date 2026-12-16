#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR"

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js (>= 20) is required. Install from https://nodejs.org or via Homebrew (brew install node)." >&2
  exit 1
fi

NODE_MAJOR="$(node -p "process.versions.node.split('.')[0]")"
if [ "$NODE_MAJOR" -lt 20 ]; then
  echo "Error: Node.js >= 20 is required (found $(node -v))." >&2
  exit 1
fi

# Prefer pre-bundled zero-dependency runtime when present
if [ -f "bin/mcp-workspace-bridge.mjs" ]; then
  exec node bin/mcp-workspace-bridge.mjs serve "$@"
elif [ -f "releases/mcp-workspace-bridge.mjs" ]; then
  exec node releases/mcp-workspace-bridge.mjs serve "$@"
elif [ -f "mcp-workspace-bridge.mjs" ]; then
  exec node mcp-workspace-bridge.mjs serve "$@"
fi

if [ ! -d "node_modules" ]; then
  echo "Installing dependencies..."
  npm install
fi

if [ ! -f "dist/cli.js" ]; then
  echo "Building TypeScript sources..."
  npm run build
fi

exec node dist/cli.js serve "$@"

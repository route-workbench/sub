#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
font="app/assets/FieldnoteSans.ttf"
full_font=$(mktemp)
trap 'rm -f -- "$full_font"' EXIT
url='https://raw.githubusercontent.com/google/fonts/2894aab31764f10f29c421bdfd2340d3b382d384/ofl/notosanssc/NotoSansSC%5Bwght%5D.ttf'
sha='a3041811a78c361b1de50f953c805e0244951c21c5bd412f7232ef0d899af0da'
curl --fail --silent --show-error --location --retry 2 --max-time 90 "$url" --output "$full_font"
printf '%s  %s\n' "$sha" "$full_font" | sha256sum --check
# Keep the UI's Chinese text and commonly used Latin characters. Flutter
# supplies its normal font fallback for other characters in imported file names.
node --input-type=module <<'EOF' | "${FONT_SUBSET_BIN:-font-subset}" "$font" "$full_font"
import { readFileSync } from 'node:fs';
const characters = readFileSync('app/lib/main.dart', 'utf8');
const points = new Set([...characters].map(character => character.codePointAt(0)).filter(point => point >= 32));
for (let point = 32; point <= 0x024f; point++) points.add(point);
console.log([...points].map(point => 'optional:' + point).join(' '));
EOF

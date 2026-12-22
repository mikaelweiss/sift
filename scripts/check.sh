#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

base="$(git merge-base HEAD origin/main)"
changed="$({ git diff --name-only "$base"; git ls-files --others --exclude-standard; } | sort -u)"
touches() { grep -Eq "$1" <<< "$changed"; }

if touches '^server/'; then
  echo "== server"
  unformatted="$(gofmt -l server)"
  if [ -n "$unformatted" ]; then
    echo "Run gofmt -w on:"
    echo "$unformatted"
    exit 1
  fi
  (cd server && go vet ./... && go test ./...)
fi

if touches '\.swift$|^\.swiftformat$'; then
  echo "== Swift formatting"
  swiftformat --lint --quiet macos || { echo "Run: swiftformat macos"; exit 1; }
fi

if touches '^macos/'; then
  echo "== Mac app"
  make project
  xcodebuild build -quiet -project macos/Sift.xcodeproj -scheme Sift \
    -destination 'generic/platform=macOS' -derivedDataPath macos/build/CheckData ONLY_ACTIVE_ARCH=YES CODE_SIGNING_ALLOWED=NO
fi

echo "All good."

#!/bin/zsh
# Releases AzaKit for apps to fetch with SwiftPM, from github.com/plarza/protocol:
#
#   scripts/release-swift.sh 0.1.0
#
# Builds it (scripts/build-swift.sh), points Package.swift at this version's XCFramework by URL
# and checksum, commits that with the generated bindings, tags the commit, pushes it to every
# remote and attaches the XCFramework to a GitHub release of the tag.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=${1:?usage: scripts/release-swift.sh <version>}
ZIP=AzaKitFFI.xcframework.zip

./scripts/build-swift.sh
# The bindings must compile as Swift: a Rust name can clash with one UniFFI's Swift already uses.
swift build
# Kept in swift/Generated, so a release whose push fails can be finished by hand.
WORK=swift/Generated
rm -f $WORK/$ZIP
ditto -c -k --sequesterRsrc --keepParent swift/Generated/AzaKitFFI.xcframework $WORK/$ZIP
CHECKSUM=$(swift package compute-checksum $WORK/$ZIP)

sed -i '' -E \
  -e "s#releases/download/[^/]+/$ZIP#releases/download/$VERSION/$ZIP#" \
  -e "s#checksum: \"[0-9a-f]{64}\"#checksum: \"$CHECKSUM\"#" \
  Package.swift
git add Package.swift swift/Sources/AzaKit/AzaKit.swift
git commit -q -m "chore(swift): release AzaKit $VERSION"
git tag $VERSION
# To main whichever branch or worktree this runs in: a release is of main.
for remote in $(git remote); do git push -q $remote HEAD:main $VERSION; done
gh release create $VERSION $WORK/$ZIP --repo plarza/protocol --title "AzaKit $VERSION" --notes "AzaKit $VERSION for iOS and macOS."
echo "Released AzaKit $VERSION"

.PHONY: setup dev dev-macos dev-server project check test release

DERIVED := $(CURDIR)/macos/build/DerivedData

setup:
	@command -v go >/dev/null || { echo "Install Go first."; exit 1; }
	@command -v xcodegen >/dev/null || { echo "Install xcodegen first."; exit 1; }
	@command -v swiftformat >/dev/null || { echo "Install swiftformat first."; exit 1; }
	git config core.hooksPath .githooks
	cd server && go mod download
	$(MAKE) project

project:
	mkdir -p macos/Sift/Resources/Binaries
	xcodegen generate --spec macos/project.yml --quiet
	@sed -i '' -E 's/TEMP_[0-9A-F-]{36}/TEMP_0948C2D1-545C-4DDA-BD8D-755A8F5E3312/' macos/Sift.xcodeproj/project.pbxproj

dev: dev-macos

dev-macos: project
	./scripts/build-server.sh
	xcodebuild build -quiet -project macos/Sift.xcodeproj -scheme Sift -configuration Debug -destination 'platform=macOS' -derivedDataPath $(DERIVED)
	$(DERIVED)/Build/Products/Debug/Sift.app/Contents/MacOS/Sift

dev-server:
	mkdir -p macos/build/dev-data
	cd server && go run ./cmd/sift serve -data-dir $(CURDIR)/macos/build/dev-data -port 8444

check:
	./scripts/check.sh

test:
	cd server && go test -race ./...

release:
	@test -n "$(VERSION)" || { echo "Say which version: make $@ VERSION=1.2.3"; exit 1; }
	./scripts/release.sh $(VERSION)

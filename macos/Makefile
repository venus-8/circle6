.DEFAULT_GOAL := help

# Run as `make -C macos <target>`.
# CIRCLE6_TEAM: Apple team id for automatic signing, passed to xcodebuild as DEVELOPMENT_TEAM; unset = no team.
TEAM_ARG := $(if $(CIRCLE6_TEAM),DEVELOPMENT_TEAM=$(CIRCLE6_TEAM),)
DERIVED_DIR ?= $(CURDIR)/build/DerivedData
SPM_SCRATCH ?= $(CURDIR)/build/swiftpm
RELEASE_APP := $(DERIVED_DIR)/Build/Products/Release/Circle6.app

.PHONY: help generate build test local

help:
	@echo "generate  regenerate Circle6.xcodeproj from project.yml (xcodegen generate)"
	@echo "build     regenerate if stale, then compile-only xcodebuild for platform=macOS (DerivedData in macos/build)"
	@echo "test      swift test in Circle6Kit: headless, no app launched"
	@echo "local     Release build, quit the running app, install into /Applications, open (owner only)"

generate:
	xcodegen generate

build:
	@if [ ! -d Circle6.xcodeproj ] || scripts/project-generation.sh stale; then xcodegen generate; fi
	xcodebuild -project Circle6.xcodeproj -scheme Circle6 -configuration Debug \
	  -destination 'platform=macOS' -derivedDataPath $(DERIVED_DIR) -jobs 4 -allowProvisioningUpdates $(TEAM_ARG) build

test:
	swift test --package-path Circle6Kit --scratch-path $(SPM_SCRATCH)

# local (#87, owner only): always regenerate (refreshes Version.xcconfig:
# version, build, sha), Release build, automatic signing like `build`, then scripts/install.ts quits the running
# app.circle6, replaces /Applications/Circle6.app and opens it. Agents never run it.
local: generate
	xcodebuild -project Circle6.xcodeproj -scheme Circle6 -configuration Release \
	  -destination 'platform=macOS' -derivedDataPath $(DERIVED_DIR) -jobs 4 -allowProvisioningUpdates $(TEAM_ARG) build
	bun scripts/install.ts "$(RELEASE_APP)"

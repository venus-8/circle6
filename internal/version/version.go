// Package version holds release identity injected at link time (default dev).
package version

import "runtime"

// Version is `git describe --tags --always --dirty` at build time: the tag on a tagged commit,
// <tag>-<n>-g<sha> past it, -dirty on a modified tree, the bare sha with no tag; dev outside a make build.
var Version = "dev"

// Build identifies the running binary for debug (tag_or_branch + short sha, or dev).
var Build = "dev"

// Commit is the short git sha the binary was built from (unknown outside a make build).
var Commit = "unknown"

// Ref is the git tag or branch name the binary was built from (unknown outside a make build).
var Ref = "unknown"

// BuiltAt is the build time, RFC3339 UTC (unknown outside a make build).
var BuiltAt = "unknown"

// GoVersion is the toolchain that compiled the binary. It comes from the runtime, not a
// build argument, so it cannot disagree with the compiler that really produced the binary.
func GoVersion() string { return runtime.Version() }

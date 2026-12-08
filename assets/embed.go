// Package assets carries the bundled Android sysroot (AOSP API 23 bionic,
// zoneinfo and the synthetic /proc and property files) inside the binary, so a
// program built on gonidbg runs without an assets/ directory next to it.
//
// The emulator prefers an assets/ directory on disk when it finds one and only
// falls back to this copy, which it unpacks once into the user cache directory.
package assets

import "embed"

// FS holds the tree rooted at "android". The all: prefix keeps the files whose
// names begin with an underscore (dev/__properties__), which a plain pattern
// would leave out.
//
//go:embed all:android
var FS embed.FS

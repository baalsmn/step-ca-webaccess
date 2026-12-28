// Package version holds the version of the web UI.
//
// The number lives in the VERSION file, so that an image built from a source
// checkout knows it too. Changing that file on main publishes a release.
package version

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var number string

// revision is the git commit of a published build, set with -ldflags -X. It
// is empty when someone builds the image from their own checkout.
var revision string

// Number returns the semantic version, e.g. "0.1.0".
func Number() string { return strings.TrimSpace(number) }

// String returns the version with the build's origin, e.g. "0.1.0 (1a2b3c4)",
// or "0.1.0 (source build)" when the exact commit is unknown.
func String() string {
	if revision == "" {
		return Number() + " (source build)"
	}
	return Number() + " (" + revision[:min(7, len(revision))] + ")"
}

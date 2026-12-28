package version

import (
	"os"
	"regexp"
	"testing"
)

// The release workflow relies on both of these.
func TestVersionIsSemverAndInChangelog(t *testing.T) {
	if !regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`).MatchString(Number()) {
		t.Fatalf("VERSION %q is not MAJOR.MINOR.PATCH", Number())
	}
	b, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^## ` + regexp.QuoteMeta(Number()) + ` - \d{4}-\d{2}-\d{2}$`).Match(b) {
		t.Fatalf("CHANGELOG.md has no dated section for %s", Number())
	}
}

func TestString(t *testing.T) {
	defer func(r string) { revision = r }(revision)
	revision = ""
	if got, want := String(), Number()+" (source build)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	revision = "1a2b3c4d5e6f"
	if got, want := String(), Number()+" (1a2b3c4)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

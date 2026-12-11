package greeting

import "testing"

func TestFor(t *testing.T) {
	if got, want := For("World"), "Hello, World!"; got != want {
		t.Errorf("For(%q) = %q, want %q", "World", got, want)
	}
}

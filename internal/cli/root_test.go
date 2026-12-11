package cli

import (
	"bytes"
	"testing"
)

func TestRootCmdPrintsGreeting(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{args: nil, want: "Hello, World!\n"},
		{args: []string{"--name", "Gopher"}, want: "Hello, Gopher!\n"},
	}
	for _, tt := range tests {
		cmd := NewRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(tt.args)

		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute(%v): %v", tt.args, err)
		}
		if got := out.String(); got != tt.want {
			t.Errorf("Execute(%v) printed %q, want %q", tt.args, got, tt.want)
		}
	}
}

func TestRootCmdRejectsPositionalArgs(t *testing.T) {
	cmd := NewRootCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"unexpected"})

	if err := cmd.Execute(); err == nil {
		t.Fatal("Execute succeeded with a positional argument, want error")
	}
}

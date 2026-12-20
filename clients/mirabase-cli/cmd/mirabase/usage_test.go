package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The sync and mount help say how <dir> maps to the Space and that main changes only on merge.
func TestWorkspaceUsageExplainsRootAndMerge(t *testing.T) {
	for name, usage := range map[string]string{"sync": syncUsage, "mount": mountUsage} {
		flat := strings.Join(strings.Fields(usage), " ")
		for _, want := range []string{
			"<dir> is the root (/) of the Space: <dir>/a/b.md is /a/b.md.",
			"Changes go to the branch; main changes only after mirabase branch merge.",
		} {
			if !strings.Contains(flat, want) {
				t.Errorf("%s usage lacks %q:\n%s", name, want, usage)
			}
		}
		for i, line := range strings.Split(usage, "\n") {
			if len(line) > 120 {
				t.Errorf("%s usage line %d is %d characters", name, i+1, len(line))
			}
		}
	}
}

// A command line that cannot be run as written exits with 2 in ls, mount, unmount, branch and git, as in cat;
// an environment error (no API key) still exits with 1. Every case fails before any request is sent.
func TestUsageErrorsExitWith2(t *testing.T) {
	t.Setenv("MIRABASE_SPACE", "")
	t.Setenv("MIRABASE_API_KEY", "test-key")
	t.Setenv("MIRABASE_API_URL", "")
	t.Setenv("MIRABASE_BRANCH", "")
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"ls two paths", func() error { return cmdLs(ctx, []string{"/a", "/b", "--space", "s"}) }},
		{"ls without space", func() error { return cmdLs(ctx, nil) }},
		{"mount without dir", func() error { return cmdMount(ctx, []string{"--space", "s"}) }},
		{"mount without space", func() error { return cmdMount(ctx, []string{"dir"}) }},
		{"unmount without dir", func() error { return cmdUnmount(nil) }},
		{"unmount two dirs", func() error { return cmdUnmount([]string{"a", "b"}) }},
		{"branch without subcommand", func() error { return cmdBranch(ctx, nil) }},
		{"branch unknown subcommand", func() error { return cmdBranch(ctx, []string{"bogus", "--space", "s"}) }},
		{"branch without space", func() error { return cmdBranch(ctx, []string{"list"}) }},
		{"branch get without branch", func() error { return cmdBranch(ctx, []string{"get", "--space", "s"}) }},
		{"branch rename without name", func() error { return cmdBranch(ctx, []string{"rename", "b", "--space", "s"}) }},
		{"branch extend without ttl-days", func() error { return cmdBranch(ctx, []string{"extend", "b", "--space", "s"}) }},
		{"branch merge without message", func() error { return cmdBranch(ctx, []string{"merge", "b", "--space", "s"}) }},
		{"git without subcommand", func() error { return cmdGit(ctx, nil) }},
		{"git without space", func() error { return cmdGit(ctx, []string{"restore", "c", "dir"}) }},
		{"git restore without dir", func() error { return cmdGit(ctx, []string{"restore", "c", "--space", "s"}) }},
		{"git worktree without ref", func() error { return cmdGit(ctx, []string{"worktree", "c", "dir", "--space", "s"}) }},
		{"git worktree without dir", func() error { return cmdGit(ctx, []string{"worktree", "c", "--ref", "r", "--space", "s"}) }},
		{"git unknown subcommand", func() error { return cmdGit(ctx, []string{"bogus", "--space", "s"}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			var usage usageError
			if !errors.As(err, &usage) {
				t.Fatalf("error is %v, not a usage error", err)
			}
			if code := exitCode(err, 0); code != 2 {
				t.Fatalf("exit code %d, want 2", code)
			}
		})
	}
	// Without an API key, a command line that cannot run is still a usage error: the key is read only after the
	// whole command line has been checked, and extra operands are refused instead of ignored.
	t.Setenv("MIRABASE_API_KEY", "")
	t.Setenv("MIRABASE_STATE_DIR", t.TempDir())
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"git unknown subcommand without key", func() error { return cmdGit(ctx, []string{"bogus", "--space", "s"}) }},
		{"git save extra operand", func() error { return cmdGit(ctx, []string{"save", "extra", "--space", "s"}) }},
		{"git restore without dir, no key", func() error { return cmdGit(ctx, []string{"restore", "c", "--space", "s"}) }},
		{"git restore extra operand", func() error { return cmdGit(ctx, []string{"restore", "c", "dir", "x", "--space", "s"}) }},
		{"git worktree without ref, no key", func() error {
			return cmdGit(ctx, []string{"worktree", "c", "dir", "--space", "s"})
		}},
		{"branch get without branch, no key", func() error { return cmdBranch(ctx, []string{"get", "--space", "s"}) }},
		{"branch merge without message, no key", func() error {
			return cmdBranch(ctx, []string{"merge", "b", "--space", "s"})
		}},
		{"branch merge unknown on-conflict", func() error {
			return cmdBranch(ctx, []string{"merge", "b", "--message", "m", "--on-conflict", "bogus", "--space", "s"})
		}},
		{"branch extend without ttl-days, no key", func() error {
			return cmdBranch(ctx, []string{"extend", "b", "--space", "s"})
		}},
		{"branch list extra operand", func() error { return cmdBranch(ctx, []string{"list", "extra", "--space", "s"}) }},
		{"branch abandon extra operand", func() error {
			return cmdBranch(ctx, []string{"abandon", "b", "extra", "--space", "s"})
		}},
		{"drain two dirs", func() error { _, err := cmdDrain(ctx, []string{"a", "b"}); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			var usage usageError
			if !errors.As(err, &usage) {
				t.Fatalf("error is %v, not a usage error", err)
			}
			if code := exitCode(err, 0); code != 2 {
				t.Fatalf("exit code %d, want 2", code)
			}
		})
	}
	err := cmdBranch(ctx, []string{"list", "--space", "s"})
	var usage usageError
	if err == nil || errors.As(err, &usage) {
		t.Fatalf("missing API key: %v", err)
	}
	if code := exitCode(err, 0); code != 1 {
		t.Fatalf("missing API key exits %d, want 1", code)
	}
}

// ls with two paths names the extra path instead of asking for a --space that was given.
func TestLsTwoPathsNamesTheExtraPath(t *testing.T) {
	t.Setenv("MIRABASE_SPACE", "")
	err := cmdLs(context.Background(), []string{"/a", "/b", "--space", "s"})
	if err == nil || !strings.Contains(err.Error(), `unexpected argument "/b"`) {
		t.Fatalf("error is %v, want one naming /b", err)
	}
	if strings.Contains(err.Error(), "is required") {
		t.Fatalf("error asks for --space although it was given: %v", err)
	}
}

// unmount --help prints the usage and succeeds instead of unmounting a directory named --help.
func TestUnmountHelp(t *testing.T) {
	for _, arg := range []string{"--help", "-h", "help"} {
		if err := cmdUnmount([]string{arg}); err != nil {
			t.Fatalf("unmount %s: %v", arg, err)
		}
	}
}

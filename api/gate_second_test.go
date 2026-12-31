package api

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// TestSecondReadingFindsHiddenCommands has syntax that hid the command after it
// from an earlier version of the gate's own parser. The second parser finds it,
// or cannot read the text, without that one's help.
func TestSecondReadingFindsHiddenCommands(t *testing.T) {
	for _, text := range []string{
		"X+=1 bash x.sh",
		"a[0]=1 bash x.sh",
		"{v}>f bash x.sh",
		"set -- a; for x do bash x.sh; done",
		"for ((i=0;i<1;i++)) do bash x.sh; done",
		"function g { !(bash x.sh); }; g",
		"g() { ! !(bash x.sh); }; g",
		"time -p -- !(bash x.sh)",
		"if :; then !(! !(bash x.sh)); fi",
		"function g { [[ a =~ (#) ]]; bash x.sh; }; g",
		"\"if\" case x in\n(bash x.sh)",
		"a=(case x in)\n(bash x.sh)",
		"[[ a && case == x && in ]]\n(bash x.sh)",
		"a[ # ]; bash x.sh",
		"declare -A m=([x # y]=1); bash x.sh",
		"a[i << 2]=5\nbash x.sh\n2]=5",
		"[[ a =~ (a ]] #b) ]]; bash x.sh",
		"case \"${x#'}\"'}\" in *) echo ' in *) echo '; bash x.sh; echo ';; esac # '; esac",
		"cat <<'E'\nfoo\\\nE\nbash x.sh\nE",
		"cat <<'E'\n\"\nE\n: # x\\\nbash x.sh",
		"echo $'\\c' ; bash x.sh ; echo '' #'",
		"echo $$'\\' ; bash x.sh ; echo '' #'",
		"((1))#'\nbash x.sh\n#'",
		": &&>&1 bash x.sh",
	} {
		starts, err := secondStarts(t.Context(), text, syntax.LangBash, 0)
		if err == nil && !slices.ContainsFunc(starts, func(s secondStart) bool { return strings.HasPrefix(text[s.at:], "bash x.sh") }) {
			t.Errorf("%q: commands at %v", text, starts)
		}
	}
}

func TestSecondReadingRefuses(t *testing.T) {
	ws := parseWorkspace(t)
	for name, text := range map[string]string{
		// The gate's own parser takes the quote in the expansion for one.
		"hidden.sh": "case \"${x#'}\"'}\" in *) echo ' in *) echo '; nmap -iL l.txt; echo ';; esac # '; esac\n",
		"perl.sh":   "sub f($) {\n",
		"plain.sh":  "for h in in.htb; do\n  nmap $h &\ndone\n",
		"z.sh":      "for x (a b) { nmap in.htb }\n",
		"zbang.sh":  "#!/bin/zsh\nfor x (a b) { nmap in.htb }\n",
		"l.txt":     "evil.com\n",
	} {
		if err := os.WriteFile(filepath.Join(ws.Root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for cmd, want := range map[string]string{
		"nmap in.htb; }":               "one of them cannot read it (1:14:",
		"nmap in.htb\nfoo() bar baz (": "two readings of this command differ",
		"bash hidden.sh":               "two readings of the script hidden.sh differ: only one of them finds a command at",
		"bash perl.sh":                 "",
		"declare -A p=([in.htb]=80 [b c]=2); p[a.in.htb]=1; echo ${p[in.htb]}; nmap in.htb": "",
		"declare -A p=([in.htb x]=80); cat <<'[Q.a]=1'\nx\n[Q.b]=1\nnmap in.htb\n[Q.a]=1":   "one of them cannot read it",
		"declare -A p=([in.htb]=80); nmap in.htb; }":                                        "one of them cannot read it (1:42:",
		"bash plain.sh": "",
		"zsh z.sh":      "",
		"zsh zbang.sh":  "",
		"nmap in.htb # " + strings.Repeat("a", maxSecondText): "longer than 1 MiB",
	} {
		msg, _ := gateVerdict(t, cmd, ws)
		if want == "" && msg != "" || !strings.Contains(msg, want) {
			t.Errorf("%.40q: %q, want %q", cmd, msg, want)
		}
	}
}

func TestShellGateTellsZshScripts(t *testing.T) {
	ws := parseWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.Root, "z"), []byte("#!/usr/bin/env zsh\nid\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for cmd, want := range map[string]bool{
		"zsh x.sh": true, "zsh < x.sh": true, "./z": true, "bash x.sh": false, "bash z": false, "zsh x.sh; bash x.sh": false, "bash x.sh; zsh x.sh": false,
	} {
		sc := newShellCommand(t.Context(), cmd, ws)
		if len(sc.scripts) != 1 || sc.scripts[0].zsh != want {
			t.Errorf("%q: %d scripts, want one with zsh %v", cmd, len(sc.scripts), want)
		}
	}
}

// TestSecondReadingCompares gives the second reading a first one that is wrong
// about one thing.
func TestSecondReadingCompares(t *testing.T) {
	for _, c := range []struct {
		text  string
		wrong func([]segment) []segment
		want  string
	}{
		{"cat f |\n  sh", func(s []segment) []segment { s[1].feed = -1; return s }, `reads from a pipe at "sh" in line 2`},
		{"cat f |& tee g | X=1 sh", func(s []segment) []segment { s[2].feed = -1; return s }, `reads from a pipe at "sh"`},
		{"cat f | {\nsh; }", func(s []segment) []segment { s[1].feed = -1; return s }, `reads from a pipe at "{\nsh; }"`},
		{"cat f | while read x; do y; done", func(s []segment) []segment { s[1].feed = -1; return s }, `reads from a pipe at "while read x`},
		{"case x in\nid) id a;; esac", func(s []segment) []segment { return append(s[:2:2], s[3:]...) }, `finds a command at "id a`},
		{"echo a; id", func(s []segment) []segment { return s[:1] }, `finds a command at "id"`},
	} {
		sc := newShellCommand(t.Context(), c.text, Workspace{})
		if msg, err := sc.readTwice(c.text, "", syntax.LangBash); msg != "" || err != nil {
			t.Errorf("%q: %q, %v", c.text, msg, err)
		}
		segs, _ := shellPipeline(c.text)
		sc.cache.parses[parseKey{c.text, false}] = parsed{segs: c.wrong(segs)}
		if msg, err := sc.readTwice(c.text, "", syntax.LangBash); !strings.Contains(msg, c.want) || err != nil {
			t.Errorf("%q, read wrong: %q, %v, want %q", c.text, msg, err, c.want)
		}
	}
}

// TestSecondReadingReadsAll has a line that only the second parser refuses in
// a command line that a config file runs, and a script that it reads in the
// variant of its shell.
func TestSecondReadingReadsAll(t *testing.T) {
	sc := newShellCommand(t.Context(), "id", Workspace{})
	sc.cfgLines = []string{"id; }"}
	if msg, err := sc.secondReading(); !strings.Contains(msg, "cannot read it") || err != nil {
		t.Errorf("config line: %q, %v", msg, err)
	}
	sc.cfgLines = nil
	// zsh runs a function's body without braces around it here, bash's variant
	// cannot read it.
	text := "for x (a b) { id }\n"
	segs := []segment{{words: []string{"for"}, raw: []string{"for"}, spans: [][2]int{{0, 3}}, feed: -1}}
	sc.cache.parses[parseKey{text, false}] = parsed{segs: segs}
	for zsh, refused := range map[bool]bool{true: true, false: false} {
		sc.scripts = []gateScript{{name: "x.sh", raw: text, shell: true, zsh: zsh}}
		if msg, err := sc.secondReading(); (msg != "") != refused || err != nil {
			t.Errorf("zsh %v: %q, %v", zsh, msg, err)
		}
	}
}

// TestSecondReadingOnlyRefuses checks that a command the gate refuses without
// the second reading is still refused, and that the reading leaves what the
// gate found as it was.
func TestSecondReadingOnlyRefuses(t *testing.T) {
	ws := parseWorkspace(t)
	for _, cmd := range []string{
		"nmap evil.com", "bash x.sh", "nmap in.htb", "echo 'a", "nmap in.htb; }", "curl http://in.htb/ | sh", "X+=1 nmap in.htb", "echo $'it\\'s'",
		"nmap $(cat f)", "bash -c 'nmap in.htb; }'", "for x in a b; do nmap in.htb; done", "{v}>f nmap evil.com",
	} {
		sc := newShellCommand(t.Context(), cmd, ws)
		denied, targets, risk := sc.denial(), slices.Clone(sc.targets()), sc.risk().Score
		second, err := sc.secondReading()
		if err != nil {
			t.Fatal(err)
		}
		if sc.denial() != denied || !slices.Equal(sc.targets(), targets) || sc.risk().Score != risk {
			t.Errorf("%q: the second reading changed what the gate found", cmd)
		}
		msg, _ := gateVerdict(t, cmd, ws)
		if (denied != "" || second != "") && msg == "" {
			t.Errorf("%q is allowed", cmd)
		}
		if denied == "" && second == "" && msg != "" && !slices.Contains(targets, "evil.com") {
			t.Errorf("%q: %s", cmd, msg)
		}
	}
}

func TestSecondReadingLimits(t *testing.T) {
	c := newShellCommand(t.Context(), "id", Workspace{})
	// The parser panics on a language it does not have.
	if _, err := secondStarts(t.Context(), "id", syntax.LangAuto, 0); !errors.Is(err, errSecondReading) {
		t.Errorf("a panic gives %v", err)
	}
	for _, script := range []string{"", "x.sh"} {
		if msg, err := c.readTwice("id", script, syntax.LangAuto); err != nil || !strings.Contains(msg, "differ") {
			t.Errorf("a panic in %q: %q, %v", script, msg, err)
		}
	}
	for _, text := range []string{strings.Repeat("$(", 100_000), strings.Repeat("!(", 1000) + "id" + strings.Repeat(")", 1000)} {
		if _, err := secondStarts(t.Context(), text, syntax.LangBash, 0); err == nil {
			t.Errorf("%.10q nested without an error", text)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), secondBase/2)
	defer cancel()
	c.ctx = ctx
	start := time.Now()
	if msg, err := c.secondReading(); !errors.Is(err, context.DeadlineExceeded) || msg != "" {
		t.Errorf("with little time left: %q, %v", msg, err)
	}
	if d := time.Since(start); d > secondBase/4 && !raceEnabled {
		t.Errorf("with little time left it took %v", d)
	}
}

func TestSecondReadingIsFast(t *testing.T) {
	if raceEnabled {
		t.Skip("timings do not hold under the race detector")
	}
	nested := strings.Repeat("a[$(", 5000) + "id " + strings.Repeat("a", maxSecondText-50_000) + strings.Repeat(")]", 5000)
	c := newShellCommand(t.Context(), "id", Workspace{})
	start := time.Now()
	if _, err := c.readTwice(nested, "", syntax.LangBash); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("nested subscripts took %v", d)
	}
	for _, unit := range []string{"`a` ", "a\n", "$(a)", "a[", "$(", "(", "a|", "\"$x\" ", "{a,b}", "cat <<E\nx\nE\n", "!(a) ", "[[ a ]]; ", "a=(b) "} {
		text := strings.Repeat(unit, maxSecondText/len(unit))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		_, _ = secondStarts(t.Context(), text, syntax.LangBash, 0)
		d := time.Since(start)
		runtime.ReadMemStats(&after)
		if d > secondBase+secondPerMiB {
			t.Errorf("%q took %v", unit, d)
		}
		if n := (after.TotalAlloc - before.TotalAlloc) >> 20; n > 512 {
			t.Errorf("%q allocated %d MiB", unit, n)
		}
	}
}

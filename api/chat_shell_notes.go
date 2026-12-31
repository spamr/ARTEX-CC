package api

import (
	"bytes"
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// databaseClients are the programs that run what they read on standard input
// as statements, each with the options that name a file of them.
var databaseClients = map[string][]string{
	"psql": {"-f", "--file"}, "mysql": nil, "mariadb": nil, "redis-cli": {"--eval"}, "valkey-cli": {"--eval"},
	"mongosh": {"-f", "--file"}, "mongo": nil, "sqlite3": {"-init"},
}

// statementOptions are the options that give each database client statements to
// run in place of those on standard input. sqlite3 has none: it runs its -cmd
// first and then reads standard input.
var statementOptions = map[string][]string{
	"psql": {"-c", "--command"}, "mysql": {"-e", "--execute"}, "mariadb": {"-e", "--execute"},
	"redis-cli": {"--eval"}, "valkey-cli": {"--eval"}, "mongosh": {"--eval"}, "mongo": {"--eval"},
}

// inputOptions make psql and the mongo shells read standard input after what
// statementOptions give them.
var inputOptions = []string{"-", "-f-", "--file=-", "--shell"}

// execValues are the options of docker exec and kubectl exec that take the
// next word as their value.
var execValues = []string{
	"-c", "-e", "-f", "-n", "-u", "-w", "--container", "--context", "--detach-keys", "--env", "--env-file", "--filename",
	"--kubeconfig", "--namespace", "--pod-running-timeout", "--user", "--workdir",
}

var (
	noteWord = regexp.MustCompile(`^[^$\x60]*\.(md|txt)$`)
	// includes matches a file a database client's own command reads.
	includes = regexp.MustCompile(`(?:\\ir?|\\\.|\bsource|\.read)\s+['"]?([^\s;'"]+\.(?:md|txt))\b`)
)

// fedNotes reads the .md and .txt files the command and the command lines
// nested in it feed to ssh, docker exec, kubectl exec or a database client,
// for their risk: what is written to such a file is not scored, since it is
// taken for a note. One it cannot read blocks the command as a script does.
func (c *shellCommand) fedNotes() []gateScript {
	var names, all []string
	statements := map[string]bool{}
	inputs := map[string]*lineInput{}
	for _, line := range c.lines {
		segs, _ := c.cache.parse(line, false)
		in := c.lineInput(inputs, line, segs)
		for i, seg := range segs {
			if c.ctx.Err() != nil {
				return nil
			}
			run := c.runsInput(inputs, seg.words, 0)
			if !run.runs {
				continue
			}
			fed := run.files
			for _, w := range in.names(i, run) {
				if noteWord.MatchString(w) {
					fed = append(fed, w)
				}
			}
			for _, w := range fed {
				statements[w] = statements[w] || run.database
				if !slices.Contains(names, w) {
					names = append(names, w)
				}
			}
			if len(names) > maxGateReads {
				c.tooManyReads = true
				return nil
			}
		}
	}
	// A note the command makes from another one holds what that one does.
	for k := 0; k < len(names)+len(all) && len(all) <= maxGateReads; k++ {
		name := slices.Concat(names, all)[k]
		if !c.writes(filepath.Base(name)) {
			continue
		}
		for _, w := range c.madeFrom(filepath.Base(name)) {
			if !slices.Contains(names, w) && !slices.Contains(all, w) {
				all = append(all, w)
			}
		}
	}
	var out []gateScript
	seen := map[string]bool{}
	for k, name := range slices.Concat(names, all) {
		if strings.ContainsAny(filepath.Dir(name), "*?[") {
			continue
		}
		for _, path := range c.scriptPaths(name) {
			if seen[path] || c.ctx.Err() != nil || !c.present(path) {
				continue
			}
			seen[path] = true
			data, err := c.readFile(path)
			switch {
			case errors.Is(err, errTooManyReads):
				return out
			case err != nil || bytes.IndexByte(data, 0) >= 0:
				if k < len(names) && c.unreadScript == "" {
					c.unreadScript, c.unreadPath, c.unreadNote = name, path, true
				}
				continue
			case !c.countScript(string(data)):
				return out
			}
			note := gateScript{name: name, text: scriptText(data, false), shell: !statements[name]}
			if note.shell {
				_, err := c.cache.parse(note.text, false)
				c.manySegments = c.manySegments || errors.Is(err, errManySegments)
			}
			out = append(out, note)
		}
	}
	return out
}

// madeFrom are the notes that the commands naming a file base, which may write
// it, or those that feed them read. A redirection of a group, loop or
// substitution counts for every command before it.
func (c *shellCommand) madeFrom(base string) []string {
	var out []string
	for _, line := range c.lines {
		segs, _ := c.cache.parse(line, false)
		seen, all := make([]bool, len(segs)), 0
		add := func(i int) {
			if !seen[i] {
				seen[i] = true
				out = append(out, slices.DeleteFunc(slices.Concat(readWords(segs[i]), redirectedFiles(segs[i])), func(w string) bool { return !noteWord.MatchString(w) })...)
			}
		}
		names := func(w string) bool { return filepath.Base(w) == base }
		for i, seg := range segs {
			if c.ctx.Err() != nil {
				return out
			}
			if !slices.ContainsFunc(seg.words, names) {
				continue
			}
			grouped := endsGroup(seg.words) && slices.ContainsFunc(outputs(seg.words), names)
			for k := i; !seen[k]; k = segs[k].feed {
				add(k)
				if segs[k].feed < 0 {
					grouped = grouped || segs[k].feed == pipeGroup
					break
				}
				grouped = grouped || endsGroup(segs[segs[k].feed].words)
			}
			for ; grouped && all < i; all++ {
				add(all)
			}
		}
	}
	return out
}

// inputRun is what a command runs of what it is given: runs is set when it
// runs the substitutions in its words, stdin when also what it reads on
// standard input, database when that is statements, and files are the files of
// statements its arguments name.
type inputRun struct {
	runs, stdin, database bool
	files                 []string
}

// runsInput is what a command in words runs of its input: ssh, docker exec or
// kubectl exec, unless the command they start only stores or prints it, or a
// database client.
func (c *shellCommand) runsInput(inputs map[string]*lineInput, words []string, depth int) (run inputRun) {
	cmds, _ := commands(words)
	for _, cm := range cmds {
		if line, ok := inlineCommand(cm.prog, cm.args); ok && depth < maxHostScanNesting {
			segs, _ := c.cache.parse(line, depth > 0)
			for i, seg := range segs {
				if c.ctx.Err() != nil {
					return run
				}
				if r := c.runsInput(inputs, seg.words, depth+1); r.runs {
					run.runs, run.database = true, run.database || r.database
					run.stdin = run.stdin || r.stdin && c.lineInput(inputs, line, segs).fromOutside(i)
				}
			}
			continue
		}
		for _, name := range commandNames(cm.prog) {
			switch name {
			case "ssh":
				tool := hostTools[name]
				ops := operandsAfter(cm.args, 1, tool.hostFlags, tool.valueFlags)
				if !c.onlyData(strings.Join(ops, " "), 0) {
					run.runs = true
					run.stdin = run.stdin || !hasFlag(cm.args[:len(cm.args)-len(ops)], "nf", tool.hostFlags, tool.valueFlags)
				}
			case "docker", "podman", "nerdctl", "docker-compose", "kubectl", "oc":
				args := execCommand(name, cm.args)
				if line, ok := joinCommand(args, true); ok && !c.onlyData(line, 0) {
					run.runs = true
					options := cm.args[:len(cm.args)-len(args)]
					run.stdin = run.stdin || name == "docker-compose" || slices.Contains(options, "compose") || hasFlag(options, "i", execValues) ||
						slices.ContainsFunc(options, func(a string) bool { return strings.HasPrefix(a, "--interactive") || strings.HasPrefix(a, "--stdin") })
				}
			default:
				options, ok := databaseClients[name]
				if !ok {
					continue
				}
				tool := hostTools[name]
				given := slices.ContainsFunc(cm.args, func(a string) bool {
					flag, _, _ := strings.Cut(a, "=")
					if tool.bundled && len(a) > 1 && a[0] == '-' && a[1] != '-' {
						flag, _, _ = shortFlag(a, tool.optionalFlags, tool.hostFlags, tool.valueFlags)
					}
					return slices.Contains(statementOptions[name], flag)
				}) && !slices.ContainsFunc(cm.args, func(a string) bool { return slices.Contains(inputOptions, a) })
				run.runs, run.stdin, run.database = true, run.stdin || !given, true
				run.files = append(run.files, statementFiles(name, cm.args, options)...)
			}
		}
	}
	return run
}

// hasFlag reports whether args hold one of the short options in flags, also in
// a bundle, before the letter of an option in values, which takes the rest.
func hasFlag(args []string, flags string, values ...[]string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			return false
		}
		if f, _, _ := shortFlag(a, values...); f != a {
			a = a[:strings.IndexByte(a, f[1])]
		}
		return strings.ContainsAny(a, flags)
	})
}

// execCommand is the command that the exec subcommand in args, those of name,
// docker, kubectl or the like, runs in a container, or none.
func execCommand(name string, args []string) []string {
	k := slices.Index(args, "exec")
	if k < 0 {
		return nil
	}
	args = args[k+1:]
	if end := slices.Index(args, "--"); end >= 0 && (name == "kubectl" || name == "oc") {
		return args[end+1:]
	}
	return operandsAfter(args, 1, execValues)
}

// operandsAfter is args past their first n operands, skipping options, with
// the values of those in values, before each.
func operandsAfter(args []string, n int, values ...[]string) []string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || len(a) < 2 || a[0] != '-' {
			if a != "--" {
				n--
			}
			if n == 0 {
				return args[i+1:]
			}
			continue
		}
		flag, _, joined := strings.Cut(a, "=")
		if !strings.HasPrefix(a, "--") {
			flag, _, joined = shortFlag(a, values...)
		}
		if !joined && slices.ContainsFunc(values, func(v []string) bool { return slices.Contains(v, flag) }) {
			i++
		}
	}
	return nil
}

// statementFiles are the .md and .txt files args, those of a database client,
// have it run: the values of options, a script mongosh is given, and those a
// statement in args includes.
func statementFiles(name string, args, options []string) []string {
	var out []string
	add := func(f string) {
		if noteWord.MatchString(f) {
			out = append(out, f)
		}
	}
	tool := hostTools[name]
	for i, a := range args {
		for _, m := range includes.FindAllStringSubmatch(a, -1) {
			add(m[1])
		}
		flag, val, joined := strings.Cut(a, "=")
		if tool.bundled && len(a) > 1 && a[0] == '-' && a[1] != '-' {
			flag, val, joined = shortFlag(a, tool.optionalFlags, tool.hostFlags, tool.valueFlags)
		}
		switch {
		case joined && slices.Contains(options, flag):
			add(val)
		case !joined && slices.Contains(options, flag) && i+1 < len(args):
			add(args[i+1])
		case strings.HasPrefix(name, "mongo"):
			add(a)
		}
	}
	return out
}

// onlyData reports whether the command line only stores or prints what it
// reads, as cat > f does. An empty one is a login shell.
func (c *shellCommand) onlyData(line string, depth int) bool {
	segs, err := c.cache.parse(line, false)
	if err != nil || len(segs) == 0 || depth == maxHostScanNesting || functionDef.MatchString(line) {
		return false
	}
	return !slices.ContainsFunc(segs, func(seg segment) bool {
		prog, args := simpleCommand(seg.words)
		if inner, ok := inlineCommand(prog, args); ok {
			return !c.onlyData(inner, depth+1)
		}
		return dataCommand(seg) == nil && !slices.Contains(quietPrograms, prog)
	})
}

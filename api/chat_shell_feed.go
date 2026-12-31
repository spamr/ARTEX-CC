package api

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
)

// fedPlace stands in a command for a word xargs puts there.
const fedPlace = "\x01"

// maxFedText bounds the text of the words xargs reads in one command and
// of what those make in it, maxFedWord a word that stands for a
// host, and maxFedHost the one taken for the command as it is written.
const (
	maxFedText = 2 << 20
	maxFedWord = 4096
	maxFedHost = 253
)

var (
	fedPort = regexp.MustCompile(`^[0-9]{1,5}(?:-[0-9]{1,5})?$`)
	// fedOperand matches a word no program takes for an option, fedHost a
	// plain host, address, host:port, user@host or file, with a path after it,
	// fedURL a URL whose host is one, fedPlain a word of either or a setting,
	// and fedFixed a host or directory without a place.
	fedOperand = regexp.MustCompile(`^(?:[^-]|$)`)
	fedHost    = regexp.MustCompile(`^(?:[\w.:/@\[\]\x{80}-\x{10ffff}][\w.:@\[\]\x{80}-\x{10ffff}-]*(?:/[^\s'"\\\x60{}]*)?)?$`)
	fedURL     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[\w.:@\[\]\x{80}-\x{10ffff}-]+(?:[/?#][^\s'"\\\x60{}]*)?$`)
	fedPlain   = regexp.MustCompile(`^(?:[\w.:/@%+=~\[\]\x{80}-\x{10ffff}][\w.:/@%+=~\[\]\x{80}-\x{10ffff}-]*)?$`)
	fedFixed   = regexp.MustCompile(`^(?:[A-Za-z0-9-]+:)?(?:[\w.~-]+@)?[\w.~-]+(?::[0-9]+)?$`)
	// fedRemote matches a word of a remote command as far as it may be a host.
	fedRemote = regexp.MustCompile(`[\w.:/@%+=~\[\]-]*` + fedPlace + `[\w.:/@%+=~\[\]\x01-]*`)
	fedScript = regexp.MustCompile(`^\.\.?/|\.(?:sh|bash|py|pl|rb|js|php)$`)
)

// xargsOptions are the options of xargs that are read: '-' for one without a
// value, 'v' for one whose value does not matter here, and otherwise the
// short option it is; '=' is --replace or -i, whose value is joined.
var xargsOptions = map[string]byte{
	"-0": '0', "-a": 'a', "-d": 'd', "-I": 'I', "-i": '=', "-L": 'L', "-n": 'n', "-P": 'v', "-r": '-', "-t": '-',
	"--arg-file": 'a', "--delimiter": 'd', "--max-args": 'n', "--max-procs": 'v', "--no-run-if-empty": '-',
	"--null": '0', "--replace": '=', "--verbose": '-',
}

// fedData are the options whose value names no host the tool connects to,
// so what xargs puts there need not be read.
var fedData = func() map[string][]string {
	data := map[string][]string{}
	for tools, options := range map[string]string{
		"curl": `-A -b -c -d -D -e -F -H -m -o -r -T -u -w -X --connect-timeout --cookie --cookie-jar --data --data-ascii
			--data-binary --data-raw --data-urlencode --dump-header --form --form-string --header --json --limit-rate --max-time
			--output --output-dir --range --referer --request --retry --upload-file --url-query --user --user-agent --write-out`,
		"wget": `-a -o -O -P -U --body-data --directory-prefix --header --http-password --http-user --output-document
			--output-file --password --post-data --referer --user --user-agent`,
		"nmap": `-g -oA -oG -oN -oS -oX -p -T --host-timeout --max-rate --max-retries --min-rate --source-port
			--top-ports`,
		"ffuf":                 "-b -d -e -fc -fs -H -mc -o -t -w -X",
		"nuclei":               "-c -H -id -o -rl -s -severity -tags",
		"sqlmap":               "-D -p -T --cookie --data",
		"git":                  "-C",
		"ssh":                  "-i -l -p",
		"scp sftp":             "-i -l -P",
		"rsync":                "--exclude --password-file --port",
		"nc ncat netcat":       "-i -p -w",
		"ping":                 "-c -i -s -t -W -w",
		"dig host":             "-t",
		"whois":                "-p",
		"telnet":               "-l",
		"mysql mariadb":        "-D -p -P -u --database --password --port --user",
		"psql pg_dump":         "-p -U --port --username",
		"redis-cli valkey-cli": "-a -n -p --pass --user",
		"mongosh":              "-p -u --password --username",
	} {
		for _, t := range strings.Fields(tools) {
			data[t] = strings.Fields(options)
		}
	}
	return data
}()

// feed is how xargs gives a command words: the file they are in, or standard
// input for an empty one, which stdin reads, what separates them, empty for
// blanks, the text they replace, empty when they are added at the end, and
// many set when several may be added at once. words are what it reads, once
// known, unread is set when standard input comes from a program or a group,
// done holds the places checked, and plain the patterns words match.
type feed struct {
	file   string
	delim  string
	repl   string
	many   bool
	stdin  func() (texts []string, ok bool)
	words  []string
	known  bool
	unread bool
	done   map[[2]string]bool
	plain  map[*regexp.Regexp]bool
}

// xargs reads args, those of xargs, and returns the command it runs with a
// place for each word it adds, or what in them the gate does not read.
func (f *feed) xargs(args []string) (cmd []string, unread string) {
	f.many = true
	for len(args) > 0 {
		a := args[0]
		if redirectWord.MatchString(a) {
			args = args[min(2, len(args)):]
			continue
		}
		if len(a) < 2 || a[0] != '-' {
			break
		}
		args = args[1:]
		if a == "--" {
			break
		}
		flag, val, joined := strings.Cut(a, "=")
		if a[1] != '-' {
			flag, val, joined = a[:2], a[2:], len(a) > 2
		}
		kind := xargsOptions[flag]
		if alone := kind == '-' || kind == '0'; alone && joined && a[1] != '-' {
			args = append([]string{"-" + val}, args...)
		} else if kind == 0 || alone && joined || !alone && !joined && kind != '=' && len(args) == 0 {
			return nil, "the option " + shownName(a)
		} else if !alone && !joined && kind != '=' {
			val, args = args[0], args[1:]
		}
		ok := true
		switch kind {
		case '0':
			f.delim = "\x00"
		case 'a':
			ok = val != "" && f.file == ""
			f.file = val
		case 'd':
			f.delim, ok = "\n", val == `\n` || val == "\n"
		case 'I', '=':
			if kind == '=' && !joined {
				val = "{}"
			}
			f.repl, f.many, ok = unmarked(val), false, val != ""
		case 'L':
			ok = f.repl == "" && val == "1"
		case 'n':
			_, err := strconv.Atoi(val)
			f.many, ok = f.repl == "" && val != "1", err == nil && (f.repl == "" || val == "1")
		}
		if !ok {
			if val != "" {
				flag += " " + shownName(val)
			}
			return nil, "the option " + flag
		}
	}
	cmd = slices.Clone(withoutRedirects(args))
	if f.repl == "" && len(cmd) > 0 {
		return append(cmd, fedPlace), ""
	}
	f.delim = cmp.Or(f.delim, "\n")
	for k, w := range cmd {
		if u := unmarked(w); strings.Contains(u, f.repl) {
			cmd[k] = strings.ReplaceAll(u, f.repl, fedPlace)
		}
	}
	return cmd, ""
}

func hasPlace(words ...string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(w, fedPlace) })
}

// shown is text as a message quotes it: at most 60 bytes of it, with {} for
// its places.
func shown(text string) string {
	return strconv.Quote(clipped(shownMarks.Replace(clipped(text))))
}

// maxShownName is the longest name shownName leaves whole.
const maxShownName = 256

// stdinName stands for the name of a list or script on standard input.
const stdinName = "standard input"

// shownName is a file or host as a message names it: a plain word as it is,
// and any other text, which a file may have been made to hold, as shown has it.
func shownName(name string) string {
	if name == stdinName {
		return name
	}
	if name == "" || len(name) > maxShownName || strings.ContainsFunc(name, func(r rune) bool { return r == utf8.RuneError || unicode.IsSpace(r) || !unicode.IsGraphic(r) }) {
		return shown(name)
	}
	return name
}

// clipped is at most 60 bytes of text, whole characters only.
func clipped(text string) string {
	n := min(len(text), 60)
	for k := n; k > max(n-utf8.UTFMax, 0) && n < len(text); k-- {
		if utf8.RuneStart(text[k]) {
			return text[:k]
		}
	}
	return text[:n]
}

var shownMarks = strings.NewReplacer(fedPlace, "{}", quotedOperator, "", substMarker, "$(...)")

// notFed sets feedUnread, which blocks the command, to what the gate does not
// read of an xargs command.
func (s *hostScan) notFed(what string) {
	s.cannot(&s.feedUnread, what)
}

func (s *hostScan) notPlaced(words ...string) {
	s.notFed("the placeholder in " + shown(strings.Join(words, " ")))
}

// fedMatters reports whether words may hold a command that connects
// somewhere or runs a script, so that what it is given has to be read.
func fedMatters(words ...string) bool {
	if prog, _ := simpleCommand(words); strings.Contains(prog, "/") {
		return true
	}
	return slices.ContainsFunc(strings.Fields(strings.Join(words, " ")), func(w string) bool {
		w = strings.Trim(w, `'"`)
		_, tool := hostTools[filepath.Base(w)]
		_, config := configTools[filepath.Base(w)]
		return tool || config || strings.HasPrefix(w, "$") || fedScript.MatchString(w) || w != "." && interpreterName(w) != "" || isGlob(w) && len(commandNames(w)) > 0
	})
}

// feedAt finds the xargs words run, past any wrappers, or -1. A glob that
// may name another program is left to run.
func (s *hostScan) feedAt(words []string) int {
	return slices.IndexFunc(words, func(w string) bool {
		if len(commandNames(w)) != 1 || !hasName(w, "xargs") || s.ctx.Err() != nil {
			return false
		}
		prog, _ := simpleCommand(append(slices.Clone(words[:slices.Index(words, w)]), fedPlace))
		return prog == fedPlace
	})
}

// readFeed checks the words the xargs in segment i of segs gives the command
// it runs, and returns the words of the segment as that command is written,
// with the first of them in each place.
func (s *hostScan) readFeed(segs []segment, i int, piped bool) []string {
	words := segs[i].words
	x := s.feedAt(words)
	if x < 0 || s.feedUnread != "" {
		return words
	}
	f := &feed{done: map[[2]string]bool{}, plain: map[*regexp.Regexp]bool{}}
	f.stdin = func() ([]string, bool) {
		texts, files, unread := segmentInput(segs, i, piped)
		data, ok := s.fedFiles(files)
		if j := segs[i].feed; j >= 0 {
			unread = unread || slices.ContainsFunc(segs[j].words, func(w string) bool { return segs[j].flags[w]&wordGlobs != 0 })
		}
		f.unread = ok && unread
		return append(texts, data...), ok && !unread
	}
	cmd, unread := f.xargs(words[x+1:])
	if hasPlace(words...) {
		unread = "a control character"
	}
	switch {
	case unread != "":
		if fedMatters(words[x+1:]...) {
			s.notFed(unread)
		}
		return words
	case len(cmd) == 0:
		return nil
	}
	cmd = slices.Concat(words[:x], cmd)
	s.fedCommand(f, cmd)
	// The command as it is written, or x where the word is no plain one.
	first := "x"
	if len(f.words) > 0 && len(f.words[0]) <= maxFedHost && fedHost.MatchString(f.words[0]) {
		first = cmp.Or(f.words[0], "x")
	}
	flags := maps.Clone(s.wordFlags)
	for k, w := range cmd {
		if hasPlace(w) {
			cmd[k] = strings.ReplaceAll(w, fedPlace, first)
			flags[cmd[k]] = s.wordFlag(w)
		}
	}
	s.wordFlags = flags
	return cmd
}

// fedFiles is the text of files, or false when the gate cannot read one or
// the command may change it first.
func (s *hostScan) fedFiles(files []string) (texts []string, ok bool) {
	for k, f := range files {
		if s.literal {
			return nil, true
		}
		if f == "-" || strings.HasPrefix(f, "/dev/") || strings.HasPrefix(f, "/proc/") || strings.ContainsAny(f, "$`") || s.fedChanged(f) {
			return texts, false
		}
		for _, p := range s.paths(f, true) {
			data, ok := s.cachedRead(p)
			// Without a line end, the last word goes on in the next file.
			if !ok || k < len(files)-1 && len(data) > 0 && data[len(data)-1] != '\n' {
				return texts, false
			}
			texts = append(texts, string(data))
		}
	}
	return texts, true
}

// fedChanged is rewritten for a file that xargs reads, which the
// command may name again where it only reads it.
func (s *hostScan) fedChanged(f string) bool {
	if !s.rewritten(s.scopeVars(), f) && !s.rewritten(nil, f) {
		return false
	}
	name := filepath.Base(f)
	if changed, ok := s.fedChanges[name]; ok {
		return changed
	}
	changed := s.gate == nil || strings.IndexFunc(name, nameSplit) >= 0 || s.gate.writesWith(name, mayChange(name))
	if s.fedChanges == nil {
		s.fedChanges = map[string]bool{}
	}
	s.fedChanges[name] = changed
	return changed
}

// mayChange reports of a command whether it may write the file name for all
// the gate knows: it names it and is no program that only reads, among them
// readers.
func mayChange(name string, readers ...string) func(command) bool {
	return func(cm command) bool {
		if hasName(cm.prog, "cat", "echo", "grep", "head", "ls", "tail", "wc") || hasName(cm.prog, readers...) {
			return false
		}
		seen := map[string]bool{}
		for k, a := range cm.args {
			if !strings.Contains(a, name) || seen[a] {
				continue
			}
			if k == 0 || cm.args[k-1] != "-iL" {
				return true
			}
			seen[a] = true
		}
		return false
	}
}

// scriptChanged is fedChanged for a script the command runs: whether the
// command names it again and may write it, so that what the gate reads is not
// what runs.
func (c *shellCommand) scriptChanged(path string) bool {
	name := filepath.Base(path)
	if changed, ok := c.changed[name]; ok {
		return changed
	}
	if c.changed == nil {
		c.changed = map[string]bool{}
		c.names = nameCounts(strings.Join(slices.Concat(c.outer, []string{c.cmd}), "\n"))
	}
	writer := mayChange(name, "chmod", "test", "[", "[[", "file", "stat", "sha256sum", "md5sum", "diff", "less", "shellcheck", "ssh", "for", "case", ".", "source", "rm", "pkill", "which", "basename", "realpath")
	c.changed[name] = (strings.IndexFunc(name, nameSplit) >= 0 || c.names[name] > 1) && c.writesWith(name, func(cm command) bool {
		option := func(match string) bool {
			return slices.ContainsFunc(cm.args, regexp.MustCompile(match).MatchString)
		}
		// What reads its operands may still name the script elsewhere, as awk
		// does in a program that prints to it.
		operandsOnly := func() {
			cm.args = slices.DeleteFunc(slices.Clone(cm.args), func(a string) bool { return filepath.Base(a) == name })
		}
		switch _, inline := inlineCommand(cm.prog, cm.args); {
		case hasName(cm.prog, "find"):
			return option(`^-(exec|ok|delete|f)`) && writer(cm)
		case inline:
			return false
		case hasName(cm.prog, "sed") && !option(`^(-[a-zA-Z]*i|--in-place)`),
			hasName(cm.prog, "awk", "gawk", "mawk", "nawk") && !option(`^(-[a-zA-Z]*i|--i)|ARGV|FILENAME`):
			operandsOnly()
		case hasName(cm.prog, "scp") && len(cm.args) > 0:
			if _, remote := remoteHost(cm.args[len(cm.args)-1]); remote {
				return false
			}
		case hasName(cm.prog, "git") && !option(`^--ou`):
			k := 0
			for ; k < len(cm.args) && strings.HasPrefix(cm.args[k], "-"); k++ {
				if slices.Contains(gitGlobalValues, cm.args[k]) {
					k++
				}
			}
			if k < len(cm.args) && slices.Contains([]string{"add", "commit", "diff", "log", "show", "status", "blame"}, cm.args[k]) {
				cm.args = cm.args[:k]
			}
		case slices.ContainsFunc(commandNames(cm.prog), pythonName.MatchString) && len(cm.args) > 1 && cm.args[0] == "-m" && cm.args[1] == "py_compile":
			return false
		}
		if interpreterName(cm.prog) != "" {
			// It reads the scripts it runs, but may write what those are given.
			files, rest, _ := scriptOperands(cm.prog, cm.args)
			if len(files) > 0 && filepath.Base(files[len(files)-1]) == name {
				cm.args = rest
			}
		}
		return writer(cm)
	})
	return c.changed[name]
}

// countFed counts n bytes against maxFedText.
func (s *hostScan) countFed(n int) bool {
	if s.fedText += n; s.fedText > maxFedText {
		s.notFed(fmt.Sprintf("the input: its words make more than %d MiB of text, so split it into smaller lists", maxFedText>>20))
		return false
	}
	return true
}

// fedWords is the words f reads, or false when the gate cannot read them.
func (s *hostScan) fedWords(f *feed) ([]string, bool) {
	if f.known {
		return f.words, true
	}
	read := f.stdin
	if f.file != "" {
		read = func() ([]string, bool) { return s.fedFiles([]string{f.file}) }
	}
	texts, ok := read()
	if !ok {
		s.notFed("the input: it comes from a program, a group, a glob, a variable or an outer command, or from a file the gate cannot read or the command may write")
		return nil, false
	}
	for _, t := range texts {
		if !s.countFed(len(t)) {
			return nil, false
		}
		if f.delim == "" {
			f.words = append(f.words, strings.FieldsFunc(t, func(r rune) bool { return r < 0x80 && unicode.IsSpace(r) })...)
			continue
		}
		for w := range strings.SplitSeq(strings.TrimSuffix(t, f.delim), f.delim) {
			if f.delim == "\n" {
				w = strings.Trim(w, " \t\r")
			}
			f.words = append(f.words, w)
		}
	}
	f.known = true
	return f.words, true
}

// fedCheck reports whether every word of f, which stands in text, matches
// plain.
func (s *hostScan) fedCheck(f *feed, text string, plain *regexp.Regexp) bool {
	if f.plain[plain] {
		return true
	}
	words, ok := s.fedWords(f)
	for k, w := range words {
		if k&255 == 255 && s.ctx.Err() != nil {
			return false
		}
		if !plain.MatchString(w) {
			s.notFed("the word " + shown(w) + " of the input in " + shown(text))
			return false
		}
	}
	f.plain[plain] = ok
	return ok
}

// fedOnce reports whether f gives a command one word at a time.
func (s *hostScan) fedOnce(f *feed) bool {
	if !f.many {
		return true
	}
	words, ok := s.fedWords(f)
	if ok && len(words) > 1 {
		s.notFed("several words where the command takes one (give xargs -n 1)")
	}
	return ok && len(words) < 2
}

// fedCommand checks what f puts into words, a command it runs: the words of a
// network tool by where they stand, and for what runs code that they are only
// arguments of a script, which executedScripts counts as unknown.
func (s *hostScan) fedCommand(f *feed, words []string) {
	if !hasPlace(words...) || s.ctx.Err() != nil {
		return
	}
	if slices.ContainsFunc(words, s.xargsWord) {
		if fedMatters(words...) {
			s.notFed("an xargs run by another one")
		}
		return
	}
	cmds, _ := commands(words)
	for _, cm := range cmds {
		names := commandNames(cm.prog)
		tool := slices.ContainsFunc(names, func(n string) bool { _, ok := hostTools[n]; return ok })
		_, inline := inlineCommand(cm.prog, cm.args)
		before := max(0, slices.Index(words, cm.prog))
		switch {
		case hasPlace(cm.prog), unknownProgram(cm.prog), tool && len(names) > 1:
			s.notFed("the program " + shown(cm.prog))
		case hasPlace(words[:before]...) && fedMatters(words[before:]...), hasName(cm.prog, "find") && fedMatters(cm.args...):
			s.notPlaced(words...)
		case !hasPlace(cm.args...), hasName(cm.prog, "find"):
		case inline:
			s.notFed("the command line " + shownName(cm.prog) + " runs")
		case interpreterName(cm.prog) != "":
			_, rest, _ := scriptOperands(cm.prog, cm.args)
			// Code in the command may be given an argument too.
			if n := len(cm.args) - 1; len(rest) == 0 && codeInterpreter(cm.prog) && n > 1 && !strings.HasPrefix(cm.args[n-1], "-") {
				rest = cm.args[n:]
			}
			if hasPlace(cm.args[:len(cm.args)-len(rest)]...) {
				s.notFed("the script or code " + shownName(cm.prog) + " runs")
			}
		case tool:
			s.fedTool(f, names[0], cm.args)
		default:
			if k := slices.IndexFunc(append([]string{cm.prog}, cm.args...), isConfigTool); k >= 0 {
				s.fedConfig(f, cm.args[k:])
				if slices.ContainsFunc(cm.args[:k], fedSetting) {
					s.notPlaced(words...)
				}
			}
			if k := namedProgram(cm.args); k >= 0 && hasPlace(cm.args[:k]...) {
				s.notPlaced(words...)
			} else if k >= 0 {
				s.fedCommand(f, cm.args[k:])
			}
		}
	}
}

func isConfigTool(w string) bool {
	return slices.ContainsFunc(commandNames(w), func(n string) bool { return configTools[n] != "" })
}

// fedSetting reports whether a gives a variable that names a config file or a
// server a place.
func fedSetting(a string) bool {
	name, val, _ := strings.Cut(a, "=")
	return hasPlace(val) && (slices.Contains(configVars, name) || slices.Contains(serverVars, name))
}

// serverFlag reports whether flag, an option of kubectl, helm or aws, names
// the server they connect to. The aws CLI may take a part of a long option's
// name, and kubectl's -s may end a bundle.
func serverFlag(flag string) bool {
	return flag == "--server" || flag == "--kube-apiserver" || len(flag) > 4 && strings.HasPrefix("--endpoint-url", flag) ||
		len(flag) > 1 && flag[0] == '-' && flag[1] != '-' && strings.HasSuffix(flag, "s")
}

// fedConfig checks the words of args, those of a kubectl, helm or aws, that f
// puts something into: the value of an option that names the server as that
// server, and any other word as text, for the hosts it names, as when they are
// written out. A word that may be an option or names a config file is not read,
// and neither is another word that a program prints, like one from a variable.
func (s *hostScan) fedConfig(f *feed, args []string) {
	prev := ""
	for i, a := range args {
		if s.feedUnread != "" || i&255 == 255 && s.ctx.Err() != nil || endsOptions(prev, a) {
			return
		}
		last := prev
		prev = a
		if !hasPlace(a) {
			continue
		}
		flag, val := last, a
		if strings.HasPrefix(a, "-") {
			var joined bool
			if flag, val, joined = strings.Cut(a, "="); !strings.HasPrefix(a, "--") {
				k := max(1, strings.Index(a, fedPlace))
				if j := strings.IndexByte(a[:k], 's'); j > 0 {
					k = j + 1
				}
				flag, val, joined = a[:k], strings.TrimPrefix(a[k:], "="), k > 1
			}
			if !joined || hasPlace(flag) {
				s.notFed("the option " + shown(a))
				return
			}
		}
		server := serverFlag(flag)
		key := [2]string{strconv.FormatBool(server), val}
		if f.done[key] {
			continue
		}
		f.done[key] = true
		switch {
		case slices.Contains([]string{"--kubeconfig", "--config", "--repository-config"}, flag), server && strings.Contains(val, "$"):
			s.notFed("the option " + shown(flag+" "+val))
		case server:
			if s.fedOnce(f) {
				s.fedFill(f, val, 0, func(v string) {
					if h, ok := kubeServerHost(v); ok {
						s.add(h)
					} else {
						s.notFed("the server " + shown(v))
					}
				}, fedOperand.MatchString)
			}
		default:
			if f.file == "" && !f.known {
				if f.stdin(); f.unread {
					continue
				}
			}
			s.fedFill(f, val, 0, func(v string) { extractTargets(v, s.ws, s.add, nil) }, func(w string) bool {
				return val != a || !strings.HasPrefix(a, fedPlace) || fedOperand.MatchString(w)
			})
		}
	}
}

// fedTool checks each word of args, those of network tool name, that f puts
// something into: the value of an option of fedData is not read, and a host
// is checked as one with every word. Anything else is not read, which blocks
// the command.
func (s *hostScan) fedTool(f *feed, name string, args []string) {
	tool := hostTools[name]
	verb := ""
	if tool.git {
		verb, _, _ = gitParse(args)
	}
	flags := slices.Concat(tool.hostFlags, tool.valueFlags, tool.shellFlags, tool.rcFlags, tool.listFlags, tool.connectFlags, tool.denyFlags, fedData[name], gitValues[verb])
	operands, ended := 0, false
	for i := 0; i < len(args); i++ {
		if s.feedUnread != "" || i&255 == 255 && s.ctx.Err() != nil {
			return
		}
		flag, val, src := "", args[i], args[i]
		if val == "--" && !ended {
			ended = true
			continue
		}
		// What follows the first word of the command ssh runs is all its own.
		if len(val) > 1 && val[0] == '-' && !ended && (name != "ssh" || operands < 2) {
			var joined bool
			if flag, val, joined = tool.fedOption(val, flags); !joined {
				if !slices.Contains(flags, flag) || slices.Contains(tool.optionalFlags, flag) {
					if hasPlace(src) {
						s.notFed("the option " + shown(src))
					}
					continue
				}
				if i++; i == len(args) {
					return
				}
				val, src = args[i], args[i]
			}
		} else {
			operands++
		}
		key := [2]string{cmp.Or(flag, strconv.Itoa(min(operands, 3))), val}
		if !hasPlace(val) || f.done[key] {
			continue
		}
		f.done[key] = true
		if name == "dig" && flag == "-x" {
			// The address of a reverse lookup is checked like an operand.
			flag = ""
		}
		read := func(v string) {
			s.toolArgs(tool, append(strings.Fields(flag), v), func() []string { return nil })
		}
		switch data := slices.Contains(fedData[name], flag); {
		case flag != "" && !data && !slices.Contains(tool.hostFlags, flag) && !slices.Contains(tool.connectFlags, flag):
			s.notFed("the option " + shown(flag+" "+val))
		case (flag != "" || verb != "" && operands == 2) && !s.fedOnce(f), data:
		case flag == "" && tool.git:
			switch {
			case slices.Contains([]string{"clone", "fetch", "ls-remote", "pull", "push"}, verb) && (operands == 2 || !strings.HasPrefix(val, fedPlace)):
				if operands == 2 {
					s.fedTarget(f, hostTool{remotePaths: true}, true, val, s.wordFlag(src), s.gitRemote)
				}
			case verb == "" && operands > 1 && slices.ContainsFunc(args, func(a string) bool {
				return slices.Contains([]string{"add", "checkout", "diff", "log", "rm", "show"}, a)
			}):
				s.fedCheck(f, val, fedOperand)
			default:
				s.notPlaced(args...)
			}
		case flag == "" && tool.ports && operands > 1:
			s.fedCheck(f, val, fedPort)
		case flag == "" && name == "ssh" && operands > 1:
			// The command ssh runs there may name hosts as other text does.
			for _, part := range fedRemote.FindAllString(val, -1) {
				if strings.HasPrefix(part, "-") || strings.Contains(part, "/dev/") {
					s.notPlaced(val)
				}
				part = part[1+strings.LastIndexByte(part[:strings.Index(part, fedPlace)], '='):]
				s.fedFill(f, part, 0, func(v string) {
					extractTargets(v, s.ws, s.add, nil)
					if !hostname.FileExt(v) {
						hostWord(v, s.add)
					}
				}, fedPlain.MatchString)
			}
		default:
			if option := args[max(0, i-1)]; !tool.positional && flag == "" && strings.HasPrefix(option, "-") {
				literal := read
				read = func(v string) {
					if literal(v); !strings.Contains(v, "://") {
						s.notFed("the option " + shown(option+" "+val) + " with a word that is no URL")
					}
				}
			}
			s.fedTarget(f, tool, flag == "", val, s.wordFlag(src), read)
		}
	}
}

// fedOption splits a, an option word of a tool whose options with a value are
// flags, into the option and the value joined to it, if any.
func (t hostTool) fedOption(a string, flags []string) (flag, val string, joined bool) {
	if t.longs != nil && strings.HasPrefix(a, "--") {
		a = longOption(a, t.longs, flags)
	}
	flag, val, joined = strings.Cut(a, "=")
	if t.bundled && !strings.HasPrefix(a, "--") {
		flag, val, joined = shortFlag(a, t.optionalFlags, flags)
	} else if place := strings.Index(a, fedPlace); place > 0 && slices.Contains(flags, a[:place]) {
		flag, val, joined = a[:place], a[place:], true
	}
	if t.nmap {
		return nmapFlag(t, flag, val, joined)
	}
	return flag, val, joined
}

// fedTarget checks val, an operand of tool or, without operand, the value of
// an option for hosts, with flags those of its word in the command: a user
// or a port in it by its form, a path not at all, and its host by calling
// read with each word in its place.
func (s *hostScan) fedTarget(f *feed, tool hostTool, operand bool, val string, flags uint8, read func(string)) {
	if strings.Contains(val, "$") {
		if vals, ok := s.scope.resolve(val); ok {
			for _, v := range vals {
				s.fedTarget(f, tool, operand, v, 0, read)
			}
			return
		}
		val = s.withoutUser(val, tool.envUser)
	}
	scheme, host, isURL := strings.Cut(val, "://")
	if !isURL {
		host = val
	}
	path := ""
	end := -1
	if isURL || tool.urls {
		end = strings.IndexAny(host, "/?#")
	} else if tool.remotePaths {
		end = strings.IndexAny(host, ":/")
	}
	if end >= 0 {
		host, path = host[:end], strings.ReplaceAll(host[end:], fedPlace, "x")
	}
	if k := strings.LastIndexByte(host, '@'); k > 0 && hasPlace(host[:k]) {
		if !s.fedCheck(f, host[:k], userValue) || !s.fedCheck(f, host[:k], fedOperand) {
			return
		}
		host = "u" + host[k:]
	}
	if h, ok := strings.CutSuffix(host, ":"+fedPlace); ok && h != "" {
		if !s.fedCheck(f, val, fedPort) {
			return
		}
		host = h + ":80"
	}
	switch fixed := !hasPlace(host); {
	case isURL && hasPlace(scheme), !fixed && strings.Contains(host, "$"),
		fixed && isURL && host == "", fixed && !isURL && !fedFixed.MatchString(host) && (!tool.remotePaths || host != ""):
		s.notPlaced(val)
		return
	case fixed:
		return
	}
	text := host + path
	if isURL {
		text = scheme + "://" + text
	}
	s.fedFill(f, text, flags, read, func(w string) bool {
		if len(w) > maxFedWord || (!operand || tool.globs) && strings.HasPrefix(w, "@") {
			return false
		}
		// Elsewhere a word may also be a file, a package or a setting.
		if operand && (!tool.positional || tool.hosts != nil) && fedPlain.MatchString(w) {
			return true
		}
		whole := val == fedPlace
		file := whole && operand && tool.remotePaths && !tool.firstOnly && !strings.Contains(w, ":")
		return file && fedOperand.MatchString(w) || fedHost.MatchString(w) || whole && fedURL.MatchString(w) ||
			operand && tool.nmap && fedOperand.MatchString(w) && nmapPattern.MatchString(w)
	})
}

// fedFill calls read with text once for each word of f in its place, and adds
// the hosts read finds: more addresses than the gate checks one by one as the
// range that covers them. plain reports whether a word may stand there.
func (s *hostScan) fedFill(f *feed, text string, flags uint8, read func(string), plain func(string) bool) {
	if !hasPlace(text) {
		return
	}
	words, ok := s.fedWords(f)
	if !ok {
		return
	}
	size, count := 0, strings.Count(text, fedPlace)
	for _, w := range words {
		size += len(text) + count*len(w)
	}
	if !s.countFed(size) {
		return
	}
	var hosts []string
	seen, named := map[string]bool{}, false
	add, saved := s.add, s.wordFlags
	defer func() { s.add, s.wordFlags = add, saved }()
	s.add = func(h string) {
		if !seen[h] {
			a, err := netip.ParseAddr(h)
			hosts, seen[h], named = append(hosts, h), true, named || err != nil || !a.Is4()
		}
	}
	s.wordFlags = map[string]uint8{}
	for k, w := range words {
		if k&255 == 255 && s.ctx.Err() != nil || named && len(hosts) > maxScopeTargets {
			break
		}
		if k > 0 && w == words[k-1] {
			continue
		}
		if !plain(w) {
			s.notFed("the word " + shown(w) + " of the input in " + shown(text))
			break
		}
		v := strings.ReplaceAll(text, fedPlace, w)
		clear(s.wordFlags)
		s.wordFlags[v] = flags
		read(v)
	}
	span := addrSpan(hosts)
	if len(span) < len(hosts) {
		s.fold(span[0], cmp.Or(f.file, "the input of xargs"), len(hosts))
	}
	for _, h := range span {
		add(h)
	}
}

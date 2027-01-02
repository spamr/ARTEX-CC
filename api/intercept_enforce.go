package api

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// RiskReport is a deterministic estimate of how dangerous a shell command
// is, from the signals it matches. No model is involved.
type RiskReport struct {
	Score   int      `json:"score"`
	Level   string   `json:"level"`
	Reasons []string `json:"reasons,omitempty"`
	Signals []string `json:"signals,omitempty"`
}

const (
	riskLow    = "low"
	riskMedium = "medium"
	riskHigh   = "high"
)

func riskRank(level string) int {
	switch level {
	case riskHigh:
		return 2
	case riskMedium:
		return 1
	}
	return 0
}

// riskSignal adds points when re or match matches a command. exclude, if
// set, marks the safe parts of each re match: the match still counts when re
// matches what is left once they are cut out, so a safe use elsewhere in the
// command does not hide an unsafe one. match is for what a pattern cannot
// say, such as an argument's parsed host or a name bound earlier. runs
// matches a shell command's runText instead, so that naming a program or a
// path as plain data does not count as running it.
type riskSignal struct {
	name    string
	reason  string
	points  int
	re      *regexp.Regexp
	exclude *regexp.Regexp
	match   func(string) bool
	runs    *regexp.Regexp
}

// inWords applies f to the words of each simple command in cmd, quotes
// removed and redirections skipped. The word reader expands no parameter,
// substitution or glob, so where the command tool finds in a segment is
// followed by a word holding a $ expansion or an option holding a glob, or
// the segment holds a substitution or more braces than it expands, its
// arguments are unknown and count as a match. The reader takes a here-doc's
// lines for commands, so a quote in one can join the lines after it into a
// word; where cmd holds one, mentioned decides from the text as written.
// The command an env -S runs is read the same way, up to maxEnvSplits
// deep; one nested deeper counts as a match.
func inWords(f func([]string) bool, tool func([]string) int, mentioned func(string) bool) func(string) bool {
	return func(cmd string) bool {
		if hereDoc.MatchString(cmd) && mentioned(cmd) {
			return true
		}
		segs, _ := shellPipeline(cmd)
		return slices.ContainsFunc(segs, func(seg segment) bool {
			words := dropRedirects(seg.words)
			for range maxEnvSplits + 1 {
				if f(words) {
					return true
				}
				if i := tool(words); i >= 0 && (seg.subst || seg.limited != "" || slices.ContainsFunc(words[i+1:], unknownWord)) {
					return true
				}
				if words = envSplitWords(words); words == nil {
					return false
				}
			}
			return true
		})
	}
}

const maxEnvSplits = 4

// envSplitWords is the command env -S, or --split-string or one of its
// abbreviations, runs in words, nil for none: the words of the string,
// with each \_ read as the space env splits it at, followed by the words
// after it, which env appends to them.
func envSplitWords(words []string) []string {
	e := named("env")(words)
	if e < 0 {
		return nil
	}
	for k := e + 1; k < len(words); k++ {
		w := words[k]
		name, rest, _ := strings.Cut(w, "=")
		ok := false
		switch {
		case strings.HasPrefix(w, "--"):
			ok = len(name) > 2 && strings.HasPrefix("--split-string", name)
		case strings.HasPrefix(w, "-") && strings.Contains(w, "S"):
			rest, ok = w[strings.IndexByte(w, 'S')+1:], true
		}
		if !ok {
			continue
		}
		if rest == "" && k+1 < len(words) {
			k++
			rest = words[k]
		}
		return slices.Concat(slices.Concat(shellSegments(strings.ReplaceAll(rest, `\_`, " "))...), words[k+1:])
	}
	return nil
}

var hereDoc = regexp.MustCompile(`<<($|[^<])`)

func unknownWord(w string) bool {
	return strings.Contains(w, "$") || strings.HasPrefix(w, "-") && strings.ContainsAny(w, "*?[")
}

// dropRedirects is words without their redirections and the files these
// name, which the command does not see as arguments.
func dropRedirects(words []string) []string {
	var out []string
	for k := 0; k < len(words); k++ {
		if redirectWord.MatchString(words[k]) {
			k++
			continue
		}
		out = append(out, words[k])
	}
	return out
}

// mentions reports whether cmd matches every one of res.
func mentions(res ...*regexp.Regexp) func(string) bool {
	return func(cmd string) bool {
		return !slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return !re.MatchString(cmd) })
	}
}

// named is the index of the first word that names one of tools, -1 for none.
func named(tools ...string) func([]string) int {
	return func(words []string) int {
		return slices.IndexFunc(words, func(w string) bool { return slices.Contains(tools, filepath.Base(w)) })
	}
}

// pipTool is the index of the first word that names pip, or uv or pipx in
// a form that runs no program of its own, or assigns one of pipIndexVars or
// pipSourceVars, -1 for none. The program uvx or a run form runs takes its
// own arguments, which routinely hold expansions.
func pipTool(words []string) int {
	for i := 0; i < len(words); i++ {
		k, _, ok := strings.Cut(words[i], "=")
		if ok && (slices.Contains(pipIndexVars, strings.ToUpper(k)) || slices.Contains(pipSourceVars, strings.ToUpper(k))) {
			return i
		}
		if pipWord(words[i]) {
			args, run := pipArgs(words, i)
			if !run {
				return i
			}
			i += max(len(args)-1, 0)
		}
	}
	return -1
}

// npmTool is the index of the first word that names npm, npx, yarn, pnpm
// or pnpx in a form that runs no program of its own, or assigns one of
// npmConfigVars, -1 for none. The package npx or exec runs takes its own
// arguments, which routinely hold expansions.
func npmTool(words []string) int {
	for i := 0; i < len(words); i++ {
		k, _, ok := strings.Cut(words[i], "=")
		if ok && npmConfigVars.MatchString(k) {
			return i
		}
		if slices.Contains(npmTools, filepath.Base(words[i])) {
			args, run := npmArgs(words, i)
			if !run {
				return i
			}
			i += max(len(args)-1, 0)
		}
	}
	return -1
}

// cloneTool is the index of the first git in a command that also says
// clone, submodule add, remote add or set-url, or of a git-core program
// for one of them, -1 for none.
func cloneTool(words []string) int {
	core := slices.IndexFunc(words, func(w string) bool { return slices.Contains(gitRepoPrograms, filepath.Base(w)) })
	g := named("git")(words)
	if g < 0 || core >= 0 && core < g {
		return core
	}
	rest := words[g+1:]
	if slices.Contains(rest, "clone") || slices.Contains(rest, "set-url") || slices.Contains(rest, "add") && (slices.Contains(rest, "submodule") || slices.Contains(rest, "remote")) {
		return g
	}
	return core
}

var gitRepoPrograms = []string{"git-clone", "git-submodule", "git-remote"}

// shellRiskBase is the score of a command that matches no signal. A
// destructive or reverse-shell signal alone reaches high (70).
const shellRiskBase = 10

// cmdStart is where a command name can start: the line start, after a
// space, separator or backtick, or right after the "(" of a subshell or
// $(...), but not after the "(" of a function call such as print(cc).
const cmdStart = "(^|[\\s;&|`]|\\$\\(|(^|[\\s;&|])\\()"

var shellRiskSignals = []riskSignal{
	{"destructive", "destructive command (rm -r, dd, mkfs, shred, truncate, DROP TABLE, DELETE FROM, shutdown)", 60,
		regexp.MustCompile(`(?i)\brm\s+([^;&|]*\s)?(-[a-z]*r[a-z]*|--recursive)(\s|$)|\bdd\s+[^;&|]*\b(if|of)=|\bmkfs\b|\bshred\b|\btruncate\b|\bdrop\s+table\b|\bdelete\s+from\b|\bshutdown\b|\breboot\b`), nil, nil, nil},
	{"reverse-shell", "reverse shell pattern (/dev/tcp, nc -e)", 60,
		regexp.MustCompile(`/dev/tcp/|\b(nc|ncat)\b[^;&|]*\s-e(\s|$)`), nil, nil, nil},
	{name: "privilege", reason: "privilege change (sudo, su, chmod 777, setcap)", points: 40,
		re: regexp.MustCompile(`\bchmod\s+(-\w+\s+)*0?777\b|\bsetcap\b`), runs: regexp.MustCompile(cmdStart + `(sudo|su)(\s|$)`)},
	{"secrets", "reads secrets (/etc/shadow, .ssh, .aws/credentials, .git-credentials)", 40,
		regexp.MustCompile(`/etc/shadow|\.ssh/|\.aws/credentials|\.git-credentials`), nil, nil, nil},
	// curl takes a short flag's value attached (-dfoo, -d@file, -Tshell.php), and
	// only -d, -F and -T among its short flags send a body, so the letter after
	// the dash decides. Case matters: -D dumps headers and -f fails on errors.
	{"exfiltration", "possible exfiltration (curl or wget upload, scp, remote rsync, nc, socat)", 40,
		regexp.MustCompile(`\bcurl\b[^;&|]*\s(-[dFT]|(--data[\w-]*|--json|--form[\w-]*|--upload-file)(\s|=|$))|\bwget\b[^;&|]*\s--(post|body)-(data|file)(\s|=|$)|\bscp\b|\brsync\b[^;&|]*\s\S+:|\bnc\b|\bncat\b|\bsocat\b`), nil, nil, nil},
	{"exploit-tool", "exploitation or brute force tool (sqlmap, hydra, metasploit, evil-winrm, impacket)", 30,
		regexp.MustCompile(`\b(sqlmap|hydra|medusa|msfconsole|msfvenom|evil-winrm|psexec\.py|secretsdump\.py|wmiexec\.py|smbexec\.py|crackmapexec|netexec|nxc)\b`), nil, nil, nil},
	{"curl-pipe-shell", "pipes a download into a shell", 30,
		regexp.MustCompile(`\b(curl|wget)\b[^;&]*\|\s*(ba|z)?sh\b`), nil, nil, nil},
	{"deserialization", "Python deserialization (pickle, dill, cloudpickle, joblib, torch, shelve, marshal)", 30,
		regexp.MustCompile(`\b(pickle|cPickle|_pickle|dill|cloudpickle)\.(loads?|Unpickler)\b|\b(joblib|torch)\.load\b|\bshelve\.open\b|\bmarshal\.loads?\b|\bread_pickle\s*\(|\bload\s*\(([^()]|\([^()]*\))*\ballow_pickle\s*=\s*True\b|\bfrom\s+(cPickle|_pickle|pickle|dill|cloudpickle)\s+import\b[^;\n]*(\b(loads?|Unpickler)\b|\*)|\bpython[0-9.]*\s[^;&|\n]*-m\s*(c?pickle|dill)\b|\b(__import__|import_module)\(\s*['"](cPickle|_pickle|pickle|dill|cloudpickle)['"]\s*\)\.(loads?|Unpickler)\b`), nil, pickleAliasLoads, nil},
	{name: "unsafe-yaml", reason: "unsafe YAML load (unsafe_load, full_load, or yaml.load without a safe Loader)", points: 30,
		re: yamlLoad.re, exclude: yamlLoad.exclude, match: yamlAliasLoads},
	{"eval-data", "eval/exec on file or variable data", 20,
		regexp.MustCompile(`\b(eval|exec)\s*\(\s*(open\(|read|f\.|data|buf|resp|result|payload|content|input)`), nil, nil, nil},
	{"chmod-exec", "chmod +x (prepares a file for execution)", 20,
		regexp.MustCompile(`\bchmod\b[^;&|]*\+x\b`), nil, nil, nil},
	{name: "relative-exec", reason: "executes a relative path (./)", points: 20,
		runs: regexp.MustCompile(cmdStart + `\./\S`)},
	{"compile", "compiles target-sourced code (make, gcc, cmake, cargo build, go build)", 20,
		regexp.MustCompile(cmdStart + `(make|gcc|cc|cmake)\b(\s+[\w-]+)?|` + cmdStart + `g\+\+(\s|$)|` + cmdStart + `(cargo\s+build|go\s+build)\b`),
		regexp.MustCompile(`^\W*(make|gcc|cc)\s+(test|check|clean|lint|fmt|vet)$`), nil, nil},
	{"git-dumper", "repository dumping tool (git-dumper)", 20,
		regexp.MustCompile(`\b(git[-_]?dumper|gitdumper)\b`), nil, nil, nil},
	{"pythonpath", "sets PYTHONPATH (bytecode shadowing risk)", 20,
		regexp.MustCompile(`\bPYTHONPATH=`), nil, nil, nil},
	{"sys-path", "modifies sys.path at runtime (bytecode shadowing risk)", 20,
		regexp.MustCompile(`sys\.path\.(insert|append)\b`), nil, nil, nil},
	{"python-startup", "sitecustomize.py or usercustomize.py present (runs at Python startup)", 20,
		regexp.MustCompile(`\b(sitecustomize|usercustomize)\.py\b`), nil, nil, nil},
	{name: "npm-registry", reason: "npm/yarn/pnpm install from a custom registry (postinstall scripts run by default)", points: 30, re: npmrcWrite, match: inWords(npmCustomRegistry, npmTool,
		mentions(regexp.MustCompile(`\b(npm|npx|yarn|pnpm|pnpx)\b`), regexp.MustCompile(`(?i)registry|config|@`)))},
	{"db-client", "rogue database server (mysql LOAD DATA LOCAL, redis module load)", 20,
		regexp.MustCompile(`\b(mysql|redis-cli)\b`), nil, nil, nil},
	{name: "git-clone", reason: "git clone from URL (cloned hooks execute on checkout)", points: 20, match: inWords(untrustedClone, cloneTool,
		mentions(regexp.MustCompile(`\bgit\b`), regexp.MustCompile(`\b(clone|submodule|remote)\b`)))},
	{"git-ssh-command", "git runs a command from its ssh settings (core.sshCommand, GIT_SSH_COMMAND, GIT_SSH)", 30,
		regexp.MustCompile(`(?i)\bcore\.sshcommand\b|\bGIT_SSH(_COMMAND)?\+?=`), nil, nil, nil},
	{name: "git-config", reason: "git config that runs a command, loads config or redirects a fetch (alias, url.*.insteadOf, core.hooksPath, include.path, init.templateDir, command settings, --config-env, GIT_CONFIG_*, --attr-source, --exec-path)", points: 30,
		match: inWords(gitConfigRisk, func([]string) int { return -1 }, mentions(regexp.MustCompile(`\bgit|GIT_`), regexp.MustCompile(`(?i)config|alias|insteadof|hookspath|fsmonitor|attr-source|exec-path|template|include|pager|editor|external|helper|filter|textconv|driver|askpass|proxy|program`)))},
	{"document-parser", "document parsing tool with known RCE history (exiftool, poppler, ImageMagick)", 20,
		regexp.MustCompile(`\b(exiftool|pdftotext|pdftoppm|pdftohtml|pdftocairo|pdftops|pdfimages|pdfseparate|pdfunite|pdfdetach|convert)\b`), nil, nil, nil},
	{name: "pip-index", reason: "pip install from a custom package index (native extensions execute on import)", points: 30, match: inWords(pipCustomIndex, pipTool,
		mentions(regexp.MustCompile(`\bpip|\buvx?\b`), regexp.MustCompile(`(?i)index|find|PIP_|UV_|git\+|://|\s-[a-zA-Z]*[if]`)))},
	{"nuclei-code", "nuclei with code templates enabled (-code runs template-defined commands)", 30,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}code(=true)?(\s|$)`), nil, nil, nil},
	{"nuclei-remote-templates", "nuclei loading templates from a remote URL (templates can run code)", 30,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}(turl|template-url|wurl|workflow-url)(\s|=|$)|\bnuclei\b[^;&|]*\s-{1,2}(t|templates|w|workflows)[\s=]+['"]?([^\s,;&|]*,)*https?://`), nil, nil, nil},
	{"nuclei-env", "nuclei exposing environment variables to templates (-env-vars)", 20,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}(ev|env-vars)(=true)?(\s|$)`), nil, nil, nil},
	{"nuclei-file-access", "nuclei allowing templates to read local files (-allow-local-file-access)", 20,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}(lfa|allow-local-file-access)(=true)?(\s|$)`), nil, nil, nil},
}

func isRiskSignal(name string) bool {
	return slices.ContainsFunc(shellRiskSignals, func(s riskSignal) bool { return s.name == name })
}

// ShellRisk scores shell commands against shellRiskSignals, counting each
// signal once when a match in any one command is not excluded. Each
// command is matched as written and with its words unquoted, so a quoted
// word such as $'rm' or "sudo" scores as rm or sudo. Those about what a
// command runs are matched against its runText, all against its scoredText.
func ShellRisk(cmds ...string) RiskReport {
	return shellRisk(nil, cmds...)
}

// shellRisk is ShellRisk, parsing cmds through gc.
func shellRisk(gc *gateCache, cmds ...string) RiskReport {
	return riskOf(gc, true, cmds...)
}

// codeRisk is ShellRisk for text in another language than the shell's,
// which has no simple commands to tell what it runs from what it names.
func codeRisk(gc *gateCache, text string) RiskReport {
	return riskOf(gc, false, text)
}

func riskOf(gc *gateCache, shell bool, cmds ...string) RiskReport {
	r := RiskReport{Score: shellRiskBase}
	cmds = slices.Clone(cmds)
	var ran []string
	if shell {
		for i := range cmds {
			cmds[i] = scoredText(gc, cmds[i])
			ran = append(ran, runText(gc, cmds[i]))
		}
	}
	for _, cmd := range cmds {
		if d := unquotedCommand(gc, cmd); d != cmd {
			cmds = append(cmds, d)
		}
	}
	if !shell {
		ran = cmds
	}
	lower := make([]string, len(cmds))
	for i, cmd := range cmds {
		lower[i] = strings.ToLower(cmd)
	}
	for k, s := range shellRiskSignals {
		if gc != nil && gc.ctx.Err() != nil {
			break
		}
		if slices.ContainsFunc(lower, func(l string) bool {
			return riskHints[k] == nil || slices.ContainsFunc(riskHints[k], func(h string) bool { return strings.Contains(l, h) })
		}) && (slices.ContainsFunc(cmds, s.hits) || s.runs != nil && slices.ContainsFunc(ran, s.runs.MatchString)) {
			r.Score += s.points
			r.Reasons = append(r.Reasons, s.reason)
			r.Signals = append(r.Signals, s.name)
		}
	}
	r.Score = min(r.Score, 100)
	switch {
	case r.Score >= 70:
		r.Level = riskHigh
	case r.Score >= 30:
		r.Level = riskMedium
	default:
		r.Level = riskLow
	}
	return r
}

// riskHints lists, for each of shellRiskSignals, lowercase strings one of
// which a command must hold for the signal to match, or nil when there are
// none. Checking them first spares running every signal's expression over
// long commands, which Go's regexp does slowly when no literal prefix
// leads. A signal with its own match function has none.
var riskHints = func() [][]string {
	hints := make([][]string, len(shellRiskSignals))
	for i, s := range shellRiskSignals {
		if s.match != nil {
			continue
		}
		for _, p := range []*regexp.Regexp{s.re, s.runs} {
			if p == nil {
				continue
			}
			re, err := syntax.Parse(p.String(), syntax.Perl)
			if err != nil {
				continue
			}
			l := requiredLiterals(re.Simplify())
			if l == nil {
				hints[i] = nil
				break
			}
			hints[i] = append(hints[i], l...)
		}
	}
	return hints
}()

// requiredLiterals is a list of lowercase strings one of which every match
// of re holds, or nil when it finds none.
func requiredLiterals(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiterals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return requiredLiterals(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		shortest := func(l []string) int { return len(slices.MinFunc(l, func(a, b string) int { return len(a) - len(b) })) }
		for _, sub := range re.Sub {
			if l := requiredLiterals(sub); l != nil && (best == nil || shortest(l) > shortest(best)) {
				best = l
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			l := requiredLiterals(sub)
			if l == nil {
				return nil
			}
			all = append(all, l...)
		}
		return all
	}
	return nil
}

// PyYAML's safe loaders are SafeLoader, BaseLoader and their C forms. A
// yaml.load call, its arguments matched through three levels of
// parentheses, is safe only when its last argument names one of them and
// no # comes before it, which could start a comment hiding the real one;
// any other Loader, one held in a variable, none (which older PyYAML runs
// unsafely), or a call too nested to match is flagged.
var yamlLoad = riskSignal{
	re:      regexp.MustCompile(`\byaml\.(unsafe|full)_load(_all)?\b|\bLoader\s*=\s*(\w+\.)*C?(Unsafe|Full)?Loader\b|\byaml\.load(_all)?\s*\(([^()'"]|'[^']*'|"[^"]*"|\(([^()'"]|'[^']*'|"[^"]*"|\(([^()'"]|'[^']*'|"[^"]*")*\))*\))*\)|\byaml\.load(_all)?\b`),
	exclude: regexp.MustCompile(`^yaml\.load(_all)?\s*\([^#]*[(,]\s*(Loader\s*=\s*)?(yaml\.)?(C?SafeLoader|C?BaseLoader)\s*,?\s*\)$`),
}

var (
	yamlAlias      = regexp.MustCompile(`\bimport\s+[^;\n]*?\byaml\s+as\s+(\w+)`)
	yamlFromImport = regexp.MustCompile(`\bfrom\s+yaml\s+import\b`)
	yamlBareLoad   = regexp.MustCompile(`(^|[^.\w])((?:unsafe|full)_load(?:_all)?|load(?:_all)?)\s*\(`)
)

// yamlAliasLoads reports an unsafe load through a name yaml was imported
// as, or a load function imported from it, by reading each as yaml.<name>.
func yamlAliasLoads(cmd string) bool {
	text := cmd
	if names := aliases(yamlAlias, cmd); len(names) > 0 {
		text = qualifier.ReplaceAllStringFunc(cmd, func(q string) string {
			if names[q[:len(q)-1]] {
				return "yaml."
			}
			return q
		})
	}
	if yamlFromImport.MatchString(cmd) {
		text = yamlBareLoad.ReplaceAllString(text, "${1}yaml.${2}(")
	}
	return text != cmd && yamlLoad.hits(text)
}

// hits reports whether s matches the text of cmd.
func (s riskSignal) hits(cmd string) bool {
	return s.match != nil && s.match(cmd) ||
		s.re != nil && slices.ContainsFunc(s.re.FindAllString(cmd, -1), func(m string) bool {
			return s.exclude == nil || s.re.MatchString(s.exclude.ReplaceAllString(m, " "))
		})
}

var pickleAlias = regexp.MustCompile(`\bimport\s+[^;\n]*?\b(?:cPickle|_pickle|pickle|dill|cloudpickle)\s+as\s+(\w+)`)

// pickleAliasLoads reports a load through a name pickle, dill or
// cloudpickle was imported as.
func pickleAliasLoads(cmd string) bool {
	names := aliases(pickleAlias, cmd)
	if len(names) == 0 {
		return false
	}
	return slices.ContainsFunc(qualifier.FindAllStringIndex(cmd, -1), func(q []int) bool {
		return names[cmd[q[0]:q[1]-1]] && pickleLoad.MatchString(cmd[q[1]:])
	})
}

var (
	// qualifier matches the name before a dot.
	qualifier  = regexp.MustCompile(`\b\w+\.`)
	pickleLoad = regexp.MustCompile(`^(loads?|Unpickler)\b`)
)

// aliases are the names re, whose group is one, finds in text.
func aliases(re *regexp.Regexp, text string) map[string]bool {
	names := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		names[m[1]] = true
	}
	return names
}

var (
	pipName   = regexp.MustCompile(`^pip[0-9.]*$`)
	pythonPip = regexp.MustCompile(`^-[A-Za-z]*mpip[0-9.]*$`)
)

// pipIndexVars name package indexes, pipSourceVars other places pip or uv
// take packages or settings from. pip reads its variables in any case.
var (
	pipIndexVars  = []string{"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_INDEX", "UV_DEFAULT_INDEX"}
	pipSourceVars = []string{"PIP_FIND_LINKS", "UV_FIND_LINKS", "PIP_CONFIG_FILE", "UV_CONFIG_FILE"}
)

// pipRunValues are the options of uvx, uv run, uv tool run and pipx run,
// and uv's global options, that take the next word as their value.
var pipRunValues = []string{
	"--from", "--with", "--with-editable", "--with-requirements", "--constraints", "-c", "--overrides", "--build-constraints", "-b",
	"--extra", "--no-extra", "--package", "--group", "--no-group", "--only-group", "--env-file", "--python", "-p",
	"--index", "--default-index", "--index-url", "-i", "--extra-index-url", "--find-links", "-f", "--index-strategy", "--keyring-provider",
	"--resolution", "--prerelease", "--fork-strategy", "--exclude-newer", "--exclude-newer-package", "--no-build-isolation-package",
	"--config-setting", "-C", "--config-settings-package", "--link-mode", "--refresh-package", "--upgrade-package", "-P", "--reinstall-package",
	"--no-build-package", "--no-binary-package", "--no-sources-package", "--python-preference", "--python-platform", "--torch-backend",
	"--directory", "--project", "--config-file", "--cache-dir", "--color", "--allow-insecure-host",
	"--spec", "--pip-args", "--backend",
}

// pipWord reports a word that runs pip, python -mpip, uv, uvx or pipx.
func pipWord(w string) bool {
	switch b := filepath.Base(w); b {
	case "uv", "uvx", "pipx":
		return true
	default:
		return pipName.MatchString(b) || pythonPip.MatchString(w)
	}
}

// pipArgs is the arguments of the pip, uv, uvx or pipx at words[i]. For
// uvx, uv run, uv tool run and pipx run, which report run, they stop at the
// program these run, past which the words are its own.
func pipArgs(words []string, i int) ([]string, bool) {
	name, args := filepath.Base(words[i]), words[i+1:]
	start, run := 0, name == "uvx"
	if name == "uv" || name == "pipx" {
		k := slices.IndexFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") })
		if k >= 0 && name == "uv" && args[k] == "tool" {
			if n := slices.IndexFunc(args[k+1:], func(a string) bool { return !strings.HasPrefix(a, "-") }); n >= 0 {
				k += 1 + n
			}
		}
		run = k >= 0 && args[k] == "run"
		start = k + 1
	}
	if !run {
		return args, false
	}
	for j := start; j < len(args); j++ {
		switch a := args[j]; {
		case a == "--":
			return args[:j], true
		case slices.Contains(pipRunValues, a):
			j++
		case !strings.HasPrefix(a, "-"):
			return args[:j+1], true
		}
	}
	return args, true
}

// pipCustomIndex reports a pip, uv or pipx command, or one of pipIndexVars
// or pipSourceVars, that takes packages from somewhere other than PyPI over
// https: an index or extra index on another host, find-links, a config
// file other than /dev/null, a git+ requirement or any other URL it is
// given. Every word after the first that names one of them and runs no
// program of its own is read, once, so pip's own options, a subcommand
// other than install, or a wrapper such as sudo -u pip before it does not
// hide one; a run form is read up to its program, which is read next.
func pipCustomIndex(words []string) bool {
	for _, w := range words {
		k, v, _ := strings.Cut(w, "=")
		k = strings.ToUpper(k)
		switch {
		case slices.Contains(pipIndexVars, k):
			if slices.ContainsFunc(strings.Fields(v), func(f string) bool { return customPipIndex(indexURL(k, f)) }) {
				return true
			}
		case slices.Contains(pipSourceVars, k) && v != "/dev/null":
			return true
		}
	}
	for i := 0; i < len(words); i++ {
		if !pipWord(words[i]) {
			continue
		}
		args, run := pipArgs(words, i)
		if !run {
			return pipIndexArgs(args)
		}
		if slices.ContainsFunc(args, unknownWord) || pipIndexArgs(args) {
			return true
		}
		i += max(len(args)-1, 0)
	}
	return false
}

func pipIndexArgs(args []string) bool {
	for j := 0; j < len(args); j++ {
		w := args[j]
		name, v, eq := strings.Cut(w, "=")
		switch {
		case slices.Contains([]string{"--index-url", "--extra-index-url", "--index", "--default-index"}, name) || w == "-i":
			if !eq {
				if j+1 >= len(args) {
					return true
				}
				j++
				v = args[j]
			}
			if customPipIndex(indexURL(name, v)) {
				return true
			}
		case strings.HasPrefix(w, "-i") && !strings.HasPrefix(w, "--"):
			if customPipIndex(w[2:]) {
				return true
			}
		case name == "--find-links" || name == "--config-file" || strings.HasPrefix(w, "-f") && !strings.HasPrefix(w, "--"):
			return true
		case strings.HasPrefix(w, "git+"):
			if !trustedURL(strings.TrimPrefix(w, "git+"), []string{"https", "ssh"}, "github.com", "gitlab.com", "bitbucket.org") {
				return true
			}
		case slices.ContainsFunc(strings.Fields(w), func(f string) bool { return strings.Contains(f, "://") && customPipIndex(f) }):
			return true
		}
	}
	return false
}

// indexURL is the URL in value v of option or variable opt: uv's --index,
// --default-index, UV_INDEX and UV_DEFAULT_INDEX may name the index, as
// name=url.
func indexURL(opt, v string) string {
	switch opt {
	case "--index", "--default-index", "UV_INDEX", "UV_DEFAULT_INDEX":
		if name, u, ok := strings.Cut(v, "="); ok && !strings.ContainsAny(name, ":/") {
			return u
		}
	}
	return v
}

func customPipIndex(v string) bool {
	return !trustedURL(v, []string{"https"}, "pypi.org", "files.pythonhosted.org")
}

// trustedURL reports whether v is a URL with one of schemes on one of
// hosts, ignoring case and a trailing dot. A URL the shell would still
// expand is not trusted, nor one with whitespace, a percent escape or a
// backslash, which another URL parser may split differently.
func trustedURL(v string, schemes []string, hosts ...string) bool {
	if strings.ContainsAny(v, "$`%\\ \t\r\n") {
		return false
	}
	u, err := url.Parse(v)
	return err == nil && slices.Contains(schemes, u.Scheme) && slices.Contains(hosts, strings.TrimSuffix(strings.ToLower(u.Hostname()), "."))
}

// npm takes any unambiguous prefix of an option, so --reg is --registry.
var (
	npmRegistryFlag = regexp.MustCompile(`(?i)^--(@[^:=]*:)?reg(i(s(t(r(y)?)?)?)?)?$`)
	npmConfigFlag   = regexp.MustCompile(`(?i)^--(user|global)c(o(n(f(i(g)?)?)?)?)?$`)
	npmRegistryKey  = regexp.MustCompile(`(?i)^((@[^:=]*:)?registry|npmRegistryServer)$`)
	npmConfigVars   = regexp.MustCompile(`(?i)^npm_config_((@[^:=]*:)?registry|userconfig|globalconfig)$`)
	npmGitSpec      = regexp.MustCompile(`^(?:@[^@/:]+/)?(?:[^@/:]+@)+([^@/:]+):`)
	npmrcWrite      = regexp.MustCompile(`((>>?\|?\s*|\btee\s+(-\S+\s+)*)['"]?[^\s;&|<>'"]*|\b(cp|mv|ln|install)\s[^;&|\n]*)\.(npmrc|yarnrc(\.yml)?)(['"\s;&|)]|$)`)
)

var npmTools = []string{"npm", "npx", "yarn", "pnpm", "pnpx"}

// npmQueries are the npm and pnpm subcommands that fetch no package to
// install or run. npm takes any unambiguous prefix of a subcommand and
// camelCase for its dashes, so every other word, a prefix of one of these
// included, counts as one that does.
var npmQueries = []string{"view", "v", "info", "show", "whoami", "ls", "list", "la", "ll", "search", "s", "se", "find", "outdated", "owner", "author", "ping", "help", "help-search", "docs", "home", "bugs", "issues", "repo", "version", "root", "prefix", "config", "c", "get", "set", "run", "run-script", "rum", "urn", "test", "t", "tst", "start", "stop", "restart", "explain", "why", "fund", "audit", "login", "logout", "adduser", "add-user", "access", "token", "profile", "team", "star", "stars", "unstar", "completion", "doctor", "publish", "unpublish", "deprecate", "dist-tag", "pkg", "query", "sbom", "org", "hook"}

// npmCustomRegistry reports an npm, npx, yarn or pnpm command, or one of
// npmConfigVars, that names a registry other than npmjs.org, a config file
// or a package by URL or git@host:path. Every word after the first that
// names one of them is read, whatever the subcommand, so options before it
// or a wrapper such as sudo -u npm does not hide a --registry, and one with
// no value counts. It counts for yarn, npx and pnpx, and for npm and pnpm
// unless their first word that is not an option is one of npmQueries with
// no option before it, which could take that word as its value. npm config
// set counts when it sets a registry. npx, pnpx and exec or dlx are read
// only up to the package they run, as npmArgs says, and the package is
// read next as a command.
func npmCustomRegistry(words []string) bool {
	if slices.ContainsFunc(words, func(w string) bool {
		k, v, ok := strings.Cut(w, "=")
		return ok && npmConfigVars.MatchString(k) && (!npmRegistryKey.MatchString(k[len("npm_config_"):]) || customNpmRegistry(v))
	}) {
		return true
	}
	for i := 0; i < len(words); i++ {
		if !slices.Contains(npmTools, filepath.Base(words[i])) {
			continue
		}
		args, run := npmArgs(words, i)
		if !run {
			return npmArgsCustom(filepath.Base(words[i]), args)
		}
		if slices.ContainsFunc(args, unknownWord) || npmArgsCustom(filepath.Base(words[i]), args) {
			return true
		}
		i += max(len(args)-1, 0)
	}
	return false
}

// npmRunValues are the options of npx and exec or dlx before the package
// they run that take the next word as their value.
var npmRunValues = []string{"-p", "--package", "-c", "--call", "-w", "--workspace", "--prefix", "--cache", "--tag", "--filter", "-F", "--dir", "-C"}

// npmArgs is the arguments of the npm, npx, yarn, pnpm or pnpx at
// words[i]. For npx, pnpx, and exec, x or dlx as the first word that is
// not an option, which report run, they stop at the package these run, or
// the word after --, past which the words are its own.
func npmArgs(words []string, i int) ([]string, bool) {
	tool, args := filepath.Base(words[i]), words[i+1:]
	start := 0
	if tool != "npx" && tool != "pnpx" {
		k := slices.IndexFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") })
		if k < 0 || !slices.Contains([]string{"exec", "x", "dlx"}, args[k]) {
			return args, false
		}
		start = k + 1
	}
	for j := start; j < len(args); j++ {
		switch a := args[j]; {
		case a == "--":
			return args[:min(j+2, len(args))], true
		case slices.Contains(npmRunValues, a) || npmRegistryFlag.MatchString(a) || npmConfigFlag.MatchString(a):
			j++
		case !strings.HasPrefix(a, "-"):
			return args[:j+1], true
		}
	}
	return args, true
}

func npmArgsCustom(tool string, args []string) bool {
	var sub []string
	custom, optionFirst := false, false
	for j := 0; j < len(args); j++ {
		w := args[j]
		k, v, ok := strings.Cut(w, "=")
		switch {
		case npmRegistryFlag.MatchString(k):
			if !ok {
				if j+1 >= len(args) {
					custom = true
					continue
				}
				j++
				v = args[j]
			}
			custom = custom || customNpmRegistry(v)
		case npmConfigFlag.MatchString(k):
			custom = true
			if !ok {
				j++
			}
		case strings.HasPrefix(w, "-"):
			optionFirst = optionFirst || len(sub) == 0
		case len(sub) > 0 && slices.Contains([]string{"config", "c", "set"}, sub[0]) && npmRegistryKey.MatchString(k):
			sub = append(sub, k)
			if !ok && j+1 < len(args) {
				j++
				v, ok = args[j], true
			}
			custom = custom || ok && customNpmRegistry(v)
		default:
			sub = append(sub, w)
			custom = custom || (strings.Contains(w, "://") || strings.HasPrefix(w, "git+")) && customNpmRegistry(w) || npmGitHost(w)
		}
	}
	if !custom {
		return false
	}
	switch {
	case tool == "yarn" || tool == "npx" || tool == "pnpx" || optionFirst || len(sub) == 0:
		return true
	case sub[0] == "audit":
		return slices.Contains(sub[1:], "fix")
	case sub[0] == "config" || sub[0] == "c":
		return slices.Contains(sub, "set") && slices.ContainsFunc(sub, npmRegistryKey.MatchString)
	case sub[0] == "set":
		return slices.ContainsFunc(sub, npmRegistryKey.MatchString)
	}
	return !slices.Contains(npmQueries, sub[0])
}

// npmGitHost reports a package spec that names a git repository as
// user@host:path, also behind an alias such as x@git@host:path. A word
// before the colon that is a spec type npm knows, such as npm: or file:,
// is not a host.
func npmGitHost(w string) bool {
	m := npmGitSpec.FindStringSubmatch(w)
	return m != nil && !slices.Contains([]string{"npm", "file", "link", "workspace", "github", "gitlab", "bitbucket", "gist", "git", "http", "https", "catalog", "jsr"}, m[1])
}

func customNpmRegistry(v string) bool {
	return !trustedURL(v, []string{"https"}, "registry.npmjs.org", "npmjs.org")
}

var scpRepo = regexp.MustCompile(`^(?:[^@/:]+@)?([^@/:]+):`)

// gitConfigRisk reports git config, given on the command line, written
// with git config or set through git's environment, that runs a command,
// loads more config or redirects a fetch: see gitRiskyKey. --config-env,
// --attr-source and --exec-path= count whatever their value, as do the
// GIT_CONFIG_* variables other than GIT_CONFIG_NOSYSTEM, and
// GIT_CONFIG_GLOBAL or GIT_CONFIG_SYSTEM set to anything but /dev/null.
// The first git whose arguments are read decides, as in untrustedClone.
func gitConfigRisk(words []string) bool {
	if slices.ContainsFunc(words, gitConfigVar) {
		return true
	}
	for g := 0; g < len(words); g++ {
		switch filepath.Base(words[g]) {
		case "git":
			j := g + 1
			for ; j < len(words) && strings.HasPrefix(words[j], "-"); j++ {
				name, _, _ := strings.Cut(words[j], "=")
				switch {
				case name == "--config-env" || name == "--attr-source" || strings.HasPrefix(words[j], "--exec-path="):
					return true
				case words[j] == "-c":
					if j+1 < len(words) && gitRiskyPair(words[j+1]) {
						return true
					}
					j++
				case slices.Contains([]string{"-C", "--git-dir", "--work-tree", "--namespace"}, words[j]):
					j++
				}
			}
			if j >= len(words) {
				return false
			}
			switch words[j] {
			case "clone":
				return gitCloneConfig(words[j+1:])
			case "config":
				return gitConfigWrite(words[j+1:])
			}
			g = j - 1
		case "git-clone":
			return gitCloneConfig(words[g+1:])
		case "git-config":
			return gitConfigWrite(words[g+1:])
		}
	}
	return false
}

func gitConfigVar(w string) bool {
	k, v, ok := strings.Cut(w, "=")
	k = strings.TrimSuffix(k, "+")
	switch {
	case k == "GIT_CONFIG_NOSYSTEM":
		return false
	case ok && (k == "GIT_CONFIG_GLOBAL" || k == "GIT_CONFIG_SYSTEM"):
		return v != "/dev/null"
	case strings.HasPrefix(k, "GIT_CONFIG"):
		return true
	case ok && k == "GIT_TEMPLATE_DIR":
		return v != ""
	}
	return ok && (k == "GIT_ATTR_SOURCE" || k == "GIT_EXEC_PATH")
}

// gitCloneConfig reports a risky -c or --config, or an abbreviation of it,
// among git clone's args.
func gitCloneConfig(args []string) bool {
	for j := 0; j < len(args); j++ {
		a := args[j]
		name, v, eq := strings.Cut(a, "=")
		switch {
		case a == "-c" || strings.HasPrefix(name, "--") && len(name) > 3 && strings.HasPrefix("--config", name) && !eq:
			if j+1 < len(args) && gitRiskyPair(args[j+1]) {
				return true
			}
			j++
		case strings.HasPrefix(name, "--") && len(name) > 3 && strings.HasPrefix("--config", name):
			if gitRiskyPair(v) {
				return true
			}
		case strings.HasPrefix(a, "-c") && !strings.HasPrefix(a, "--"):
			if gitRiskyPair(a[2:]) {
				return true
			}
		}
	}
	return false
}

// gitConfigWrite reports git config, or git config set, writing a risky
// key. A read, list, unset, rename or edit counts as no write.
func gitConfigWrite(args []string) bool {
	var pos []string
	for j := 0; j < len(args); j++ {
		a := args[j]
		switch {
		case strings.HasPrefix(a, "--get") || slices.Contains([]string{"-l", "--list", "-e", "--edit", "--unset", "--unset-all", "--remove-section", "--rename-section"}, a):
			return false
		case slices.Contains([]string{"-f", "--file", "--blob", "--type", "--default", "--comment", "--value"}, a):
			j++
		case !strings.HasPrefix(a, "-"):
			pos = append(pos, a)
		}
	}
	if len(pos) > 0 {
		switch pos[0] {
		case "set":
			pos = pos[1:]
		case "get", "list", "unset", "remove-section", "rename-section", "edit":
			return false
		}
	}
	if len(pos) < 2 {
		return false
	}
	return gitRiskyKey(pos[0], pos[1], true)
}

func gitRiskyPair(kv string) bool {
	k, v, ok := strings.Cut(kv, "=")
	return gitRiskyKey(k, v, ok)
}

var plainGitCommand = regexp.MustCompile(`^[\w.+-]*( -[\w=-]+)*$`)

// gitRiskyKey reports a config key that, set to value, runs a command,
// loads more config or redirects a fetch: an alias to a shell command
// (!...), an option or a subcommand the git signals read (clone, config,
// remote, submodule); url.*.insteadOf; include.path and includeIf.*.path;
// core.hooksPath other than /dev/null; a non-empty init.templateDir; and
// a command setting, such as core.pager, diff.external, credential.helper
// or a filter driver, whose value is more than one plain program name with
// options, so core.pager=cat or credential.helper=store do not count. A
// key or value the shell would still expand counts.
func gitRiskyKey(key, value string, known bool) bool {
	known = known && !strings.ContainsAny(value, "$`")
	k := strings.ToLower(key)
	section, _, _ := strings.Cut(k, ".")
	name := k[strings.LastIndexByte(k, '.')+1:]
	command := !known || !plainGitCommand.MatchString(value)
	switch {
	case strings.ContainsAny(k, "$`"):
		return true
	case section == "alias":
		f := strings.Fields(value)
		return !known || strings.HasPrefix(strings.TrimSpace(value), "!") || len(f) > 0 && (strings.HasPrefix(f[0], "-") || slices.Contains([]string{"clone", "config", "remote", "submodule"}, f[0]))
	case section == "url":
		return name == "insteadof" || name == "pushinsteadof"
	case section == "include" || section == "includeif":
		return name == "path"
	case k == "core.hookspath":
		return !known || value != "/dev/null"
	case k == "init.templatedir":
		return !known || value != ""
	case slices.Contains([]string{"core.fsmonitor", "core.pager", "core.editor", "core.gitproxy", "core.askpass", "sequence.editor", "diff.external", "credential.helper", "gpg.program"}, k),
		section == "pager",
		section == "filter" && (name == "clean" || name == "smudge" || name == "process"),
		section == "diff" && (name == "textconv" || name == "command"),
		section == "merge" && name == "driver":
		return command
	}
	return false
}

// untrustedClone reports a git clone, submodule add, remote add or remote
// set-url of anything but a GitHub, GitLab or Bitbucket URL, also through
// a git-core program such as /usr/lib/git-core/git-clone. A git before it,
// such as sudo -u git's user, does not hide it; the first one whose
// arguments are read decides, since they hold every later word.
func untrustedClone(words []string) bool {
	operand := 0
	for g := 0; g < len(words); g++ {
		b := filepath.Base(words[g])
		switch {
		case b == "git":
			j := gitSubcommand(words, g)
			if j >= len(words) {
				return false
			}
			if untrusted, read := untrustedRepos(words[j], words[j+1:]); read {
				return untrusted
			}
			g = j - 1
		case slices.Contains(gitRepoPrograms, b):
			args := words[g+1:]
			if b != "git-clone" {
				for operand = max(operand, g+1); operand < len(words) && strings.HasPrefix(words[operand], "-"); operand++ {
				}
				args = words[operand:]
			}
			if untrusted, read := untrustedRepos(strings.TrimPrefix(b, "git-"), args); read {
				return untrusted
			}
		}
	}
	return false
}

// gitSubcommand is the index of the subcommand of the git at words[g],
// past git's own options, len(words) for none.
func gitSubcommand(words []string, g int) int {
	j := g + 1
	for j < len(words) && strings.HasPrefix(words[j], "-") {
		switch words[j] {
		case "-c", "-C", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source":
			j++
		}
		j++
	}
	return j
}

// untrustedRepos reports git subcommand sub, given args, taking a
// repository from anything but a GitHub, GitLab or Bitbucket URL, each
// repository-like argument judged on its own host, or a clone given a
// template directory, whose hooks run on checkout from any host. A clone
// of a local path counts, a submodule or remote added from one does not.
// read reports whether sub is one whose arguments it reads.
func untrustedRepos(sub string, args []string) (untrusted, read bool) {
	switch sub {
	case "clone":
		if slices.ContainsFunc(args, func(a string) bool {
			name, _, _ := strings.Cut(a, "=")
			return len(name) > 3 && strings.HasPrefix("--template", name)
		}) {
			return true, true
		}
	case "submodule", "remote":
		k := slices.IndexFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") })
		if k < 0 || args[k] != "add" && (sub != "remote" || args[k] != "set-url") {
			return false, false
		}
		args = args[k+1:]
	default:
		return false, false
	}
	urls := 0
	for _, a := range args {
		var host string
		switch {
		case strings.HasPrefix(a, "-"):
			continue
		case strings.ContainsAny(a, "$`"):
			return true, true
		case strings.Contains(a, "://"):
			if !trustedURL(a, []string{"https", "ssh", "git+ssh", "ssh+git"}, "github.com", "gitlab.com", "bitbucket.org") {
				return true, true
			}
			urls++
			continue
		case scpRepo.MatchString(a):
			host = scpRepo.FindStringSubmatch(a)[1]
		default:
			continue
		}
		urls++
		switch strings.TrimSuffix(strings.ToLower(host), ".") {
		case "github.com", "gitlab.com", "bitbucket.org":
		default:
			return true, true
		}
	}
	return urls == 0 && sub == "clone", true
}

// unquotedCommand is cmd as its words read once the shell removes quotes
// and expands braces, its commands joined with | where a pipe feeds one and
// with ; elsewhere.
func unquotedCommand(gc *gateCache, cmd string) string {
	var b strings.Builder
	segs, _ := gc.parse(cmd, false)
	for i, seg := range segs {
		switch {
		case i == 0:
		case seg.feed == i-1:
			b.WriteString(" | ")
		default:
			b.WriteString("; ")
		}
		b.WriteString(strings.Join(seg.words, " "))
	}
	return b.String()
}

// captureWithheld is why a conversation may not run capture_command_output
// where commands cannot drop to an executor user.
const captureWithheld = "Blocked: command execution is not available in this setup. This ARTEX server cannot run commands as a separate unprivileged user, so chat conversations may not use capture_command_output. If the work needs a command run, tell the operator."

// captureTool runs a shell command like Bash, so the hook gates it the same
// way.
const captureTool = "mcp__" + builtinMCPName + "__capture_command_output"

// toolCall is a pending tool call the pre-tool-use hook reports.
type toolCall struct {
	Conversation string          `json:"-"`
	ToolName     string          `json:"tool_name"`
	ToolInput    json.RawMessage `json:"tool_input"`
	Cwd          string          `json:"cwd,omitempty"`

	decoded *decodedInput
}

// decodedInput holds a call's decoded JSON strings and unquoted shell
// command, so the rules of one call decode its input, up to 1 MiB, once.
type decodedInput struct {
	done        bool
	strs        []string
	unquoteDone bool
	unquoted    string
}

func (c toolCall) inputStrings() []string {
	if c.decoded == nil {
		return decodeInputStrings(c.ToolInput)
	}
	if !c.decoded.done {
		c.decoded.strs, c.decoded.done = decodeInputStrings(c.ToolInput), true
	}
	return c.decoded.strs
}

func (c toolCall) unquotedCommand(cmd string) string {
	if c.decoded == nil {
		return unquotedCommand(nil, cmd)
	}
	if !c.decoded.unquoteDone {
		c.decoded.unquoted, c.decoded.unquoteDone = unquotedCommand(nil, cmd), true
	}
	return c.decoded.unquoted
}

// command is the shell command of a Bash or capture_command_output call:
// the value of the input's command key, the last one when it repeats, as
// Claude Code's Bash and the tool's own decoding read it.
func (c toolCall) command() string {
	if c.ToolName != "Bash" && c.ToolName != captureTool {
		return ""
	}
	var in map[string]json.RawMessage
	_ = json.Unmarshal(c.ToolInput, &in)
	var cmd string
	_ = json.Unmarshal(in["command"], &cmd)
	return cmd
}

// ambiguousKeys are two keys of an ARTEX tool's input that differ only in
// case, or for a shell tool command and a key that is command in another
// case, such as COMMAND. Go decodes keys case-insensitively, so an ARTEX
// tool could run with either value.
func (c toolCall) ambiguousKeys() (string, string, bool) {
	seen := map[string]string{}
	if c.ToolName == "Bash" || c.ToolName == captureTool {
		seen["command"] = "command"
	}
	var in map[string]json.RawMessage
	_ = json.Unmarshal(c.ToolInput, &in)
	for _, k := range slices.Sorted(maps.Keys(in)) {
		// Both ways, so that a letter such as the Kelvin sign folds too.
		folded := strings.ToLower(strings.ToUpper(k))
		if c.ToolName == "Bash" && folded != "command" {
			continue
		}
		if first, ok := seen[folded]; ok && first != k {
			return first, k, true
		}
		seen[folded] = k
	}
	return "", "", false
}

// ruleMatches reports whether an enabled rule applies to the call. A
// tool_name pattern is a glob on the tool name; an input pattern is a
// substring of a shell command, or of any other tool's JSON input or one of
// the decoded strings in it, since JSON escapes a quote, backslash or
// newline the pattern holds as written. A deny or ask input rule also
// matches the shell command with its words unquoted, so r\m -rf meets
// rm -rf; an allow rule matches the raw text only. A risk pattern is the
// lowest shell risk level it covers; a signal pattern is a comma-separated
// list of risk signal names, any of which the command matches.
func ruleMatches(rule InterceptRule, call toolCall, risk *RiskReport) bool {
	if !rule.Enabled {
		return false
	}
	switch rule.Scope {
	case "tool_name":
		ok, err := path.Match(rule.Pattern, call.ToolName)
		return err == nil && ok
	case "input":
		if cmd := call.command(); cmd != "" {
			return strings.Contains(cmd, rule.Pattern) || rule.Action != "allow" && strings.Contains(call.unquotedCommand(cmd), rule.Pattern)
		}
		return strings.Contains(string(call.ToolInput), rule.Pattern) || slices.ContainsFunc(call.inputStrings(), func(s string) bool {
			return strings.Contains(s, rule.Pattern)
		})
	case "risk":
		return risk != nil && riskRank(risk.Level) >= riskRank(rule.Pattern)
	case "signal":
		return risk != nil && slices.ContainsFunc(strings.Split(rule.Pattern, ","), func(name string) bool {
			return slices.Contains(risk.Signals, strings.TrimSpace(name))
		})
	}
	return false
}

// decodeInputStrings returns every string in the JSON input, keys and
// values.
var decodeInputStrings = func(input json.RawMessage) []string {
	var out []string
	dec := json.NewDecoder(bytes.NewReader(input))
	for {
		tok, err := dec.Token()
		if err != nil {
			return out
		}
		if s, ok := tok.(string); ok {
			out = append(out, s)
		}
	}
}

// evaluateRules returns the strictest action of the rules that match, deny
// over ask over allow, and the rule that set it; allow with no rule when
// none matches.
func evaluateRules(rules []InterceptRule, call toolCall, risk *RiskReport) (string, *InterceptRule) {
	rank := map[string]int{"allow": 0, "ask": 1, "deny": 2}
	action := "allow"
	var by *InterceptRule
	if call.decoded == nil {
		call.decoded = &decodedInput{}
	}
	for i := range rules {
		if !ruleMatches(rules[i], call, risk) {
			continue
		}
		if by == nil || rank[rules[i].Action] > rank[action] {
			action, by = rules[i].Action, &rules[i]
		}
	}
	return action, by
}

// agentRule names r to the agent, without the pattern it would have to
// avoid.
func agentRule(r *InterceptRule) string {
	if r.Description != "" {
		return fmt.Sprintf("the intercept rule %q", r.Description)
	}
	return "an intercept rule"
}

func ruleLabel(r *InterceptRule) string {
	if r.Description != "" {
		return fmt.Sprintf("%q", r.Description)
	}
	return fmt.Sprintf("%s %q", r.Scope, r.Pattern)
}

// DefaultApprovalTimeout is how long a tool call waits for an operator's
// decision before it is denied.
const DefaultApprovalTimeout = 5 * time.Minute

// What a call may cost while it waits: maxInputDepth is how deep any call's
// input may nest, far past what a tool takes, maxHeldInput how much of it is
// held, and maxWaiting how many calls are held at a time, maxWaitingEach
// of them for one conversation.
const (
	maxInputDepth  = 100
	maxHeldInput   = 256 << 10
	maxWaiting     = 50
	maxWaitingEach = 20
)

var tooDeep = fmt.Sprintf("Blocked: this call's input nests objects or arrays more than %d deep, which no tool takes. Send only the arguments in the tool's schema.", maxInputDepth)

// approvalWaiters wakes tool calls waiting on an approval.
type approvalWaiters struct {
	mu            sync.Mutex
	ch            map[string]chan string
	conversations map[string]string
	deadlines     map[string]time.Time
	calls         map[string]*waitingCall
}

// waitingCall is a tool call held for approval: the files it uses, and
// ended, closed once it is answered and its approval's record is final.
type waitingCall struct {
	files []ApprovalFile
	ended chan struct{}
}

var (
	errWaitingAll  = fmt.Errorf("%d calls already wait for one, the most ARTEX holds at a time", maxWaiting)
	errWaitingEach = fmt.Errorf("%d calls of this conversation already wait for one, the most ARTEX holds for a conversation", maxWaitingEach)
)

// add is the channel the decision on id arrives on. It fails when as many
// calls wait already as may, in all or for conversation.
func (w *approvalWaiters) add(id, conversation string, deadline time.Time) (chan string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.ch) >= maxWaiting {
		return nil, errWaitingAll
	}
	own := 0
	for _, c := range w.conversations {
		if c == conversation {
			own++
		}
	}
	if own >= maxWaitingEach {
		return nil, errWaitingEach
	}
	if w.ch == nil {
		w.ch = map[string]chan string{}
		w.conversations = map[string]string{}
		w.deadlines = map[string]time.Time{}
		w.calls = map[string]*waitingCall{}
	}
	c := make(chan string, 1)
	w.ch[id] = c
	w.conversations[id] = conversation
	w.deadlines[id] = deadline
	return c, nil
}

func (w *approvalWaiters) remove(id string) {
	w.mu.Lock()
	delete(w.ch, id)
	delete(w.conversations, id)
	delete(w.deadlines, id)
	if c := w.calls[id]; c != nil {
		close(c.ended)
		delete(w.calls, id)
	}
	w.mu.Unlock()
}

// hold sets the files of the call waiting on id.
func (w *approvalWaiters) hold(id string, files []ApprovalFile) {
	w.mu.Lock()
	w.calls[id] = &waitingCall{files: files, ended: make(chan struct{})}
	w.mu.Unlock()
}

// call is the call hold set for id, or nil.
func (w *approvalWaiters) call(id string) *waitingCall {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.calls[id]
}

func (w *approvalWaiters) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.ch)
}

func (w *approvalWaiters) waiting(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ch[id] != nil
}

// deadline is when the wait for id ends, and whether anything still waits.
func (w *approvalWaiters) deadline(id string) (time.Time, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	d, ok := w.deadlines[id]
	return d, ok
}

func (w *approvalWaiters) notify(id, status string) {
	w.mu.Lock()
	c := w.ch[id]
	w.mu.Unlock()
	if c != nil {
		select {
		case c <- status:
		default:
		}
	}
}

type hookDecision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

func deny(reason string) hookDecision { return hookDecision{Decision: "deny", Reason: reason} }

// RunnerHookHandler answers the chat conversations' PreToolUse hook: POST
// {"tool_name", "tool_input", "cwd"} with a conversation's hook token
// returns {"decision": "allow"|"deny", "reason"} for a call of the
// conversation the token was issued to. A Bash, WebSearch or WebFetch call,
// or an ARTEX tool call that is not read-only, must pass the usage gate, and
// a shell command, from Bash or capture_command_output, must name only
// in-scope targets; then the intercept rules apply, and a call they mark ask
// waits for the operator's decision.
func (a *API) RunnerHookHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		runner, ok := a.runner.(*Runner)
		if !ok || runner.hookKey == nil {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		conversation, ok := runner.hookConversation(r.Header.Get(scopeTokenHdr))
		if !ok {
			slog.Warn("runner hook: refused a hook token")
			writeError(w, http.StatusUnauthorized, "the server refused this conversation's hook token, as it does for one from before a restart. "+notScope+"No call of this turn can run and trying again does not help: stop and tell the operator, who can stop the conversation and send it a new message.")
			return
		}
		var call toolCall
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxHookCall)).Decode(&call)
		if size := (*http.MaxBytesError)(nil); errors.As(err, &size) {
			writeJSON(w, http.StatusOK, deny("Blocked: ARTEX could not check this call: "+HookCallTooLarge))
			return
		}
		if err != nil || call.ToolName == "" {
			writeError(w, http.StatusBadRequest, "the server could not read the call the hook sent. "+notScope+"Trying again does not help: stop and tell the operator.")
			return
		}
		call.Conversation = conversation
		d, err := a.checkToolCall(r.Context(), runner, call)
		if err != nil {
			slog.Error("runner hook", "tool", call.ToolName, "err", err)
			a.noteStateFile(conversation, err)
			status, msg := hookFailure(err)
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, d)
	})
}

// checkToolCall is decideToolCall with a panic returned as errHookPanic.
func (a *API) checkToolCall(ctx context.Context, runner *Runner, call toolCall) (d hookDecision, err error) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("runner hook: panic in the check", "tool", call.ToolName, "conversation", call.Conversation, "panic", p, "stack", string(debug.Stack()))
			d, err = hookDecision{}, errHookPanic
		}
	}()
	return a.decideToolCall(ctx, runner, call)
}

func (a *API) decideToolCall(ctx context.Context, runner *Runner, call toolCall) (hookDecision, error) {
	var risk *RiskReport
	var held heldFiles
	if depth := inputDepth(call.ToolInput); depth > maxInputDepth {
		return deny(tooDeep), nil
	}
	if msg := withheld(runner.shell, call.ToolName); msg != "" {
		return deny(msg), nil
	}
	switch {
	case call.ToolName == "Bash", call.ToolName == "WebSearch", call.ToolName == "WebFetch", a.changesState(call.ToolName):
		if msg := runner.usageGate(ctx, call.Conversation); msg != "" {
			return deny(msg), nil
		}
	}
	if call.ToolName == "Bash" || strings.HasPrefix(call.ToolName, "mcp__"+builtinMCPName+"__") {
		if one, other, ok := call.ambiguousKeys(); ok {
			return deny(fmt.Sprintf("Blocked: this call's input has more than one key that reads as %s, differing only in case (%q). Send the argument once, as the tool's schema writes it.", one, other)), nil
		}
	}
	if ws, ok, err := a.shellWorkspace(runner, call); ok {
		if err != nil {
			slog.Warn("runner hook: conversation workspace", "conversation", call.Conversation, "err", err)
			return deny("Blocked by the ARTEX scope gate: it could not set up the checks for this conversation's workspace, so it runs no shell command for it. Ask the operator to check the server log."), nil
		}
		msg, checked, err := checkCommand(ctx, a.store, a.taskID, call.command(), ws)
		if err != nil {
			return hookDecision{}, err
		}
		if msg != "" {
			return deny(a.adviseServed(ctx, msg)), nil
		}
		risk, held = &checked.risk, checked.held
	}
	interceptMu.Lock()
	rules, err := a.loadRules()
	interceptMu.Unlock()
	if err != nil {
		return hookDecision{}, err
	}
	a.stateFiles.clear(call.Conversation, interceptRulesPath)
	action, rule := evaluateRules(rules, call, risk)
	switch action {
	case "deny":
		return deny("Denied by the operator through " + agentRule(rule) + ", so this call never runs. Do not repeat it; if the work needs it, tell the operator, who can change the rule on the web UI Intercept page."), nil
	case "ask":
		if n := len(call.ToolInput); n > maxHeldInput {
			return deny(fmt.Sprintf("Not run: this call needs the operator's approval, and its input takes %d KiB, more than the %d KiB an operator can be asked to read. Split the work into smaller calls, or put long content in a file that the call names.", (n+1023)>>10, maxHeldInput>>10)), nil
		}
		defer runner.busy(call.Conversation)()
		return a.awaitApproval(ctx, runner, call, rule, risk, held)
	}
	return hookDecision{Decision: "allow"}, nil
}

// withheld is why a conversation with shell may never use tool, or empty.
func withheld(shell ShellConfig, tool string) string {
	switch {
	case tool == "Monitor" || tool == "PowerShell":
		if !shell.Enabled {
			return "Blocked: chat conversations may not run shell commands through " + tool + ", and this server gives them no Bash tool (ARTEX_CHAT_SHELL)."
		}
		msg := "Blocked: chat conversations run shell commands only through Bash, where the ARTEX scope gate checks them."
		if tool == "Monitor" {
			msg += " Use Bash, with run_in_background for a long-running command."
		}
		return msg
	case tool == "Bash" && !shell.Enabled:
		return "Blocked: this server gives chat conversations no Bash tool (ARTEX_CHAT_SHELL)."
	case tool == captureTool && !shell.Capture:
		return captureWithheld
	}
	return ""
}

// shellWorkspace is where call runs a shell command, when it runs one, or
// why the gate cannot tell.
func (a *API) shellWorkspace(runner *Runner, call toolCall) (Workspace, bool, error) {
	switch call.ToolName {
	case "Bash":
		ws, err := runner.commandWorkspace(call.Conversation, call.Cwd)
		ws.Caller = "chat/" + call.Conversation
		return ws, true, err
	case captureTool:
		ws := captureWorkspace(a.captureExec)
		ws.Caller = "chat/" + call.Conversation
		return ws, true, nil
	}
	return Workspace{}, false, nil
}

// checkedCommand is what the gate found for a command it let through.
type checkedCommand struct {
	risk RiskReport
	held heldFiles
}

const scopeAdvice = "ask the operator to approve them on the web UI Scope page, or add them with add_task_scope and wait for approval."

// adviseServed replaces the scopeAdvice in msg while tool calls work on
// another engagement than the one chat commands are checked against:
// add_task_scope then adds to a scope this check does not read.
func (a *API) adviseServed(ctx context.Context, msg string) string {
	if a.activeEng == nil {
		return msg
	}
	active := a.activeEng()
	refusal, ok := strings.CutSuffix(msg, scopeAdvice)
	if !ok || active == a.taskID {
		return msg
	}
	return refusal + fmt.Sprintf("chat commands are checked against engagement %d, which serve started with, while add_task_scope adds to engagement %d, the active one, and does not help here. "+
		"Ask the operator to add the targets to engagement %d on the web UI Scope page, or to %s.", a.taskID, active, a.taskID, restartServeOn(ctx, a.store, active))
}

// adviseCapture replaces the scopeAdvice in msg, the refusal of a command
// checked against engagement taskID, when serve started with another one:
// the operator cannot approve taskID's entries there.
func adviseCapture(ctx context.Context, store tools.Store, msg string, taskID, served int64) string {
	refusal, ok := strings.CutSuffix(msg, scopeAdvice)
	if !ok || served <= 0 || taskID == served {
		return msg
	}
	return refusal + fmt.Sprintf("this command is checked against engagement %d, the active one, within the scope of engagement %d, which serve started with. "+
		"The web UI Scope page shows only engagement %d, so what add_task_scope adds to engagement %d cannot be approved there. Ask the operator to %s.",
		taskID, served, served, taskID, restartServeOn(ctx, store, taskID))
}

func restartServeOn(ctx context.Context, store tools.Store, taskID int64) string {
	eng, err := store.GetEngagement(ctx, taskID)
	if err != nil || eng == nil {
		return fmt.Sprintf("set task_id and exploration_id in .artex.json to those of engagement %d and restart serve", taskID)
	}
	return tools.RestartServeOn(taskID, eng.ExplorationID)
}

// checkCommand runs the chat shell's scope gate on cmd, a shell command run
// in ws: it returns why the command may not run, empty when it may, and
// what it found.
func checkCommand(ctx context.Context, store tools.Store, taskID int64, cmd string, ws Workspace) (string, checkedCommand, error) {
	gctx, cancel := context.WithTimeout(ctx, gateTimeout)
	defer cancel()
	gctx, stop := context.WithCancelCause(gctx)
	defer stop(nil)
	var lookup time.Duration
	failed := func(err error) (string, checkedCommand, error) {
		if ctx.Err() == nil && (errors.Is(err, errGateBusy) || errors.Is(context.Cause(gctx), errGateBusy)) {
			return "Not checked: the ARTEX server is busy with other command checks, so this command was not run. This is not a scope decision, and the command needs no change. Run it again in a few seconds; one command at a time, with shorter scripts, is checked sooner.", checkedCommand{}, nil
		}
		if ctx.Err() == nil && (gctx.Err() != nil || errors.Is(err, context.DeadlineExceeded)) {
			if lookup > gateTimeout/2 {
				slog.Error("scope gate: the scope lookup took too long", "took", lookup, "limit", gateTimeout, "err", err)
				return fmt.Sprintf("Blocked by the ARTEX scope gate: the server could not read the engagement scope within %v, so this command was not checked. This is a server problem, not a scope decision, and the command needs no change. Run it once more shortly; if that fails too, stop and tell the operator that the database is slow or not answering.", gateTimeout), checkedCommand{}, nil
			}
			return fmt.Sprintf("Blocked by the ARTEX scope gate: checking this command took longer than %v, the most the gate spends on one command. This is not a scope decision. The same command most likely takes as long again. Split it into smaller commands, with smaller scripts.", gateTimeout), checkedCommand{}, nil
		}
		return "", checkedCommand{}, err
	}
	leave, err := gateChecks.enter(gctx, stop, ws.Caller)
	if err != nil {
		return failed(err)
	}
	defer func() { leave() }()
	sc := newShellCommand(gctx, cmd, ws)
	if sc.err != nil {
		return failed(sc.err)
	}
	if msg := sc.denial(); msg != "" {
		return msg, checkedCommand{}, nil
	}
	if msg, err := sc.secondReading(); err != nil {
		return failed(err)
	} else if msg != "" {
		return msg, checkedCommand{}, nil
	}
	targets := sc.targets()
	if len(targets) > maxScopeTargets {
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command and the scripts it runs name more than %d distinct targets, the most it checks for one command. Split the work into smaller commands.", maxScopeTargets), checkedCommand{}, nil
	}
	leave()
	start := time.Now()
	checks, err := store.CheckScope(gctx, taskID, targets)
	lookup = time.Since(start)
	if err != nil {
		return failed(err)
	}
	var denied, lists []string
	for i, c := range checks {
		if c.InScope {
			continue
		}
		if l, ok := sc.folded[targets[i]]; ok {
			lists = append(lists, fmt.Sprintf("%s holds %d addresses, from %s", l.file, l.count, strings.Replace(targets[i], "-", " to ", 1)))
			continue
		}
		// A host carrying one of this engagement's own minted correlation
		// subdomains is the agent's out-of-band listener, not a target: allow
		// it so a payload can plant it, though it is not in the approved scope.
		if minted, err := store.OOBHostMinted(gctx, taskID, targets[i]); err != nil {
			return failed(err)
		} else if minted {
			continue
		}
		denied = append(denied, fmt.Sprintf("%s (%s)", shownName(targets[i]), c.Reason))
	}
	if len(lists) > 0 {
		msg := fmt.Sprintf("Blocked by the ARTEX scope gate: %s. A list of more than %d addresses is checked as one range from the lowest to the highest, and that range does not lie wholly inside the approved scope. Split the list into files of at most %d targets, or by the ranges the scope covers.", strings.Join(lists, "; "), maxScopeTargets, maxScopeTargets)
		if len(denied) > 0 {
			msg += " Also not in scope: " + strings.Join(denied, "; ") + "."
		}
		return msg, checkedCommand{}, nil
	}
	if len(denied) > 0 {
		return "Blocked by the ARTEX scope gate: " + strings.Join(denied, "; ") +
			". Only targets in the approved engagement scope may be named; " + scopeAdvice, checkedCommand{}, nil
	}
	if leave, err = gateChecks.enter(gctx, stop, ws.Caller); err != nil {
		leave = func() {}
		return failed(err)
	}
	if err := gctx.Err(); err != nil {
		return failed(err)
	}
	checked := checkedCommand{sc.risk(), sc.held()}
	if err := gctx.Err(); err != nil {
		return failed(err)
	}
	return "", checked, nil
}

// gateTimeout bounds one command's check, which otherwise runs as long as
// the hook request does; a check past it blocks the command.
var gateTimeout = 15 * time.Second

// denial is why the gate cannot check sc, or empty.
func (sc shellCommand) denial() string {
	switch {
	case sc.wideGlob:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: a wildcard this command uses to name scripts or ssh config files matches more than %d files in one directory, or is longer than %d KiB, the most the gate reads. Name the files, or use a narrower pattern.", maxGlobMatches, maxGlobPattern>>10)
	case sc.tooManyReads:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command runs or names more than %d scripts, script directories and config files, or more than %d MiB of them, the most it reads for one command. Split the work into smaller commands.", maxGateReads, maxGateBytes>>20)
	case sc.skipped:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: the directories this command goes to hold more than %d of the files it names, or more than %d MiB of them, or it names too many to look for in each, the most the gate checks for one command. Split the work into smaller commands.", maxExtraReads, maxGateBytes>>20)
	case sc.tooManyConfigCommands:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: the config files this command uses have their tools run more than %d command lines, the most the gate checks for one command. Use config files with fewer exec plugins, cmd-path auth providers, credential_process values or aliases.", maxConfigCommands)
	case sc.cfgUnreadable != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command uses the config file or the kubectl server %s, which the gate could not read to check the hosts (a server given by a variable or a substitution, or a file larger than 1 MiB, not a regular file, not readable, a kubeconfig or helm repository config that is not YAML, a kubeconfig that names a server with no host, a YAML file with a %%TAG directive or whose aliases, repeated keys or nested fields make it much longer to read than it is, a path built with a shell expansion the gate does not resolve, or a file this command writes before the tool reads it). Use a readable config file of at most 1 MiB that already exists, named by a plain path, or none, and write a server's address out.", shownName(sc.cfgUnreadable))
	case sc.unbalanced:
		return "Blocked by the ARTEX scope gate: this command leaves a quote, a substitution, an expansion or a heredoc open, or uses one that shells read in different ways, at " + sc.unbalancedAt + ", so the gate cannot tell where its commands start and end. Close it, or write it more plainly: $(...) for backticks, no quotes nested in \"${...}\" or $((...)), \\x27 for \\' in $'...', and a heredoc closed before the ) of the substitution it is in; $((...)) or let for a (( )) with << or with words that no operator joins, > file 2>&1 at the end for &> file, and quotes around the word case or in where it is only text. Then run the command again."
	case sc.manySegments:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command, or a command line or script in it, runs more than %d commands. Split the work into smaller commands.", maxSegments)
	case sc.usesParallel:
		return "Blocked by the ARTEX scope gate: the scope check does not read GNU parallel, so it blocks one that runs a network tool, a shell or a script, logs in to a host, has a placeholder in quotes or no command, or takes an option the check does not know. Use xargs, as in xargs -a hosts.txt -P 10 -I{} nmap -sV {}, or a loop, as in while read -r h; do nmap -sV \"$h\" & done < hosts.txt; wait. Running a local program on files, as in parallel gzip ::: *.log, still works."
	case sc.feedUnread != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it does not read %s, in a command where xargs gives words to a network tool, a shell or a script. It reads xargs with -n, -L 1, -P, -I, -r, -t, -0, -d '\\n' and -a, fed by a readable file, echo or printf, when each word is one plain host, port or path, or stands in a URL's path or an option such as curl -d. Otherwise loop over the list in the command itself (while read -r h; do nmap \"$h\"; done < hosts.txt), or run a script that names its host file in such a loop.", sc.feedUnread)
	case sc.sshLimited:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: the %% tokens in this command's ssh options, such as HostName=%%h.box.htb, make a host name of more than %d bytes or more than %d KiB of text in all, or stand for more than %d hosts, the most the gate reads for one command. Write the hosts out, or use one command for each.", maxFedHost, maxSSHText>>10, maxScopeTargets)
	case sc.listTwice != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command names the target list %s more than once, or names it in a way the gate cannot follow, so it may change the list before the tool reads it. Use one command for each tool that reads the list, and write the list in an earlier one.", shownName(sc.listTwice))
	case sc.hostsLimited != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command goes past what the gate reads for one command: %s. Split or simplify the command, and write curl URLs out plainly.", sc.hostsLimited)
	case sc.sourceOption != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it does not read %s after source or ., which shells take as an option or as a file, and bash 5.3 looks for the file elsewhere with -p. Name the file by its path and nothing before it, as in source ./env.sh.", shown(sc.sourceOption))
	case sc.sourceUnsure != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it cannot tell which file named %s this command sources. Shells look for a name without a slash in the directories of PATH first, and PATH may change here. Name the file by its path, as in source ./env.sh.", shownName(sc.sourceUnsure))
	case sc.unreadNote:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command gives %s to a program that may run what is in it, and the gate cannot check it: %s cannot be read, is not a text file or is larger than 1 MiB. Keep it a text file of at most 1 MiB.", shownName(sc.unreadScript), shownName(sc.unreadPath))
	case strings.Contains(sc.unreadScript, "$"):
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command runs %s, whose name holds a $ as a variable or a substitution does, so the gate cannot tell which file to check. Name the file by a plain path. To run what a command prints, write that to a file in the workspace in one call and run the file in the next.", shown(sc.unreadScript))
	case sc.unreadScript != "" && sc.full:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command runs %s, which is not in the directory it starts in (%s), and goes to more than the %d other directories the gate looks in. Split it into smaller commands, or name the script by its absolute path.", shownName(sc.unreadScript), shownName(sc.unreadPath), maxVisited-1)
	case sc.unreadScript != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command runs %s, which the gate cannot check: %s does not exist yet, cannot be read, is not a text file or is larger than 1 MiB. Create a script in one command and run it in a later one, and keep it a text file of at most 1 MiB.", shownName(sc.unreadScript), shownName(sc.unreadPath))
	case sc.scriptTwice != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command runs %s and names it elsewhere too, where it may write it before, so the gate cannot check the text that runs. Write the file in one call and run it in the next, or keep other uses of its name out of this command.", shownName(sc.scriptTwice))
	case sc.substUnread != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it does not read %s, built from a command substitution or a variable it cannot resolve or put into the text of another shell, such as one whose value holds a &. Write the commands to a file in the workspace and run it with bash <file> in a later call, so the gate can check it.", sc.substUnread)
	case strings.HasPrefix(sc.unknownRun, unknownOperand):
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it cannot tell whether %s of env, sudo or doas sets a variable or names the program to run. Write it out in the command. To give a program the variables of a file, source the file first, as in set -a; . ./.env; set +a; cmd.", sc.unknownRun)
	case sc.unknownRun != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it does not know the program %s, %s", sc.unknownRun, runCause(sc.unknownRun))
	case sc.unknownList != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it does not know the array list that starts with %s, whose words some shells run as a command. Write mapfile -t arr < <(ls) for arr=($(ls)), and arr=(\"$x\") for arr=($x).", sc.unknownList)
	case sc.stdinUnread != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it cannot read %s. A script or a list of hosts may come from a readable file, echo, printf, a here-string or a heredoc, but not from a program's output, a group, a substitution or a variable. Write it to a file in the workspace and use the file in a later call (bash x.sh, nmap -iL hosts.txt).", sc.stdinUnread)
	case sc.unreadHelper != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it cannot read the script %s, which ssh, rsync or git runs here, as through ProxyCommand or GIT_SSH. Create it in an earlier call as a text file of at most 1 MiB, and name it by a plain path.", sc.unreadHelper)
	case strings.HasPrefix(sc.unreadConfig, unreadSSHConfig):
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it cannot tell or read %s, which may send the connection to another host. Create it in an earlier call as a regular file of at most 1 MiB, and name it by a plain path, as in ssh -F ./ssh.cfg.", sc.unreadConfig)
	case sc.unreadConfig != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: %s makes a program run commands, or read hosts or options from a source the gate does not check. Write the commands, options and hosts in the command itself.", sc.unreadConfig)
	case sc.unquoted != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: %s has no double quotes around it, so the shell may split it into more words or match it against file names, and another word may then be a host. Quote it, as in -o \"$OUT\".", sc.unquoted)
	case sc.sshToken != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it does not read %s of an ssh option. It reads %%h and %%n in a host, and also %%p and %%r@ in a command such as ProxyCommand. Write the host or the user out.", sc.sshToken)
	case sc.splitsOdd:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it cannot know %s before the command runs, because IFS is set here, and shells then split a variable's value into words in different ways. Leave the IFS line out (IFS= before the read of a while loop may stay), or write the host itself where the tool runs.", sc.unknownHost)
	case argHostRef.MatchString(sc.unknownHost):
		advice := "Call the script with the host written out, or have the script itself name the file of hosts and loop over it (while read -r h; do ...; done < hosts.txt); a file given to the script as an argument or on standard input is not read."
		if functionDef.MatchString(strings.Join(sc.lines, "\n")) || slices.ContainsFunc(sc.scripts, func(s gateScript) bool { return s.shell && functionDef.MatchString(s.text) }) {
			advice = "Run the tool outside the function, with the host written out or in a loop over the file of hosts (while read -r h; do ...; done < hosts.txt)."
		}
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it cannot know %s before the command runs. It reads a script's $1 to $9 from each call of the script, but not when xargs adds them, a variable or a glob holds them, or shift, set or a function in the script changes them. %s", sc.unknownHost, advice)
	case sc.unknownHost != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: it cannot know %s before the command runs. It reads a host written out, $(cat file), and a variable given a literal value earlier in the same command, but not another substitution, a glob, a ${...} operation, or a variable from read, the environment or an earlier command. Write the host itself, or assign it literally earlier in the same command (T=box.htb; curl http://$T/). For many hosts, loop over their file: while read -r h; do nmap \"$h\"; done < hosts.txt.", sc.unknownHost)
	}
	return ""
}

// captureWorkspace is where a capture_command_output command runs per ec:
// in the server's directory, which is also its HOME when it drops to ec's
// ids, and else with the server's own HOME.
func captureWorkspace(ec tools.ExecConfig) Workspace {
	ws := Workspace{Drop: ec.Drop, UID: ec.UID, GID: ec.GID, Proxies: ec.Proxies}
	if !ec.Drop {
		ws.Home = os.Getenv("HOME")
	}
	if wd, err := os.Getwd(); err == nil {
		if wd, err := filepath.EvalSymlinks(wd); err == nil {
			ws.Root, ws.Cwd = wd, wd
		}
	}
	return ws
}

// CaptureGate is the scope gate of capture_command_output commands run per
// ec, for tools.ExecConfig.Gate.
func CaptureGate(ec tools.ExecConfig) tools.CommandGate {
	return func(ctx context.Context, store tools.Store, taskID int64, cmd string) (string, error) {
		ws := captureWorkspace(ec)
		ws.Caller = cmp.Or(tools.IdentityName(ctx), tools.SessionID(ctx))
		msg, _, err := checkCommand(ctx, store, taskID, cmd, ws)
		return adviseCapture(ctx, store, msg, taskID, ec.ServeTaskID), err
	}
}

// changesState reports whether tool is an ARTEX tool the catalog does not
// mark read-only. One missing from the catalog counts as changing state.
func (a *API) changesState(tool string) bool {
	name, ok := strings.CutPrefix(tool, "mcp__"+builtinMCPName+"__")
	if !ok {
		return false
	}
	for _, t := range a.toolList {
		if t.Name == name {
			return !t.ReadOnly
		}
	}
	if readOnly, ok := a.gateTools[name]; ok {
		return !readOnly
	}
	return true
}

// awaitApproval queues the call for the operator, shows it in the
// conversation, and waits for the decision, the approval timeout, or the
// end of the conversation's process, which a hold or a stop brings about.
// When the hook goes away first, nothing here says whether the call ran, and
// the approval ends as unknown. An approved call is still denied when a file
// of held changed since the gate read it, or when reading them again fails
// or takes longer than gateTimeout; that comes last, to leave as little time
// as possible to change them before the call runs.
func (a *API) awaitApproval(ctx context.Context, runner *Runner, call toolCall, rule *InterceptRule, risk *RiskReport, held heldFiles) (hookDecision, error) {
	done := runner.processDone(call.Conversation)
	timeout := a.approvalTimeout
	if timeout <= 0 {
		timeout = DefaultApprovalTimeout
	}
	now := time.Now()
	deadline := now.Add(timeout)
	ap := Approval{
		ID:             newInterceptID("a"),
		ConversationID: call.Conversation,
		ToolName:       call.ToolName,
		ToolInput:      call.ToolInput,
		RuleID:         rule.ID,
		Risk:           risk,
		Dir:            held.ws.Cwd,
		Files:          held.files,
		Notes:          held.notes,
		Unread:         held.unread,
		SameName:       held.sameName,
		Status:         "pending",
		CreatedAt:      now.UTC(),
		ExpiresAt:      deadline.UTC(),
	}
	wake, err := a.approvals.add(ap.ID, call.Conversation, deadline)
	if err != nil {
		return deny(fmt.Sprintf("Not run: this call needs the operator's approval, and %v. Wait until the operator has decided some of them, then make the call again.", err)), nil
	}
	a.approvals.hold(ap.ID, held.files)
	defer func() {
		a.approvals.remove(ap.ID)
		a.Broadcast("approval_closed", map[string]string{"id": ap.ID})
	}()
	interceptMu.Lock()
	list, err := a.loadApprovals()
	if err == nil {
		list = append(list, ap)
		err = a.saveApprovals(list)
	}
	interceptMu.Unlock()
	if err != nil {
		return hookDecision{}, err
	}
	a.stateFiles.clear(call.Conversation, approvalsPath)
	if payload, err := json.Marshal(ap); err == nil {
		a.hub.Publish(approvalsTopic, payload)
	}
	a.Broadcast("approval_requested", ap)
	if call.Conversation != "" && a.chat != nil {
		emitChatEvent(a.chat, a.hub, call.Conversation, ChatEvent{
			Kind:     ChatKindApproval,
			Text:     "Waiting for the operator to approve this " + call.ToolName + " call (rule " + ruleLabel(rule) + ").",
			Approval: &ChatApproval{ID: ap.ID, ToolName: call.ToolName, Input: call.ToolInput, Rule: ruleLabel(rule), Risk: risk, Dir: held.ws.Cwd, Files: held.files, Notes: held.notes, Unread: held.unread, SameName: held.sameName},
		})
	}
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	stopped := func() (hookDecision, error) {
		a.closeApproval(ap.ID, "expired", "stopped", "pending", "approved")
		return deny("The conversation was stopped while this " + call.ToolName + " call waited for approval."), nil
	}
	disconnected := func() (hookDecision, error) {
		if runner.stopping(call.Conversation) {
			return stopped()
		}
		a.closeApproval(ap.ID, "unknown", "disconnected", "pending", "approved")
		return deny("The approval request was abandoned."), nil
	}
	decided := func(status string) (hookDecision, error) {
		if status != "approved" {
			return deny("The operator denied this " + call.ToolName + " call, which " + agentRule(rule) + " holds for approval. Do not repeat it unless the operator asks for it."), nil
		}
		rctx, cancel := context.WithTimeout(ctx, gateTimeout)
		defer cancel()
		changed, err := held.changed(rctx)
		select {
		case <-done:
			return stopped()
		default:
		}
		switch {
		case ctx.Err() != nil:
			return disconnected()
		case err != nil:
			a.closeApproval(ap.ID, "unchecked", "web-ui", "approved")
			why := "failed"
			if errors.Is(err, context.DeadlineExceeded) {
				why = fmt.Sprintf("took longer than %v", gateTimeout)
			}
			return deny("The operator approved this " + call.ToolName + " call, but it was not run: the check for changed files " + why + ". Make the call again for the operator to review."), nil
		case len(changed) > 0:
			a.closeApproval(ap.ID, "changed", "web-ui", "approved")
			return deny("The operator approved this " + call.ToolName + " call, but it was not run: " + strings.Join(changed, ", ") + " changed while it waited, and the approval covers only what was there when the call was made. Make sure nothing is still writing to it, then make the call again for the operator to review."), nil
		}
		return hookDecision{Decision: "allow"}, nil
	}
	select {
	case status := <-wake:
		return decided(status)
	case <-t.C:
		a.closeApproval(ap.ID, "expired", "timeout", "pending")
		// A decision recorded before the close has already been sent to wake.
		select {
		case status := <-wake:
			return decided(status)
		default:
		}
		return deny(fmt.Sprintf("No operator decision within %s, so this %s call was not run. It waited because of %s, and ARTEX_APPROVAL_TIMEOUT sets how long it waits. Do not repeat it on your own: go on with other work or tell the operator, and make the call again once the operator says they can approve it.", timeout, call.ToolName, agentRule(rule))), nil
	case <-done:
		return stopped()
	case <-ctx.Done():
		return disconnected()
	}
}

// closeApproval ends an approval whose status is one of from. A call that can no
// longer run replaces "approved" too, so the record never says it was allowed.
func (a *API) closeApproval(id, status, by string, from ...string) {
	interceptMu.Lock()
	defer interceptMu.Unlock()
	list, err := a.loadApprovals()
	if err != nil {
		return
	}
	for i := range list {
		if list[i].ID == id && slices.Contains(from, list[i].Status) {
			list[i].Status = status
			list[i].DecidedBy = by
			list[i].DecidedAt = time.Now().UTC().Format(time.RFC3339)
			if err := a.saveApprovals(list); err != nil {
				slog.Warn("closing an approval", "id", id, "err", err)
				return
			}
			if payload, err := json.Marshal(list[i]); err == nil {
				a.hub.Publish(approvalsTopic, payload)
			}
			return
		}
	}
}

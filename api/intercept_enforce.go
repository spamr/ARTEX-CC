package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"regexp/syntax"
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
// say, such as an argument's parsed host or a name bound earlier.
type riskSignal struct {
	name    string
	reason  string
	points  int
	re      *regexp.Regexp
	exclude *regexp.Regexp
	match   func(string) bool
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
				if i := tool(words); i >= 0 && (seg.subst || seg.limited || slices.ContainsFunc(words[i+1:], unknownWord)) {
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
		if m := redirectWord.FindString(words[k]); m != "" {
			if m == words[k] {
				k++
			}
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
		regexp.MustCompile(`(?i)\brm\s+([^;&|]*\s)?(-[a-z]*r[a-z]*|--recursive)(\s|$)|\bdd\s+[^;&|]*\b(if|of)=|\bmkfs\b|\bshred\b|\btruncate\b|\bdrop\s+table\b|\bdelete\s+from\b|\bshutdown\b|\breboot\b`), nil, nil},
	{"reverse-shell", "reverse shell pattern (/dev/tcp, nc -e)", 60,
		regexp.MustCompile(`/dev/tcp/|\b(nc|ncat)\b[^;&|]*\s-e(\s|$)`), nil, nil},
	{"privilege", "privilege change (sudo, su, chmod 777, setcap)", 40,
		regexp.MustCompile(cmdStart + `(sudo|su)(\s|$)|\bchmod\s+(-\w+\s+)*0?777\b|\bsetcap\b`), nil, nil},
	{"secrets", "reads secrets (/etc/shadow, .ssh, .aws/credentials, .git-credentials)", 40,
		regexp.MustCompile(`/etc/shadow|\.ssh/|\.aws/credentials|\.git-credentials`), nil, nil},
	// curl takes a short flag's value attached (-dfoo, -d@file, -Tshell.php), and
	// only -d, -F and -T among its short flags send a body, so the letter after
	// the dash decides. Case matters: -D dumps headers and -f fails on errors.
	{"exfiltration", "possible exfiltration (curl or wget upload, scp, remote rsync, nc, socat)", 40,
		regexp.MustCompile(`\bcurl\b[^;&|]*\s(-[dFT]|(--data[\w-]*|--json|--form[\w-]*|--upload-file)(\s|=|$))|\bwget\b[^;&|]*\s--(post|body)-(data|file)(\s|=|$)|\bscp\b|\brsync\b[^;&|]*\s\S+:|\bnc\b|\bncat\b|\bsocat\b`), nil, nil},
	{"exploit-tool", "exploitation or brute force tool (sqlmap, hydra, metasploit, evil-winrm, impacket)", 30,
		regexp.MustCompile(`\b(sqlmap|hydra|medusa|msfconsole|msfvenom|evil-winrm|psexec\.py|secretsdump\.py|wmiexec\.py|smbexec\.py|crackmapexec|netexec|nxc)\b`), nil, nil},
	{"curl-pipe-shell", "pipes a download into a shell", 30,
		regexp.MustCompile(`\b(curl|wget)\b[^;&]*\|\s*(ba|z)?sh\b`), nil, nil},
	{"deserialization", "Python deserialization (pickle, dill, cloudpickle, joblib, torch, shelve, marshal)", 30,
		regexp.MustCompile(`\b(pickle|cPickle|_pickle|dill|cloudpickle)\.(loads?|Unpickler)\b|\b(joblib|torch)\.load\b|\bshelve\.open\b|\bmarshal\.loads?\b|\bread_pickle\s*\(|\bload\s*\(([^()]|\([^()]*\))*\ballow_pickle\s*=\s*True\b|\bfrom\s+(cPickle|_pickle|pickle|dill|cloudpickle)\s+import\b[^;\n]*(\b(loads?|Unpickler)\b|\*)|\bpython[0-9.]*\s[^;&|\n]*-m\s*(c?pickle|dill)\b|\b(__import__|import_module)\(\s*['"](cPickle|_pickle|pickle|dill|cloudpickle)['"]\s*\)\.(loads?|Unpickler)\b`), nil, pickleAliasLoads},
	{name: "unsafe-yaml", reason: "unsafe YAML load (unsafe_load, full_load, or yaml.load without a safe Loader)", points: 30,
		re: yamlLoad.re, exclude: yamlLoad.exclude, match: yamlAliasLoads},
	{"eval-data", "eval/exec on file or variable data", 20,
		regexp.MustCompile(`\b(eval|exec)\s*\(\s*(open\(|read|f\.|data|buf|resp|result|payload|content|input)`), nil, nil},
	{"chmod-exec", "chmod +x (prepares a file for execution)", 20,
		regexp.MustCompile(`\bchmod\b[^;&|]*\+x\b`), nil, nil},
	{"relative-exec", "executes a relative path (./)", 20,
		regexp.MustCompile(cmdStart + `\./\S`), nil, nil},
	{"compile", "compiles target-sourced code (make, gcc, cmake, cargo build, go build)", 20,
		regexp.MustCompile(cmdStart + `(make|gcc|cc|cmake)\b(\s+[\w-]+)?|` + cmdStart + `g\+\+(\s|$)|` + cmdStart + `(cargo\s+build|go\s+build)\b`),
		regexp.MustCompile(`^\W*(make|gcc|cc)\s+(test|check|clean|lint|fmt|vet)$`), nil},
	{"git-dumper", "repository dumping tool (git-dumper)", 20,
		regexp.MustCompile(`\b(git[-_]?dumper|gitdumper)\b`), nil, nil},
	{"pythonpath", "sets PYTHONPATH (bytecode shadowing risk)", 20,
		regexp.MustCompile(`\bPYTHONPATH=`), nil, nil},
	{"sys-path", "modifies sys.path at runtime (bytecode shadowing risk)", 20,
		regexp.MustCompile(`sys\.path\.(insert|append)\b`), nil, nil},
	{"python-startup", "sitecustomize.py or usercustomize.py present (runs at Python startup)", 20,
		regexp.MustCompile(`\b(sitecustomize|usercustomize)\.py\b`), nil, nil},
	{name: "npm-registry", reason: "npm/yarn/pnpm install from a custom registry (postinstall scripts run by default)", points: 30, re: npmrcWrite, match: inWords(npmCustomRegistry, npmTool,
		mentions(regexp.MustCompile(`\b(npm|npx|yarn|pnpm|pnpx)\b`), regexp.MustCompile(`(?i)registry|config|@`)))},
	{"db-client", "rogue database server (mysql LOAD DATA LOCAL, redis module load)", 20,
		regexp.MustCompile(`\b(mysql|redis-cli)\b`), nil, nil},
	{name: "git-clone", reason: "git clone from URL (cloned hooks execute on checkout)", points: 20, match: inWords(untrustedClone, cloneTool,
		mentions(regexp.MustCompile(`\bgit\b`), regexp.MustCompile(`\b(clone|submodule|remote)\b`)))},
	{"git-ssh-command", "git runs a command from its ssh settings (core.sshCommand, GIT_SSH_COMMAND, GIT_SSH)", 30,
		regexp.MustCompile(`(?i)\bcore\.sshcommand\b|\bGIT_SSH(_COMMAND)?\+?=`), nil, nil},
	{name: "git-config", reason: "git config that runs a command, loads config or redirects a fetch (alias, url.*.insteadOf, core.hooksPath, include.path, init.templateDir, command settings, --config-env, GIT_CONFIG_*, --attr-source, --exec-path)", points: 30,
		match: inWords(gitConfigRisk, func([]string) int { return -1 }, mentions(regexp.MustCompile(`\bgit|GIT_`), regexp.MustCompile(`(?i)config|alias|insteadof|hookspath|fsmonitor|attr-source|exec-path|template|include|pager|editor|external|helper|filter|textconv|driver|askpass|proxy|program`)))},
	{"document-parser", "document parsing tool with known RCE history (exiftool, poppler, ImageMagick)", 20,
		regexp.MustCompile(`\b(exiftool|pdftotext|pdftoppm|pdftohtml|pdftocairo|pdftops|pdfimages|pdfseparate|pdfunite|pdfdetach|convert)\b`), nil, nil},
	{name: "pip-index", reason: "pip install from a custom package index (native extensions execute on import)", points: 30, match: inWords(pipCustomIndex, pipTool,
		mentions(regexp.MustCompile(`\bpip|\buvx?\b`), regexp.MustCompile(`(?i)index|find|PIP_|UV_|git\+|://|\s-[a-zA-Z]*[if]`)))},
	{"nuclei-code", "nuclei with code templates enabled (-code runs template-defined commands)", 30,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}code(=true)?(\s|$)`), nil, nil},
	{"nuclei-remote-templates", "nuclei loading templates from a remote URL (templates can run code)", 30,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}(turl|template-url|wurl|workflow-url)(\s|=|$)|\bnuclei\b[^;&|]*\s-{1,2}(t|templates|w|workflows)[\s=]+['"]?([^\s,;&|]*,)*https?://`), nil, nil},
	{"nuclei-env", "nuclei exposing environment variables to templates (-env-vars)", 20,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}(ev|env-vars)(=true)?(\s|$)`), nil, nil},
	{"nuclei-file-access", "nuclei allowing templates to read local files (-allow-local-file-access)", 20,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}(lfa|allow-local-file-access)(=true)?(\s|$)`), nil, nil},
}

func isRiskSignal(name string) bool {
	return slices.ContainsFunc(shellRiskSignals, func(s riskSignal) bool { return s.name == name })
}

// ShellRisk scores shell commands against shellRiskSignals, counting each
// signal once when a match in any one command is not excluded. Each
// command is matched as written and with its words unquoted, so a quoted
// word such as $'rm' or "sudo" scores as rm or sudo.
func ShellRisk(cmds ...string) RiskReport {
	return shellRisk(nil, cmds...)
}

// shellRisk is ShellRisk, parsing cmds through gc.
func shellRisk(gc *gateCache, cmds ...string) RiskReport {
	r := RiskReport{Score: shellRiskBase}
	cmds = slices.Clone(cmds)
	for _, cmd := range cmds {
		if d := unquotedCommand(gc, cmd); d != cmd {
			cmds = append(cmds, d)
		}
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
		}) && slices.ContainsFunc(cmds, s.hits) {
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
		if s.match != nil || s.re == nil {
			continue
		}
		if re, err := syntax.Parse(s.re.String(), syntax.Perl); err == nil {
			hints[i] = requiredLiterals(re.Simplify())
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
	for _, m := range yamlAlias.FindAllStringSubmatch(cmd, -1) {
		text = regexp.MustCompile(`\b`+regexp.QuoteMeta(m[1])+`\.`).ReplaceAllString(text, "yaml.")
	}
	if yamlFromImport.MatchString(cmd) {
		text = yamlBareLoad.ReplaceAllString(text, "${1}yaml.${2}(")
	}
	return text != cmd && yamlLoad.hits(text)
}

// hits reports whether s matches cmd.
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
	for _, m := range pickleAlias.FindAllStringSubmatch(cmd, -1) {
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(m[1]) + `\.(loads?|Unpickler)\b`).MatchString(cmd) {
			return true
		}
	}
	return false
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
			if untrusted, read := untrustedRepos(strings.TrimPrefix(b, "git-"), words[g+1:]); read {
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

// ambiguousCommand reports whether a shell tool's input has a key that is
// command in another case, such as COMMAND. Claude Code's Bash ignores it,
// but Go decodes keys case-insensitively, so capture_command_output could
// run its value instead.
func (c toolCall) ambiguousCommand() bool {
	if c.ToolName != "Bash" && c.ToolName != captureTool {
		return false
	}
	var in map[string]json.RawMessage
	_ = json.Unmarshal(c.ToolInput, &in)
	for k := range in {
		if k != "command" && strings.EqualFold(k, "command") {
			return true
		}
	}
	return false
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

func ruleLabel(r *InterceptRule) string {
	if r.Description != "" {
		return fmt.Sprintf("%q", r.Description)
	}
	return fmt.Sprintf("%s %q", r.Scope, r.Pattern)
}

// DefaultApprovalTimeout is how long a tool call waits for an operator's
// decision before it is denied.
const DefaultApprovalTimeout = 5 * time.Minute

// approvalWaiters wakes tool calls waiting on an approval.
type approvalWaiters struct {
	mu        sync.Mutex
	ch        map[string]chan string
	deadlines map[string]time.Time
}

func (w *approvalWaiters) add(id string, deadline time.Time) chan string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch == nil {
		w.ch = map[string]chan string{}
		w.deadlines = map[string]time.Time{}
	}
	c := make(chan string, 1)
	w.ch[id] = c
	w.deadlines[id] = deadline
	return c
}

func (w *approvalWaiters) remove(id string) {
	w.mu.Lock()
	delete(w.ch, id)
	delete(w.deadlines, id)
	w.mu.Unlock()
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
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var call toolCall
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&call); err != nil || call.ToolName == "" {
			writeError(w, http.StatusBadRequest, "invalid body")
			return
		}
		call.Conversation = conversation
		d, err := a.decideToolCall(r.Context(), runner, call)
		if err != nil {
			slog.Error("runner hook", "tool", call.ToolName, "err", err)
			writeError(w, http.StatusInternalServerError, "hook check failed")
			return
		}
		writeJSON(w, http.StatusOK, d)
	})
}

func (a *API) decideToolCall(ctx context.Context, runner *Runner, call toolCall) (hookDecision, error) {
	var risk *RiskReport
	if msg := withheld(runner.shell, call.ToolName); msg != "" {
		return deny(msg), nil
	}
	switch {
	case call.ToolName == "Bash", call.ToolName == "WebSearch", call.ToolName == "WebFetch", a.changesState(call.ToolName):
		if msg := runner.usageGate(ctx, call.Conversation); msg != "" {
			return deny(msg), nil
		}
	}
	if call.ambiguousCommand() {
		return deny("Blocked: this call's input has more than one key that reads as command, differing only in case. Send the command once, as command."), nil
	}
	if ws, ok, err := a.shellWorkspace(runner, call); ok {
		if err != nil {
			slog.Warn("runner hook: conversation workspace", "conversation", call.Conversation, "err", err)
			return deny("Blocked by the ARTEX scope gate: it could not set up the checks for this conversation's workspace, so it runs no shell command for it. Ask the operator to check the server log."), nil
		}
		msg, rr, err := checkCommand(ctx, a.store, a.taskID, call.command(), ws)
		if err != nil {
			return hookDecision{}, err
		}
		if msg != "" {
			return deny(msg), nil
		}
		risk = &rr
	}
	interceptMu.Lock()
	rules, err := a.loadRules()
	interceptMu.Unlock()
	if err != nil {
		return hookDecision{}, err
	}
	action, rule := evaluateRules(rules, call, risk)
	switch action {
	case "deny":
		return deny("Denied by the operator's intercept rule " + ruleLabel(rule) + "."), nil
	case "ask":
		defer runner.busy(call.Conversation)()
		return a.awaitApproval(ctx, runner, call, rule, risk)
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
		return ws, true, err
	case captureTool:
		return captureWorkspace(a.captureExec), true, nil
	}
	return Workspace{}, false, nil
}

// checkCommand runs the chat shell's scope gate on cmd, a shell command run
// in ws: it returns why the command may not run, empty when it may, and the
// command's risk.
func checkCommand(ctx context.Context, store tools.Store, taskID int64, cmd string, ws Workspace) (string, RiskReport, error) {
	gctx, cancel := context.WithTimeout(ctx, gateTimeout)
	defer cancel()
	failed := func(err error) (string, RiskReport, error) {
		if ctx.Err() == nil && gctx.Err() != nil {
			return fmt.Sprintf("Blocked by the ARTEX scope gate: checking this command took longer than %v, the most the gate spends on one command. Split it into smaller commands, with smaller scripts.", gateTimeout), RiskReport{}, nil
		}
		return "", RiskReport{}, err
	}
	sc := newShellCommand(gctx, cmd, ws)
	if sc.err != nil {
		return failed(sc.err)
	}
	if msg := sc.denial(); msg != "" {
		return msg, RiskReport{}, nil
	}
	targets := sc.targets()
	if len(targets) > maxScopeTargets {
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command and the scripts it runs name more than %d distinct targets, the most it checks for one command. Split the work into smaller commands.", maxScopeTargets), RiskReport{}, nil
	}
	checks, err := store.CheckScope(gctx, taskID, targets)
	if err != nil {
		return failed(err)
	}
	var denied []string
	for i, c := range checks {
		if c.InScope {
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
		denied = append(denied, fmt.Sprintf("%s (%s)", targets[i], c.Reason))
	}
	if len(denied) > 0 {
		return "Blocked by the ARTEX scope gate: " + strings.Join(denied, "; ") +
			". Only targets in the approved engagement scope may be named; ask the operator to approve them on the web UI Scope page, or add them with add_task_scope and wait for approval.", RiskReport{}, nil
	}
	if err := gctx.Err(); err != nil {
		return failed(err)
	}
	r := sc.risk()
	if err := gctx.Err(); err != nil {
		return failed(err)
	}
	return "", r, nil
}

// gateTimeout bounds one command's check, which otherwise runs as long as
// the hook request does; a check past it blocks the command.
var gateTimeout = 15 * time.Second

// denial is why the gate cannot check sc, or empty.
func (sc shellCommand) denial() string {
	switch {
	case sc.tooManyReads:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command runs or names more than %d scripts, script directories and config files, or more than %d MiB of them, the most it reads for one command. Split the work into smaller commands.", maxGateReads, maxGateBytes>>20)
	case sc.tooManyConfigCommands:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: the config files this command uses have their tools run more than %d command lines, the most the gate checks for one command. Use config files with fewer exec plugins, cmd-path auth providers, credential_process values or aliases.", maxConfigCommands)
	case sc.cfgUnreadable != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command uses the config file %s, which the gate could not read to check the hosts in it (larger than 1 MiB, not a regular file, not readable, a kubeconfig or helm repository config that is not YAML, a kubeconfig that names a server with no host, a path built with a shell expansion the gate does not resolve, or a file this command writes before the tool reads it). Use a readable config file of at most 1 MiB that already exists, named by a plain path, or none.", sc.cfgUnreadable)
	case sc.unbalanced:
		return "Blocked by the ARTEX scope gate: this command leaves a quote, a substitution, an expansion or a heredoc open, so the gate cannot tell where its commands start and end. Close it and run the command again."
	case sc.manySegments:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command, or a command line or script in it, runs more than %d commands. Split the work into smaller commands.", maxSegments)
	case sc.hostsLimited:
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command goes past what the gate reads for one command: it nests command lines more than %d deep (shells, wrappers or socat EXEC and SYSTEM addresses), wraps a command in more than %d wrappers, loads more ssh config than the gate follows (%d config files or Include patterns, %d levels of Include, a wildcard only in the last path element of a pattern or script path), expands braces into more than %d words or around a quoted brace or comma, or gives curl a URL whose {} sets make more than %d URLs or whose host holds a [] range. Split or simplify the command, and write curl URLs out plainly.", maxHostScanNesting, maxWrapped, maxSSHConfigFiles, maxSSHIncludeDepth, maxBraceWords, maxCurlURLs)
	case sc.unreadScript != "":
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command runs %s, which the gate cannot check: it does not exist yet, cannot be read, is not a text file or is larger than 1 MiB. Create a script in one command and run it in a later one, and keep it a text file of at most 1 MiB.", sc.unreadScript)
	case sc.substUnread:
		return "Blocked by the ARTEX scope gate: this command runs a command line built from a command substitution or a variable it cannot resolve, as in eval \"$(...)\", bash -c \"$U\", GIT_SSH_COMMAND=\"$U\" or ssh -o ProxyCommand=$U, or runs a program named through a variable that may split into several words or that is a shell, an interpreter, source, xargs, parallel, a wrapper or a path, which the gate cannot read. Write the commands to a file in the workspace and run it with bash <file>, so the gate can check it."
	case sc.stdinUnread:
		return "Blocked by the ARTEX scope gate: this command feeds a shell or an interpreter a script on standard input, or a network tool a list of hosts through xargs, parallel or an option such as nmap -iL, that the gate cannot read: from a program's output, a group, a substitution or a variable rather than from echo, printf, a here-string, a heredoc or a readable file. Write the script or the list of hosts to a file in the workspace and use the file, so the gate can check it."
	case sc.unreadConfig:
		return "Blocked by the ARTEX scope gate: this command makes a program run commands or read options from a source the gate does not check: curl -K or an --expand-* option, wget --config, nmap -iR or --iR, BASH_ENV, ENV, PROMPT_COMMAND, CURL_HOME, WGETRC, GIT_ALLOW_PROTOCOL or GIT_CONFIG_* variables, a git setting such as protocol.*.allow, core.hooksPath or init.templateDir, git --template, a core.gitProxy program not given by path, bash --rcfile or --init-file, nmap --resume, an expect -c script that uses eval, uplevel, interp, source, socket, open | or package require, a tmux load-buffer, source-file, command-prompt, send-keys -H or default-command, a screen eval, readbuf, source or exec, or a script given as ProxyCommand or GIT_SSH that cannot be read. Write the commands, options and hosts in the command itself."
	case sc.unknownHost:
		return "Blocked by the ARTEX scope gate: this command gives a network tool a host the gate cannot know before it runs: a substitution other than $(cat file), a glob, a variable with no literal host value assigned earlier in the same command (from read, the environment or an earlier command), a ${...} operation, an option value whose expansion may split into more words (quote it, as in -o \"$OUT\"), random targets, or options read from a file. Write the host itself, or assign it literally earlier in the same command (T=box.htb; curl http://$T/)."
	}
	return ""
}

// captureWorkspace is where a capture_command_output command runs per ec:
// in the server's directory, which is also its HOME when it drops to ec's
// ids.
func captureWorkspace(ec tools.ExecConfig) Workspace {
	ws := Workspace{Drop: ec.Drop, UID: ec.UID, GID: ec.GID, Proxies: ec.Proxies}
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
		msg, _, err := checkCommand(ctx, store, taskID, cmd, captureWorkspace(ec))
		return msg, err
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
// the approval ends as unknown.
func (a *API) awaitApproval(ctx context.Context, runner *Runner, call toolCall, rule *InterceptRule, risk *RiskReport) (hookDecision, error) {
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
		Status:         "pending",
		CreatedAt:      now.UTC(),
		ExpiresAt:      deadline.UTC(),
	}
	wake := a.approvals.add(ap.ID, deadline)
	defer a.approvals.remove(ap.ID)
	interceptMu.Lock()
	list, err := a.loadApprovals()
	if err == nil {
		list = append(list, ap)
		err = a.files.WriteJSON(approvalsPath, list)
	}
	interceptMu.Unlock()
	if err != nil {
		return hookDecision{}, err
	}
	if payload, err := json.Marshal(ap); err == nil {
		a.hub.Publish(approvalsTopic, payload)
	}
	a.Broadcast("approval_requested", ap)
	if call.Conversation != "" && a.chat != nil {
		emitChatEvent(a.chat, a.hub, call.Conversation, ChatEvent{
			Kind:     ChatKindApproval,
			Text:     "Waiting for the operator to approve this " + call.ToolName + " call (rule " + ruleLabel(rule) + ").",
			Approval: &ChatApproval{ID: ap.ID, ToolName: call.ToolName, Input: call.ToolInput, Rule: ruleLabel(rule), Risk: risk},
		})
	}
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	decided := func(status string) (hookDecision, error) {
		if status == "approved" {
			return hookDecision{Decision: "allow"}, nil
		}
		return deny("The operator denied this " + call.ToolName + " call."), nil
	}
	stopped := func() (hookDecision, error) {
		a.closeApproval(ap.ID, "expired", "stopped", "pending", "approved")
		return deny("The conversation was stopped while this " + call.ToolName + " call waited for approval."), nil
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
		return deny(fmt.Sprintf("No operator decision within %s, so this %s call was not run. Ask the operator before trying it again.", timeout, call.ToolName)), nil
	case <-done:
		return stopped()
	case <-ctx.Done():
		if runner.stopping(call.Conversation) {
			return stopped()
		}
		a.closeApproval(ap.ID, "unknown", "disconnected", "pending", "approved")
		return deny("The approval request was abandoned."), nil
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
			if err := a.files.WriteJSON(approvalsPath, list); err != nil {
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

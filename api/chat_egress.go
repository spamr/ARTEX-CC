package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

// Values of ARTEX_EXEC_EGRESS.
const (
	EgressOff   = "off"
	EgressProxy = "proxy"
	EgressScope = "scope"
)

const egressChain = "ARTEX-EXEC"

// ResolveEgress reads ARTEX_EXEC_EGRESS.
func ResolveEgress(getenv func(string) string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(getenv("ARTEX_EXEC_EGRESS"))); mode {
	case "", EgressOff:
		return EgressOff, nil
	case EgressProxy, EgressScope:
		return mode, nil
	default:
		return "", fmt.Errorf("ARTEX_EXEC_EGRESS=%q must be off, proxy or scope", mode)
	}
}

// EgressUnavailable is why the executor firewall cannot apply, or empty.
// It tells executors apart from the server only by uid, so it needs the
// privilege drop, and it leaves them the recording proxy as their way out,
// so it needs the proxy.
func EgressUnavailable(drop, proxy bool) string {
	var why []string
	if !drop {
		why = append(why, "commands do not run as executor uids (needs serve as root on Linux)")
	}
	if !proxy {
		why = append(why, "the recording proxy is off (needs --proxy)")
	}
	return strings.Join(why, " and ")
}

// ExecFirewall restricts what the executor uids, every conversation's and
// the base id capture_command_output runs as, may send: a jump at the top
// of OUTPUT on the whole uid range into a chain that rejects everything but
// loopback, where the recording proxy and the hook endpoint listen,
// replies, DNS to the system's resolvers, the proxy's own address when it
// listens beyond loopback, and the allowed prefixes. Those return to the
// rest of OUTPUT rather than being accepted, so the namespace's own rules,
// such as a VPN container's kill switch, still apply to them.
//
// Each serve gets a chain of its own, ARTEX-EXEC- and a random suffix, so
// serves sharing a network namespace never remove each other's rules. The
// jump's comment names the owner's pid and pid namespace, which is how a
// later Install tells a chain left by a crashed serve from a live one.
type ExecFirewall struct {
	chain, pidNS   string
	pid            int
	uidFrom, uidTo int
	nameservers    []netip.Addr
	proxies        []netip.AddrPort
	closed         closedPorts
	families       []egressFamily
	run            func(stdin string, args ...string) (string, error)
	alive          func(pid int) bool
	ipv6InUse      func() bool
	listening6     func(port uint16) bool
	warn           func(msg string, args ...any)
	now            func() time.Time
	applied        map[string]string
	staleFailures  map[string]staleFailure
	sweep          func(from, to int) (int, error)
	sweepFailed    map[string]time.Time
}

// staleFailure is when removing a stale chain last failed with a warning,
// and how often it failed since.
type staleFailure struct {
	warned time.Time
	count  int
}

func NewExecFirewall(baseUID int, nameservers []netip.Addr, proxies []netip.AddrPort) *ExecFirewall {
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	return &ExecFirewall{
		chain:       egressChain + "-" + hex.EncodeToString(suffix),
		pidNS:       pidNamespace(),
		pid:         os.Getpid(),
		uidFrom:     baseUID,
		uidTo:       baseUID + execIDRange - 1,
		nameservers: nameservers,
		proxies:     proxies,
		run:         runIPTables,
		alive:       processAlive,
		ipv6InUse:   hostIPv6InUse,
		listening6:  listeningOnLoopback6,
		warn:        slog.Warn,
		now:         time.Now,
		sweep:       tools.KillUIDRange,
	}
}

// closedPorts are TCP ports on the host's own addresses that executors may
// not connect to: all for every executor uid, base for baseUID alone.
// baseOn6 is whether serve's own listener, base's port, reaches ::1.
type closedPorts struct {
	all, base []uint16
	baseUID   int
	baseOn6   bool
}

// CloseLocalPorts has the chain reject executors' TCP connections to ports
// on the host's own addresses, loopback included, ahead of the rule that
// lets loopback through: all for every executor uid, base only for the base
// uid capture_command_output runs as. baseOn6 is whether that listener reaches
// ::1 (see ListensOnLoopback6). Call it before Install.
func (f *ExecFirewall) CloseLocalPorts(all, base []uint16, baseOn6 bool) {
	f.closed = closedPorts{all: all, base: base, baseUID: f.uidFrom, baseOn6: baseOn6}
}

// exposedOn6 is the closed ports something listens on at ::1: serve's own
// when its listener reaches ::1, and each of all that accepts a connection
// there now.
func (f *ExecFirewall) exposedOn6() []uint16 {
	var out []uint16
	if f.closed.baseOn6 {
		out = append(out, f.closed.base...)
	}
	for _, p := range f.closed.all {
		if f.listening6(p) {
			out = append(out, p)
		}
	}
	return out
}

type egressFamily struct {
	v6       bool
	iptables string
}

var egressFamilies = []egressFamily{{false, "iptables"}, {true, "ip6tables"}}

// Install first removes the chains of serves that are gone, then loads its
// own chain with allow and hooks it into OUTPUT in one iptables-restore per
// family, for IPv4 and IPv6. Where ip6tables fails and the host has no IPv6
// beyond loopback, it restricts IPv4 only, unless something listens on ::1
// at a port the chain closes, which would stay open there; otherwise a
// failure removes what it installed.
func (f *ExecFirewall) Install(allow []netip.Prefix) error {
	for _, fam := range egressFamilies {
		f.removeStale(fam)
	}
	f.families = nil
	f.applied = map[string]string{}
	for _, fam := range egressFamilies {
		rules := egressRules(fam.v6, f.chain, f.closed, f.nameservers, f.proxies, allow)
		hooked := strings.TrimSuffix(rules, "COMMIT\n") + "-I OUTPUT 1 " + strings.Join(f.jumpArgs(), " ") + "\nCOMMIT\n"
		if _, err := f.run(hooked, fam.iptables+"-restore", "--noflush"); err != nil {
			if fam.v6 {
				if f.ipv6InUse() {
					err = fmt.Errorf("IPv6 is configured beyond lo, so ip6tables must work: %w", err)
				} else if exposed := f.exposedOn6(); len(exposed) > 0 {
					err = fmt.Errorf("ports %v the chain closes listen on ::1, so ip6tables must work: %w", exposed, err)
				} else {
					args := []any{"err", err}
					if open := slices.Concat(f.closed.all, f.closed.base); len(open) > 0 {
						args = append(args, "ports_open_on_ipv6_loopback", open)
					}
					f.warn("ip6tables is unusable and the host has no IPv6 beyond loopback; executors' egress is restricted for IPv4 only, and the closed local ports are not closed on ::1", args...)
					continue
				}
			}
			f.Remove()
			return err
		}
		f.families = append(f.families, fam)
		f.applied[fam.iptables] = rules
	}
	return nil
}

// ErrEgressUnconfined marks an Update error after which the jump to the
// chain or the chain's rules are not what they should be and could not be
// put back, so executors' egress may be unrestricted.
var ErrEgressUnconfined = errors.New("the executor egress firewall was changed and could not be put back")

// ErrEgressUnverified marks an Update error where listing the rules failed,
// so whether the firewall is still in place is unknown.
var ErrEgressUnverified = errors.New("the executor egress firewall could not be checked")

// Kinds of EgressRepair.
const (
	EgressRestored     = "restored"
	EgressStaleRemoved = "stale_removed"
)

// EgressRepair is something Update put right: Kind is EgressRestored or
// EgressStaleRemoved, and Detail says what, starting with the family's
// iptables command.
type EgressRepair struct {
	Kind, Detail string
}

// Update checks, for each family, that the jump to the chain is the only
// one and the first rule of OUTPUT, and that the chain holds the rules it
// should, and puts back what is missing, such as after another program in
// the namespace flushed OUTPUT or the chain, or deleted the chain. Only
// jumps to other serves' egress chains whose rules only return, reject or
// drop may sit above the jump. It lists OUTPUT, the chain and those other
// chains, not the whole table, and first removes the egress chains whose
// owner is gone, as Install does, except that a chain without a jump is
// left to the next Install. It also replaces the chain's rules when allow
// changed them. Each family is fixed in one atomic iptables-restore. A
// family whose fix failed adds an error wrapping ErrEgressUnconfined,
// unless the chain held the previous rules intact and only allow changed;
// one whose rules could not be listed adds one wrapping
// ErrEgressUnverified.
func (f *ExecFirewall) Update(allow []netip.Prefix) (repairs []EgressRepair, err error) {
	for _, fam := range f.families {
		rules := egressRules(fam.v6, f.chain, f.closed, f.nameservers, f.proxies, allow)
		output, lerr := f.run("", fam.iptables, "-S", "OUTPUT")
		if lerr != nil {
			err = errors.Join(err, fmt.Errorf("%w: %s: %w", ErrEgressUnverified, fam.iptables, lerr))
			continue
		}
		removed := map[string]bool{}
		for _, c := range parseEgressChains(output) {
			if c.name == f.chain || !f.stale(c) {
				continue
			}
			if f.removeChain(fam, c, true) {
				removed[c.name] = true
				repairs = append(repairs, EgressRepair{EgressStaleRemoved, fam.iptables + ": removed the egress chain " + c.name + ", whose serve is gone"})
			}
		}
		hooked, displaced, jumps, aboveErr := f.inspect(fam, output, removed)
		chainRules, ownErr := f.chainRules(fam, f.chain)
		if hooked && ownErr == nil && slices.Equal(chainRules, egressRuleKeys(rules)) {
			f.applied[fam.iptables] = rules
			continue
		}
		intact := hooked && ownErr == nil && f.applied[fam.iptables] != "" && slices.Equal(chainRules, egressRuleKeys(f.applied[fam.iptables]))
		var b strings.Builder
		b.WriteString(strings.TrimSuffix(rules, "COMMIT\n"))
		if !hooked {
			for _, j := range jumps {
				b.WriteString("-D" + strings.TrimPrefix(j, "-A") + "\n")
			}
			b.WriteString("-I OUTPUT 1 " + strings.Join(f.jumpArgs(), " ") + "\n")
		}
		b.WriteString("COMMIT\n")
		if _, rerr := f.run(b.String(), fam.iptables+"-restore", "--noflush"); rerr != nil {
			if !intact {
				rerr = fmt.Errorf("%w: %s: %w", ErrEgressUnconfined, fam.iptables, rerr)
			}
			err = errors.Join(err, rerr)
			continue
		}
		f.applied[fam.iptables] = rules
		switch {
		case displaced != "":
			repairs = append(repairs, EgressRepair{EgressRestored, fam.iptables + ": " + displaced})
		case !hooked:
			repairs = append(repairs, EgressRepair{EgressRestored, fam.iptables + ": the jump to the chain was missing"})
		case ownErr != nil:
			repairs = append(repairs, EgressRepair{EgressRestored, fam.iptables + ": the chain could not be listed, so it was reloaded"})
		case !intact:
			repairs = append(repairs, EgressRepair{EgressRestored, fam.iptables + ": the chain's rules were changed"})
		}
		for _, lerr := range []error{aboveErr, ownErr} {
			if lerr != nil {
				err = errors.Join(err, fmt.Errorf("%w: %s: %w", ErrEgressUnverified, fam.iptables, lerr))
			}
		}
	}
	return repairs, err
}

// stale reports whether c's owner is gone: it names none, as the shared
// chain of earlier versions, or it shares this pid namespace and no longer
// runs.
func (f *ExecFirewall) stale(c egressChainInfo) bool {
	return c.pid == 0 || c.pidNS != "" && c.pidNS == f.pidNS && !f.alive(c.pid)
}

// removeChain deletes c and the OUTPUT rules that jump to it, reporting
// whether it did. With throttle, a failure is warned about at most once a
// minute per chain, with how often it failed since.
func (f *ExecFirewall) removeChain(fam egressFamily, c egressChainInfo, throttle bool) bool {
	if !f.sweepStale(c, throttle) {
		return false
	}
	var b strings.Builder
	b.WriteString("*filter\n")
	for _, j := range c.jumps {
		b.WriteString("-D" + strings.TrimPrefix(j, "-A") + "\n")
	}
	fmt.Fprintf(&b, "-F %s\n-X %s\nCOMMIT\n", c.name, c.name)
	if _, err := f.run(b.String(), fam.iptables+"-restore", "--noflush"); err != nil {
		key := fam.iptables + " " + c.name
		last := f.staleFailures[key]
		last.count++
		if now := f.now(); !throttle || now.Sub(last.warned) >= time.Minute {
			f.warn("removing a stale executor egress chain failed", "chain", c.name, "family", fam.iptables, "failures", last.count, "err", err)
			last = staleFailure{warned: now}
		}
		if f.staleFailures == nil {
			f.staleFailures = map[string]staleFailure{}
		}
		f.staleFailures[key] = last
		return false
	}
	delete(f.staleFailures, fam.iptables+" "+c.name)
	slog.Info("removed a stale executor egress chain", "chain", c.name, "family", fam.iptables)
	return true
}

// sweepStale kills the processes still running as the uids a stale chain
// confines, as KillExecutors does, reporting whether none is left, so the
// chain may go. With throttle, as while this firewall runs, its own uids
// are left out, since its chain confines them and its shutdown kills
// them, and after a sweep that left some, the next waits a minute.
func (f *ExecFirewall) sweepStale(c egressChainInfo, throttle bool) bool {
	if c.uidFrom < 1 || c.uidTo < c.uidFrom {
		return true
	}
	if at, ok := f.sweepFailed[c.name]; ok && throttle && f.now().Sub(at) < time.Minute {
		return false
	}
	ranges := [][2]int{{c.uidFrom, c.uidTo}}
	if throttle {
		ranges = [][2]int{{c.uidFrom, min(c.uidTo, f.uidFrom-1)}, {max(c.uidFrom, f.uidTo+1), c.uidTo}}
	}
	for _, r := range ranges {
		if r[0] > r[1] {
			continue
		}
		n, err := f.sweep(r[0], r[1])
		if n > 0 {
			f.warn("killed executor processes a gone serve left running", "chain", c.name, "count", n)
		}
		if err != nil {
			slog.Error("executor processes a gone serve left may still be running, so its egress chain stays installed to keep them confined; find them as root with ps -eo pid,ruid,euid,suid,args and kill -9 each, and the chain is removed at a later check or start", "chain", c.name, "uids", strconv.Itoa(r[0])+"-"+strconv.Itoa(r[1]), "err", err)
			if f.sweepFailed == nil {
				f.sweepFailed = map[string]time.Time{}
			}
			f.sweepFailed[c.name] = f.now()
			return false
		}
	}
	delete(f.sweepFailed, c.name)
	return true
}

// KillExecutors kills every process whose real, effective or saved uid is
// one of the firewall's, such as a command that left its conversation's or
// capture's process group, so none outlives the restriction once Remove
// lifts it. It returns how many processes it found, and an error when some
// may still run.
func (f *ExecFirewall) KillExecutors() (int, error) {
	return f.sweep(f.uidFrom, f.uidTo)
}

// inspect reads iptables -S OUTPUT output: the rules that jump to the
// chain, whether the only one is this firewall's own jump with nothing
// above it but other serves' jumps, of their exact shape, to egress chains
// that cannot let executors out, and, when something else is above it,
// what. Chains in removed are gone and ignored. A chain above that cannot
// be listed counts as something else, and the listing's error is returned
// too.
func (f *ExecFirewall) inspect(fam egressFamily, output string, removed map[string]bool) (hooked bool, displaced string, jumps []string, err error) {
	own := append([]string{"-A", "OUTPUT"}, f.jumpArgs()...)
	above, first := true, ""
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		tokens := ruleTokens(line)
		if len(tokens) < 2 || tokens[0] != "-A" || tokens[1] != "OUTPUT" {
			continue
		}
		target := ruleTarget(tokens)
		if target == f.chain {
			jumps = append(jumps, line)
			if above {
				displaced = first
				hooked = slices.Equal(tokens, own)
			}
			above = false
			continue
		}
		if !above || first != "" || removed[target] {
			continue
		}
		chain, ok := serveJump(tokens)
		if !ok {
			first = "a rule above the jump to the chain could let executors out"
			continue
		}
		safe, lerr := f.chainOnlyStops(fam, chain)
		switch {
		case lerr != nil:
			err = lerr
			first = "the egress chain " + chain + " above the jump could not be listed"
		case !safe:
			first = "the egress chain " + chain + " above the jump could let executors out"
		}
	}
	switch {
	case displaced != "":
		hooked = false
	case len(jumps) > 1:
		hooked, displaced = false, "the jump to the chain was duplicated"
	case len(jumps) == 1 && !hooked:
		displaced = "the jump to the chain was changed"
	}
	return hooked, displaced, jumps, err
}

// serveJump returns the egress chain an OUTPUT rule jumps to when the rule
// has exactly the shape of a serve's jump: an owner match on a uid or uid
// range, an artex-cc owner comment, and a jump to a per-serve chain.
func serveJump(tokens []string) (string, bool) {
	if len(tokens) != 12 || !slices.Equal(tokens[:5], []string{"-A", "OUTPUT", "-m", "owner", "--uid-owner"}) ||
		!slices.Equal(tokens[6:9], []string{"-m", "comment", "--comment"}) || tokens[10] != "-j" {
		return "", false
	}
	from, to, ranged := strings.Cut(tokens[5], "-")
	if !isDigits(from) || ranged && !isDigits(to) {
		return "", false
	}
	pid, pidNS, ok := strings.Cut(strings.TrimPrefix(tokens[9], "artex-cc:pid="), ":pidns=")
	if !strings.HasPrefix(tokens[9], "artex-cc:pid=") || !ok || !isDigits(pid) || !isDigits(pidNS) {
		return "", false
	}
	if chain := tokens[11]; chain != egressChain && isEgressChain(chain) {
		return chain, true
	}
	return "", false
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// chainOnlyStops reports whether chain exists and every one of its rules
// ends in -j RETURN, -j DROP or -j REJECT, with --reject-with or without,
// and names no other target, so a jump to it ahead of this firewall's
// cannot let executors past it.
func (f *ExecFirewall) chainOnlyStops(fam egressFamily, chain string) (bool, error) {
	listing, err := f.listChain(fam, chain)
	if err != nil || listing == "" {
		return false, err
	}
	for line := range strings.SplitSeq(listing, "\n") {
		tokens := ruleTokens(line)
		if len(tokens) == 0 || slices.Equal(tokens, []string{"-N", chain}) {
			continue
		}
		if len(tokens) < 4 || tokens[0] != "-A" || tokens[1] != chain || slices.Contains(tokens, "-g") || slices.Contains(tokens, "--goto") {
			return false, nil
		}
		jumps := 0
		for _, t := range tokens {
			if t == "-j" || t == "--jump" {
				jumps++
			}
		}
		n := len(tokens)
		stops := tokens[n-2] == "-j" && slices.Contains([]string{"RETURN", "DROP", "REJECT"}, tokens[n-1]) ||
			n >= 6 && tokens[n-4] == "-j" && tokens[n-3] == "REJECT" && tokens[n-2] == "--reject-with"
		if jumps != 1 || !stops {
			return false, nil
		}
	}
	return true, nil
}

// chainRules is egressRuleKey of each of chain's rules, none when the
// chain is gone.
func (f *ExecFirewall) chainRules(fam egressFamily, chain string) ([]string, error) {
	listing, err := f.listChain(fam, chain)
	if err != nil {
		return nil, err
	}
	var keys []string
	for line := range strings.SplitSeq(listing, "\n") {
		if tokens := ruleTokens(line); len(tokens) > 2 && tokens[0] == "-A" && tokens[1] == chain {
			keys = append(keys, egressRuleKey(tokens))
		}
	}
	return keys, nil
}

// listChain is iptables -S for one chain, empty when the chain does not
// exist: iptables -S chain exits with status 1 and says "No chain/target/
// match by that name", nft and legacy alike, or in some versions says the
// chain does not exist, or, as iptables-nft 1.8.9 does, calls it
// incompatible, which counts only when the full listing has no such chain.
// Any other failure, such as a chain holding a rule iptables cannot print,
// is an error.
func (f *ExecFirewall) listChain(fam egressFamily, chain string) (string, error) {
	listing, err := f.run("", fam.iptables, "-S", chain)
	if err != nil {
		cmd, said, failed := strings.Cut(err.Error(), ": exit status 1: ")
		if !failed || cmd != fam.iptables+" -S "+chain {
			return "", err
		}
		if strings.Contains(said, "No chain/target/match by that name") || strings.Contains(said, "does not exist") && strings.Contains(said, chain) {
			return "", nil
		}
		if strings.Contains(said, "incompatible") {
			if all, aerr := f.run("", fam.iptables, "-S"); aerr == nil && !slices.ContainsFunc(strings.Split(all, "\n"), func(l string) bool {
				return slices.Equal(ruleTokens(l), []string{"-N", chain})
			}) {
				return "", nil
			}
		}
		return "", err
	}
	return listing, nil
}

// ruleTokens splits a line of iptables -S output into its words. A word in
// double quotes, as iptables writes one holding spaces or quotes, is one
// word without the quotes, a backslash in it escaping the next character.
func ruleTokens(line string) []string {
	var out []string
	var cur strings.Builder
	word, quoted, escaped := false, false, false
	for _, r := range line {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case quoted && r == '\\':
			escaped = true
		case r == '"':
			quoted = !quoted
			word = true
		case !quoted && (r == ' ' || r == '\t'):
			if word {
				out = append(out, cur.String())
				cur.Reset()
				word = false
			}
		default:
			cur.WriteRune(r)
			word = true
		}
	}
	if word {
		out = append(out, cur.String())
	}
	return out
}

// ruleTarget is the chain or target a rule's last -j or -g names, which is
// where iptables -S writes the rule's own.
func ruleTarget(tokens []string) string {
	for i := len(tokens) - 2; i >= 0; i-- {
		switch tokens[i] {
		case "-j", "-g", "--jump", "--goto":
			return tokens[i+1]
		}
	}
	return ""
}

// egressRuleKeys is egressRuleKey of each rule in egressRules output.
func egressRuleKeys(rules string) []string {
	var keys []string
	for line := range strings.SplitSeq(rules, "\n") {
		if strings.HasPrefix(line, "-A ") {
			keys = append(keys, egressRuleKey(ruleTokens(line)))
		}
	}
	return keys
}

// egressRuleKey is every word of a rule after its chain, quoted, so any
// negation, match or option added to a rule changes it. Only what iptables
// -S writes differently from egressRules is normalized: the -m tcp or -m
// udp it adds after -p tcp or -p udp, the order of conntrack states, and
// addresses, which glibc writes otherwise than Go for some IPv6 ones, such
// as ::1.2.3.4.
func egressRuleKey(tokens []string) string {
	var key []string
	for i := 2; i < len(tokens); i++ {
		t := tokens[i]
		if t == "-m" && i+1 < len(tokens) && tokens[i-2] == "-p" && tokens[i-1] == tokens[i+1] && (tokens[i+1] == "tcp" || tokens[i+1] == "udp") {
			i++
			continue
		}
		if i > 2 && (tokens[i-1] == "-d" || tokens[i-1] == "-s") {
			if p, err := netip.ParsePrefix(t); err == nil {
				t = p.String()
			}
		}
		if i > 2 && tokens[i-1] == "--ctstate" {
			states := strings.Split(t, ",")
			slices.Sort(states)
			t = strings.Join(states, ",")
		}
		key = append(key, strconv.Quote(t))
	}
	return strings.Join(key, " ")
}

// Remove unhooks and deletes the chain. It is best effort.
func (f *ExecFirewall) Remove() {
	for _, fam := range f.families {
		_, _ = f.run("", append([]string{fam.iptables, "-D", "OUTPUT"}, f.jumpArgs()...)...)
		_, _ = f.run("", fam.iptables, "-F", f.chain)
		_, _ = f.run("", fam.iptables, "-X", f.chain)
	}
	f.families = nil
	f.applied = nil
}

// removeStale deletes, for one family, the egress chains and jumps whose
// owner is gone: those without an owner, from before chains were per
// serve or left without a jump, and those whose owner shares this pid
// namespace and no longer runs. A live chain whose uids overlap this one's
// is reported, once for both families, since executors in the overlap then
// reach only what both chains allow.
func (f *ExecFirewall) removeStale(fam egressFamily) {
	listing, err := f.run("", fam.iptables, "-S")
	if err != nil {
		return
	}
	for _, c := range parseEgressChains(listing) {
		if !f.stale(c) {
			if !fam.v6 && c.uidFrom <= f.uidTo && f.uidFrom <= c.uidTo {
				f.warn("another serve's executor egress chain covers some of the same uids; executors there reach only what both serves allow, so give each serve its own ARTEX_EXEC_UID range", "chain", c.name, "pid", c.pid)
			}
			continue
		}
		f.removeChain(fam, c, false)
	}
}

func (f *ExecFirewall) jumpArgs() []string {
	return []string{"-m", "owner", "--uid-owner", f.UIDRange(), "-m", "comment", "--comment", f.owner(), "-j", f.chain}
}

func (f *ExecFirewall) owner() string {
	return "artex-cc:pid=" + strconv.Itoa(f.pid) + ":pidns=" + f.pidNS
}

// UIDRange is the uids the firewall applies to, as iptables writes it.
func (f *ExecFirewall) UIDRange() string {
	return strconv.Itoa(f.uidFrom) + "-" + strconv.Itoa(f.uidTo)
}

// Chain is the name of the firewall's chain.
func (f *ExecFirewall) Chain() string { return f.chain }

// IPv4Only reports whether Install restricted IPv4 only.
func (f *ExecFirewall) IPv4Only() bool { return len(f.families) == 1 }

type egressChainInfo struct {
	name           string
	jumps          []string
	pid            int
	pidNS          string
	uidFrom, uidTo int
}

// isEgressChain reports whether name is an executor egress chain: one of a
// serve's own, or the shared chain of earlier versions.
func isEgressChain(name string) bool {
	suffix, ok := strings.CutPrefix(name, egressChain+"-")
	return name == egressChain || ok && len(suffix) == 8 && strings.Trim(suffix, "0123456789abcdef") == ""
}

// parseEgressChains finds the egress chains in iptables -S output, with
// the OUTPUT rules that jump to each and the owner and uids those name.
func parseEgressChains(listing string) []egressChainInfo {
	var out []egressChainInfo
	byName := map[string]int{}
	get := func(name string) *egressChainInfo {
		i, ok := byName[name]
		if !ok {
			i = len(out)
			byName[name] = i
			out = append(out, egressChainInfo{name: name})
		}
		return &out[i]
	}
	for line := range strings.SplitSeq(listing, "\n") {
		line = strings.TrimSpace(line)
		f := ruleTokens(line)
		if len(f) == 2 && f[0] == "-N" && isEgressChain(f[1]) {
			get(f[1])
			continue
		}
		if len(f) < 2 || f[0] != "-A" || f[1] != "OUTPUT" {
			continue
		}
		target := ruleTarget(f)
		if !isEgressChain(target) {
			continue
		}
		c := get(target)
		c.jumps = append(c.jumps, line)
		vals := map[string]string{}
		for i := 2; i+1 < len(f); i++ {
			if _, seen := vals[f[i]]; !seen {
				vals[f[i]] = f[i+1]
			}
		}
		for kv := range strings.SplitSeq(strings.TrimPrefix(vals["--comment"], "artex-cc:"), ":") {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "pid":
				c.pid, _ = strconv.Atoi(v)
			case "pidns":
				c.pidNS = v
			}
		}
		from, to, ok := strings.Cut(vals["--uid-owner"], "-")
		if !ok {
			to = from
		}
		c.uidFrom, _ = strconv.Atoi(from)
		c.uidTo, _ = strconv.Atoi(to)
	}
	return out
}

// egressRules is the iptables-restore input that replaces the chain's rules
// for one address family, leaving the rest of the filter table alone.
// Allowed traffic returns to OUTPUT and is never accepted here. The last
// rule answers with an ICMP error, since a reset or port unreachable would
// show a host executors never reached as one with closed ports. The closed
// ports are this host's own, so a reset misleads nobody there.
//
// The kernel sends such an answer to the packet's source, itself and thus
// past this chain, and over IPv6 any program may bind an address that is not
// the host's. So a packet from one is dropped first, before loopback, where
// a closed port answers too. IPv4 has no route for such a packet.
func egressRules(v6 bool, chain string, closed closedPorts, nameservers []netip.Addr, proxies []netip.AddrPort, allow []netip.Prefix) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*filter\n:%s - [0:0]\n", chain)
	rule := func(format string, a ...any) {
		fmt.Fprintf(&b, "-A %s "+format+"\n", append([]any{chain}, a...)...)
	}
	if v6 {
		rule("-m addrtype ! --src-type LOCAL -j DROP")
	}
	for _, p := range closed.all {
		rule("-p tcp --dport %d -m addrtype --dst-type LOCAL -j REJECT --reject-with tcp-reset", p)
	}
	for _, p := range closed.base {
		rule("-p tcp --dport %d -m owner --uid-owner %d -m addrtype --dst-type LOCAL -j REJECT --reject-with tcp-reset", p, closed.baseUID)
	}
	rule("-o lo -j RETURN")
	rule("-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
	for _, ns := range nameservers {
		ns = ns.Unmap().WithZone("")
		if ns.Is6() != v6 || ns.IsLoopback() {
			continue
		}
		for _, proto := range []string{"udp", "tcp"} {
			rule("-d %s -p %s --dport 53 -j RETURN", netip.PrefixFrom(ns, ns.BitLen()), proto)
		}
	}
	for _, p := range proxies {
		if p.Addr().Is6() == v6 {
			rule("-d %s -p tcp --dport %d -j RETURN", netip.PrefixFrom(p.Addr(), p.Addr().BitLen()), p.Port())
		}
	}
	for _, p := range allow {
		if p.Addr().Is6() == v6 {
			rule("-d %s -j RETURN", p)
		}
	}
	if v6 {
		rule("-j REJECT --reject-with icmp6-adm-prohibited")
	} else {
		rule("-j REJECT --reject-with icmp-admin-prohibited")
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// ResolveEgressPin reads ARTEX_EXEC_EGRESS_PIN: whether scope mode holds a
// domain rule to the addresses it first resolved to.
func ResolveEgressPin(getenv func(string) string) (bool, error) {
	switch v := strings.ToLower(strings.TrimSpace(getenv("ARTEX_EXEC_EGRESS_PIN"))); v {
	case "", "on":
		return true, nil
	case "off":
		return false, nil
	default:
		return false, fmt.Errorf("ARTEX_EXEC_EGRESS_PIN=%q must be on or off", v)
	}
}

// ScopeEgress is what executors may reach directly in scope mode: every IP
// and CIDR rule, and the addresses each domain rule's own name resolves to.
// Names under a domain rule that are not themselves rules stay reachable
// only through the proxy, since they cannot be listed in advance. A rule
// refused as too broad, or a name that does not resolve, adds nothing.
//
// Whoever runs a name's DNS, often the target, can point it anywhere, so a
// domain rule's name is pinned to the addresses its first successful
// resolution returned, shared by every rule naming it. A later address
// outside the pin and the IP rules is reported once to alert and, while
// pinning is on, left to the proxy. Pins live in memory: removing the last
// rule naming a name drops its pin, and a restart pins every rule afresh. It is not safe for concurrent use.
type ScopeEgress struct {
	pin      bool
	alert    func(DNSMove)
	pins     map[string]domainPin
	internal *internalFilter
}

func NewScopeEgress(pin bool, alert func(DNSMove)) *ScopeEgress {
	return &ScopeEgress{pin: pin, alert: alert}
}

// Allow resolves rules and returns the prefixes executors may reach directly.
func (s *ScopeEgress) Allow(ctx context.Context, rules []tools.ScopeRule, lookup func(context.Context, string) ([]netip.Addr, error)) []netip.Prefix {
	ipScope, domains := scopeTargets(ctx, rules, lookup)
	if s.internal != nil {
		domains = s.internal.drop(ctx, ipScope, domains, lookup)
	}
	allow, pins, moved := pinDomains(s.pins, ipScope, domains, s.pin)
	s.pins = pins
	if s.alert != nil {
		for _, m := range moved {
			s.alert(m)
		}
	}
	return allow
}

// DNSMove is an address a pinned domain rule's name newly resolved to,
// outside its pin and the IP rules. Allowed says whether it was allowed
// directly anyway, with pinning off.
type DNSMove struct {
	Kind, Value, Name string
	Pinned            []netip.Addr
	Addr              netip.Addr
	Allowed           bool
}

type domainPin struct {
	addrs    []netip.Addr
	reported map[netip.Addr]bool
}

type domainResolution struct {
	kind, value, name string
	addrs             []netip.Addr
}

func hostPrefix(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen())
}

// scopeTargets splits rules into the prefixes of IP and CIDR rules, and of
// domain rules naming an address, and what each other domain rule's name
// resolved to, no addresses when the lookup failed.
func scopeTargets(ctx context.Context, rules []tools.ScopeRule, lookup func(context.Context, string) ([]netip.Addr, error)) ([]netip.Prefix, []domainResolution) {
	var ipScope []netip.Prefix
	var domains []domainResolution
	seen := map[string]bool{}
	for _, r := range rules {
		v := strings.TrimSpace(r.Value)
		switch r.Kind {
		case "ip", "cidr":
			if p, err := netip.ParsePrefix(v); err == nil {
				if p.Addr().Is4In6() {
					p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
				}
				ipScope = append(ipScope, p)
			} else if a, err := netip.ParseAddr(v); err == nil {
				ipScope = append(ipScope, hostPrefix(a))
			}
		case "root_domain", "subdomain", "domain":
			name := hostname.ASCII(strings.TrimPrefix(v, "*."))
			if a, err := netip.ParseAddr(name); err == nil {
				ipScope = append(ipScope, hostPrefix(a))
				continue
			}
			d := domainResolution{kind: r.Kind, value: v, name: name}
			if seen[name] {
				continue
			}
			seen[name] = true
			if addrs, err := lookup(ctx, name); err == nil {
				for _, a := range addrs {
					if a = a.Unmap().WithZone(""); a.IsValid() && !a.IsUnspecified() {
						d.addrs = append(d.addrs, a)
					}
				}
			}
			domains = append(domains, d)
		}
	}
	return ipScope, domains
}

// maxDNSMoveReports bounds the alerts, and the memory, one name whose DNS
// returns fresh addresses on every refresh can cause.
const maxDNSMoveReports = 32

// pinDomains decides what executors may reach directly from the IP rules'
// prefixes and this refresh's domain resolutions, and returns the pins to
// keep and the addresses to report. A name's first resolution with
// addresses becomes its pin, a failed lookup keeps it, and a name no longer
// listed loses it. An address in neither the pin nor ipScope is reported
// once, up to maxDNSMoveReports per pin, and allowed only when pin is false.
func pinDomains(pins map[string]domainPin, ipScope []netip.Prefix, domains []domainResolution, pin bool) ([]netip.Prefix, map[string]domainPin, []DNSMove) {
	seen := map[netip.Prefix]bool{}
	var allow []netip.Prefix
	add := func(p netip.Prefix) {
		p = p.Masked()
		if !p.IsValid() || p.Addr().IsUnspecified() || seen[p] {
			return
		}
		seen[p] = true
		allow = append(allow, p)
	}
	for _, p := range ipScope {
		add(p)
	}
	inIPScope := func(a netip.Addr) bool {
		return slices.ContainsFunc(ipScope, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	next := map[string]domainPin{}
	var moved []DNSMove
	for _, d := range domains {
		old, pinned := pins[d.name]
		if !pinned {
			for _, a := range d.addrs {
				add(hostPrefix(a))
			}
			if len(d.addrs) > 0 {
				addrs := slices.Clone(d.addrs)
				slices.SortFunc(addrs, netip.Addr.Compare)
				next[d.name] = domainPin{addrs: slices.Compact(addrs)}
			}
			continue
		}
		cur := domainPin{addrs: old.addrs, reported: maps.Clone(old.reported)}
		for _, a := range d.addrs {
			switch {
			case slices.Contains(old.addrs, a), inIPScope(a):
				add(hostPrefix(a))
				continue
			case !pin:
				add(hostPrefix(a))
			}
			if cur.reported[a] || len(cur.reported) >= maxDNSMoveReports {
				continue
			}
			if cur.reported == nil {
				cur.reported = map[netip.Addr]bool{}
			}
			cur.reported[a] = true
			moved = append(moved, DNSMove{Kind: d.kind, Value: d.value, Name: d.name, Pinned: old.addrs, Addr: a, Allowed: !pin})
		}
		next[d.name] = cur
	}
	slices.SortFunc(allow, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return allow, next, moved
}

// EgressMoveAlert reports a DNSMove as an egress.scope_dns_moved alert on
// the agent audit stream, and logs it.
func EgressMoveAlert(auditor tools.AuditEmitter) func(DNSMove) {
	return func(m DNSMove) {
		pinned := make([]string, len(m.Pinned))
		for i, a := range m.Pinned {
			pinned[i] = a.String()
		}
		action := "proxy_only"
		if m.Allowed {
			action = "allowed"
		}
		slog.Warn("an in-scope domain resolved outside its pinned addresses and the IP scope", "rule", m.Value, "name", m.Name, "address", m.Addr, "pinned", pinned, "action", action)
		if auditor == nil {
			return
		}
		body := fmt.Sprintf("in-scope %s now resolves to %s, outside its pinned addresses %s and the IP scope", m.Name, m.Addr, strings.Join(pinned, ", "))
		if m.Allowed {
			body += "; allowed directly since ARTEX_EXEC_EGRESS_PIN=off"
		} else {
			body += "; reachable only through the recording proxy"
		}
		a := audit.Alert{
			Rule:     audit.Rule{Name: "egress.scope_dns_moved", Description: "In-scope domain resolved outside its pinned addresses and the IP scope", Category: "scope"},
			Severity: audit.AlertWarning,
			Reason:   body,
			Domain:   audit.RegisteredDomain(m.Name),
			NoDedup:  true,
			Attrs: map[string]any{
				"artex.scope_rule_kind":         m.Kind,
				"artex.scope_rule":              m.Value,
				"server.address":                m.Name,
				"artex.egress.address":          m.Addr.String(),
				"artex.egress.pinned_addresses": pinned,
				"artex.egress.action":           action,
			},
		}
		if err := auditor.Alert(audit.StreamAgent, a); err != nil {
			slog.Warn("could not record an egress DNS move in the audit log", "name", m.Name, "err", err)
		}
	}
}

// More kinds of EgressFirewallEvent, besides those of EgressRepair.
const (
	EgressUnverified = "unverified"
	EgressContested  = "contested"
	EgressLost       = "lost"
)

// EgressFirewallEvent is something to report about the executor egress
// firewall: what Update put right (EgressRestored, EgressStaleRemoved),
// that it could not be checked (EgressUnverified), that it keeps being
// changed (EgressContested), or that it could not be put back or checked
// and serve stops (EgressLost). Count is how many times it happened since
// the last report of the same kind and details.
type EgressFirewallEvent struct {
	Kind    string
	Details []string
	Count   int
	Err     error
}

var egressFirewallRules = map[string]struct {
	description string
	severity    audit.AlertSeverity
	log         string
}{
	EgressRestored:     {"Executor egress firewall changed and restored", audit.AlertWarning, "the executor egress firewall was changed by something else in the network namespace and has been put back"},
	EgressStaleRemoved: {"Stale executor egress chain removed", audit.AlertWarning, "removed executor egress chains whose serve is gone"},
	EgressUnverified:   {"Executor egress firewall could not be checked", audit.AlertWarning, "the executor egress firewall could not be checked; serve stops if it still cannot be"},
	EgressContested:    {"Executor egress firewall repeatedly changed", audit.AlertHigh, "the executor egress firewall keeps being changed by something else in the network namespace; executors may be unrestricted for a moment each time"},
	EgressLost:         {"Executor egress firewall not restored or not verifiable", audit.AlertHigh, "the executor egress firewall could not be put back or checked; executors' egress may be unrestricted, so serve stops"},
}

// EgressFirewallAlert reports ev as an egress.firewall_<kind> artex.alert
// on the agent audit stream, and logs it.
func EgressFirewallAlert(auditor tools.AuditEmitter, chain string, ev EgressFirewallEvent) {
	r := egressFirewallRules[ev.Kind]
	args := []any{"chain", chain, "count", ev.Count}
	if len(ev.Details) > 0 {
		args = append(args, "details", ev.Details)
	}
	body := "executor egress chain " + chain + ": " + r.log
	if len(ev.Details) > 0 {
		body += ": " + strings.Join(ev.Details, "; ")
	}
	if ev.Count > 1 {
		body += fmt.Sprintf(" (%d times)", ev.Count)
	}
	attrs := map[string]any{
		"artex.egress.chain":       chain,
		"artex.egress.occurrences": ev.Count,
	}
	if len(ev.Details) > 0 {
		attrs["artex.egress.details"] = ev.Details
	}
	if ev.Err != nil {
		args = append(args, "err", ev.Err)
		body += ": " + ev.Err.Error()
		attrs["error.message"] = ev.Err.Error()
	}
	if r.severity.Severity() == audit.SeverityError {
		slog.Error(r.log, args...)
	} else {
		slog.Warn(r.log, args...)
	}
	if auditor == nil {
		return
	}
	a := audit.Alert{
		Rule:     audit.Rule{Name: "egress.firewall_" + ev.Kind, Description: r.description, Category: "egress"},
		Severity: r.severity,
		Reason:   body,
		Attrs:    attrs,
		NoDedup:  true,
	}
	if err := auditor.Alert(audit.StreamAgent, a); err != nil {
		slog.Warn("could not record an egress firewall change in the audit log", "chain", chain, "err", err)
	}
}

// proxyLookupTimeout bounds ProxyEgress's lookup of the proxy's host name.
const proxyLookupTimeout = 10 * time.Second

// ProxyEgress is where executors reach the recording proxy listening on
// listen, a host and port, beyond loopback: the addresses its host names,
// looked up within proxyLookupTimeout. A listener on loopback or on every
// interface is reached through loopback, which the chain allows anyway, so
// it adds nothing.
func ProxyEgress(ctx context.Context, listen string, lookup func(context.Context, string) ([]netip.Addr, error)) ([]netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("proxy port %q: %w", portStr, err)
	}
	if host == "" || host == "localhost" {
		return nil, nil
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else {
		lctx, cancel := context.WithTimeout(ctx, proxyLookupTimeout)
		addrs, err = lookup(lctx, host)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("resolving the proxy address %q: %w", host, err)
		}
	}
	var out []netip.AddrPort
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		if a.IsLoopback() || a.IsUnspecified() {
			continue
		}
		out = append(out, netip.AddrPortFrom(a, uint16(port)))
	}
	return out, nil
}

// ownHostAddress is the recording proxy's test for one of this host's own
// addresses or the unspecified address.
var ownHostAddress = traffic.OwnAddress

// LocalPorts is the ports of endpoints, each host:port, whose host is or
// resolves to an address of this host: loopback, one of its interfaces'
// addresses or the unspecified address, as the database's does where
// PostgreSQL runs on the same host, each name looked up within
// proxyLookupTimeout. A name that does not resolve adds nothing and an
// error.
func LocalPorts(ctx context.Context, endpoints []string, lookup func(context.Context, string) ([]netip.Addr, error)) ([]uint16, error) {
	var out []uint16
	var errs error
	for _, ep := range endpoints {
		host, portStr, err := net.SplitHostPort(ep)
		if err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("port %q: %w", portStr, err))
			continue
		}
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(host); err == nil {
			addrs = append(addrs, a)
		} else {
			lctx, cancel := context.WithTimeout(ctx, proxyLookupTimeout)
			addrs, err = lookup(lctx, host)
			cancel()
			if err != nil {
				errs = errors.Join(errs, fmt.Errorf("resolving %q: %w", host, err))
				continue
			}
		}
		if slices.ContainsFunc(addrs, func(a netip.Addr) bool { a = a.Unmap().WithZone(""); return a.IsLoopback() || ownHostAddress(a) }) && !slices.Contains(out, uint16(port)) {
			out = append(out, uint16(port))
		}
	}
	return out, errs
}

// Nameservers lists the nameserver addresses in resolv.conf content.
func Nameservers(resolvConf []byte) []netip.Addr {
	var out []netip.Addr
	for line := range strings.SplitSeq(string(resolvConf), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// ipv6InUse reports whether /proc/net/if_inet6 and /proc/net/ipv6_route
// content show an IPv6 address or route on an interface other than lo,
// link-local included, since that is enough to reach a host on the link.
func ipv6InUse(ifInet6, routes []byte) bool {
	for _, table := range [][]byte{ifInet6, routes} {
		for line := range strings.SplitSeq(string(table), "\n") {
			if f := strings.Fields(line); len(f) > 0 && f[len(f)-1] != "lo" {
				return true
			}
		}
	}
	return false
}

func hostIPv6InUse() bool {
	addrs, _ := os.ReadFile("/proc/net/if_inet6")
	routes, _ := os.ReadFile("/proc/net/ipv6_route")
	return ipv6InUse(addrs, routes)
}

// listening6Timeout bounds the connect listeningOnLoopback6 tries.
const listening6Timeout = 500 * time.Millisecond

// listeningOnLoopback6 reports whether something accepts a TCP connection
// on [::1]:port.
func listeningOnLoopback6(port uint16) bool {
	c, err := net.DialTimeout("tcp6", net.JoinHostPort("::1", strconv.Itoa(int(port))), listening6Timeout)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// ListensOnLoopback6 reports whether a TCP listener on listen, a host and
// port, reaches ::1, choosing the address as net.Listen does: an empty host
// or any unspecified address listens on both families, and a name listens
// on its first IPv4 address if it has one, else its first. A name that
// does not resolve counts as reaching ::1.
func ListensOnLoopback6(ctx context.Context, listen string, lookup func(context.Context, string) ([]netip.Addr, error)) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return true
	}
	if host == "" {
		return true
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		lctx, cancel := context.WithTimeout(ctx, proxyLookupTimeout)
		addrs, err = lookup(lctx, host)
		cancel()
		if err != nil || len(addrs) == 0 {
			return true
		}
	}
	a := addrs[0]
	if i := slices.IndexFunc(addrs, func(a netip.Addr) bool { return a.Unmap().Is4() }); i >= 0 {
		a = addrs[i]
	}
	a = a.WithZone("")
	return a.IsUnspecified() || a.Unmap() == netip.IPv6Loopback()
}

func processAlive(pid int) bool {
	_, err := os.Stat("/proc/" + strconv.Itoa(pid)) //nolint:gosec // an integer pid keeps the path under /proc
	return err == nil
}

// pidNamespace is this process's pid namespace inode, empty where there is
// none to read.
func pidNamespace() string {
	link, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(link, "pid:["), "]")
}

// iptablesTimeout bounds one iptables command, its 5-second wait for the
// xtables lock included.
const iptablesTimeout = 20 * time.Second

// runIPTables runs an iptables or iptables-restore command, waiting up to
// 5 seconds for the xtables lock another program such as dockerd holds,
// and killing it after iptablesTimeout.
func runIPTables(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), iptablesTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], append([]string{"-w", "5"}, args[1:]...)...) //nolint:gosec // fixed iptables binaries with generated rules
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return string(out), nil
}

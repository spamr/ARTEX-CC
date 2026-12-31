package audit

import (
	"fmt"
	"hash/maphash"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"
)

// DedupWindow is how often one dedup key may write an alert record. Repeats
// inside it only count; when it ends, a record with the count reports any that
// went unwritten. A key idle for a whole window starts its count again.
const DedupWindow = time.Hour

// maxAlertKeys bounds the dedup keys and the identities correlation tracks.
// Past it, an alert with a new key is written without being tracked, so a
// flood of distinct keys costs records, never memory or lost alerts.
const maxAlertKeys = 4096

// maxFineKeys bounds, per rule, the keys of alerts keyed on a Variant finer
// than their CoarseVariant. Past it, such an alert with a new key is keyed on
// its CoarseVariant, so a sweep across many subnets or hosts cannot fill the
// table every rule shares.
const maxFineKeys = maxAlertKeys / 4

// maxKeyHosts bounds the distinct hosts a key counts, which covers every
// address of an IPv4 /24, and sampleHosts is how many of them its records
// list.
const (
	maxKeyHosts = 256
	sampleHosts = 5
)

// A Detector inspects every record written to the audit streams, except
// alerts and heartbeats, and returns the alerts it raises. It runs on the
// producer's goroutine, so it must be quick. An alert it leaves without an
// identity, registered domain, exchange or subject event takes them from the
// record, and its time defaults to the record's.
//
// A detector that needs values the record does not hold, such as a request
// body, runs where they are and calls Log.Alert instead.
type Detector interface {
	Detect(rec *Record) []Alert
}

type DetectorFunc func(rec *Record) []Alert

func (f DetectorFunc) Detect(rec *Record) []Alert { return f(rec) }

// Correlation raises an alert to at least Severity when its identity has also
// raised every other signal in Signals within Window before it. Alerts
// without an identity are never correlated.
type Correlation struct {
	Name     string
	Signals  []string
	Window   time.Duration
	Severity AlertSeverity
}

type alertKey struct{ signal, identity, domain, variant string }

type alertState struct {
	first, last time.Time
	count       int64
	written     time.Time
	writtenSev  AlertSeverity
	pending     *Alert
	stream      Stream
	fine        bool
	hosts       map[uint64]struct{}
	sample      []string
}

type sighting struct {
	at      time.Time
	subject string
}

type detections struct {
	detectors    []Detector
	correlations []Correlation

	mu     sync.Mutex
	closed bool
	states map[alertKey]*alertState
	fine   map[string]int
	seed   maphash.Seed
	seen   map[string]map[string]sighting
}

func newDetections(opts Options) *detections {
	return &detections{
		detectors:    opts.Detectors,
		correlations: opts.Correlations,
		states:       map[alertKey]*alertState{},
		fine:         map[string]int{},
		seed:         maphash.MakeSeed(),
		seen:         map[string]map[string]sighting{},
	}
}

// Alert writes a to stream as an artex.alert record, after correlation and
// deduplication: a repeat of its (signal, identity and its trust, registered
// domain, Variant) key within DedupWindow is counted but not written, unless
// correlation or the detector raised its severity above the last one written,
// or a.NoDedup is set. A new key whose Variant is finer than its
// CoarseVariant, such as scope.out's per subnet or single-label name, is
// keyed on the CoarseVariant instead while the rule holds maxFineKeys such
// keys. Written records carry artex.alert.count, .first_seen and .last_seen,
// and for alerts with a Host, .distinct_hosts and .sample_hosts. An alert
// with a severity other than the five levels is rejected, and after Close
// every alert returns ErrClosed.
func (l *Log) Alert(stream Stream, a Alert) error {
	if a.Severity.rank() < 0 {
		return fmt.Errorf("audit alert %s: unknown severity %q", a.Rule.Name, a.Severity)
	}
	if a.Time.IsZero() {
		a.Time = l.opts.now()
	}
	ev, ok, err := l.detect.raise(stream, a)
	if !ok {
		return err
	}
	return l.Emit(stream, ev)
}

func (l *Log) runDetectors(rec *Record) {
	for _, d := range l.detect.detectors {
		for _, a := range d.Detect(rec) {
			fromSubject(&a, rec)
			if err := l.Alert(rec.Stream, a); err != nil {
				slog.Warn("could not write an audit alert", "rule", a.Rule.Name, "err", err)
			}
		}
	}
}

func fromSubject(a *Alert, rec *Record) {
	if a.Time.IsZero() {
		a.Time = rec.Time
	}
	if a.SubjectEventID == "" {
		a.SubjectEventID = rec.UID
	}
	if a.ExchangeID == "" {
		a.ExchangeID, _ = rec.Attrs["artex.exchange_id"].(string)
	}
	if a.Domain == "" {
		a.Domain, _ = rec.Attrs["artex.registered_domain"].(string)
	}
	if a.Identity == "" {
		a.Identity, _ = rec.Attrs["artex.identity"].(string)
		if a.Identity != "" {
			a.Attrs = maps.Clone(a.Attrs)
			if a.Attrs == nil {
				a.Attrs = map[string]any{}
			}
			for _, k := range []string{"artex.attribution.identity_source", "artex.attribution.identity_trust"} {
				if v, ok := rec.Attrs[k]; ok {
					a.Attrs[k] = v
				}
			}
		}
	}
}

// identityKey separates identities by trust, so a claimed label never
// merges with a verified identity of the same name.
func identityKey(a *Alert) string {
	if a.Identity == "" {
		return ""
	}
	trust, _ := a.Attrs["artex.attribution.identity_trust"].(string)
	return trust + "\x00" + a.Identity
}

func (d *detections) raise(stream Stream, a Alert) (Event, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return Event{}, false, ErrClosed
	}
	id := identityKey(&a)
	d.correlate(id, &a)

	key := alertKey{a.Rule.Name, id, a.Domain, a.Variant}
	fine := a.CoarseVariant != "" && a.CoarseVariant != a.Variant
	st := d.states[key]
	if st == nil && fine && d.fine[a.Rule.Name] >= maxFineKeys {
		key.variant, fine = a.CoarseVariant, false
		st = d.states[key]
	}
	if st == nil {
		st = &alertState{first: a.Time, last: a.Time}
		if len(d.states) >= maxAlertKeys {
			st.count = 1
			st.addHost(d.seed, a.Host)
			return st.event(a), true, nil
		}
		if fine {
			st.fine = true
			d.fine[a.Rule.Name]++
		}
		d.states[key] = st
	}
	st.count++
	st.addHost(d.seed, a.Host)
	if a.Time.After(st.last) {
		st.last = a.Time
	}
	if a.Time.Before(st.first) {
		st.first = a.Time
	}
	if !a.NoDedup && !st.written.IsZero() && a.Time.Sub(st.written) < DedupWindow && a.Severity.rank() <= st.writtenSev.rank() {
		st.pending = &a
		st.stream = stream
		return Event{}, false, nil
	}
	st.pending = nil
	if a.Time.After(st.written) {
		st.written = a.Time
	}
	st.writtenSev = a.Severity
	return st.event(a), true, nil
}

// correlate raises a's severity to the highest correlation it completes and
// records the sighting of its signal. Alerts without an identity, and every
// alert when no correlation is configured, are not tracked.
func (d *detections) correlate(id string, a *Alert) {
	if id == "" || len(d.correlations) == 0 {
		return
	}
	seen := d.seen[id]
	var best *Correlation
	var related []string
	for i := range d.correlations {
		c := &d.correlations[i]
		if !slices.Contains(c.Signals, a.Rule.Name) || (best != nil && c.Severity.rank() <= best.Severity.rank()) {
			continue
		}
		var subjects []string
		matched := true
		for _, sig := range c.Signals {
			if sig == a.Rule.Name {
				continue
			}
			s, ok := seen[sig]
			if !ok || a.Time.Sub(s.at) > c.Window {
				matched = false
				break
			}
			if s.subject != "" {
				subjects = append(subjects, s.subject)
			}
		}
		if matched {
			best, related = c, subjects
		}
	}
	if best != nil {
		if best.Severity.rank() > a.Severity.rank() {
			a.Severity = best.Severity
		}
		a.Attrs = maps.Clone(a.Attrs)
		if a.Attrs == nil {
			a.Attrs = map[string]any{}
		}
		a.Attrs["artex.alert.correlation"] = best.Name
		if len(related) > 0 {
			slices.Sort(related)
			a.Attrs["artex.alert.related_event_ids"] = slices.Compact(related)
		}
	}
	if seen == nil {
		if len(d.seen) >= maxAlertKeys {
			return
		}
		seen = map[string]sighting{}
		d.seen[id] = seen
	}
	if prev, ok := seen[a.Rule.Name]; !ok || !a.Time.Before(prev.at) {
		seen[a.Rule.Name] = sighting{at: a.Time, subject: a.SubjectEventID}
	}
}

func (st *alertState) addHost(seed maphash.Seed, host string) {
	if host == "" || len(st.hosts) >= maxKeyHosts {
		return
	}
	h := maphash.String(seed, host)
	if _, ok := st.hosts[h]; ok {
		return
	}
	if st.hosts == nil {
		st.hosts = map[uint64]struct{}{}
	}
	st.hosts[h] = struct{}{}
	if len(st.sample) < sampleHosts {
		st.sample = append(st.sample, CutHost(host))
	}
}

func (st *alertState) event(a Alert) Event {
	ev := a.Event()
	ev.Attrs["artex.alert.count"] = st.count
	ev.Attrs["artex.alert.first_seen"] = st.first.UTC().Format(timeLayout)
	ev.Attrs["artex.alert.last_seen"] = st.last.UTC().Format(timeLayout)
	if len(st.hosts) > 0 {
		ev.Attrs["artex.alert.distinct_hosts"] = int64(len(st.hosts))
		ev.Attrs["artex.alert.sample_hosts"] = slices.Clone(st.sample)
	}
	return ev
}

type pendingAlert struct {
	stream Stream
	ev     Event
}

// flush returns a record for every key whose window has ended, or every key
// when all is set, with repeats not yet written, and forgets keys and
// sightings idle for longer than they can matter.
func (d *detections) flush(now time.Time, all bool) []pendingAlert {
	d.mu.Lock()
	defer d.mu.Unlock()
	if all {
		d.closed = true
	}
	var out []pendingAlert
	for k, st := range d.states {
		if st.pending != nil && (all || now.Sub(st.written) >= DedupWindow) {
			a := *st.pending
			a.Time = st.last
			out = append(out, pendingAlert{st.stream, st.event(a)})
			st.pending = nil
			st.written = now
			st.writtenSev = a.Severity
			continue
		}
		if st.pending == nil && now.Sub(st.last) >= DedupWindow && now.Sub(st.written) >= DedupWindow {
			delete(d.states, k)
			if st.fine {
				d.fine[k.signal]--
			}
		}
	}
	var keep time.Duration
	for _, c := range d.correlations {
		keep = max(keep, c.Window)
	}
	for id, seen := range d.seen {
		for sig, s := range seen {
			if now.Sub(s.at) > keep {
				delete(seen, sig)
			}
		}
		if len(seen) == 0 {
			delete(d.seen, id)
		}
	}
	return out
}

func (l *Log) flushAlerts(all bool) {
	for _, p := range l.detect.flush(l.opts.now(), all) {
		if err := l.Emit(p.stream, p.ev); err != nil {
			slog.Warn("could not write an audit alert", "rule", p.ev.Attrs["security_rule.name"], "err", err)
		}
	}
}

// Package metrics provides process-local numerical observations (ADR-124).
// Definitions are trusted application code, never configuration or request input.
// No collector, listener, catalog or observation hook is installed implicitly.
package metrics

import (
	"bytes"
	"errors"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// MaxSeries is the ceiling for one process, histogram samples included
// (P4-08 section 07, initial value).
const MaxSeries = 512

type Kind string

const (
	Counter Kind = "counter"
	Gauge   Kind = "gauge"
	// Histogram families have no labels.
	Histogram Kind = "histogram"
)

var (
	ErrDefinition  = errors.New("metrics: invalid or duplicate definition")
	ErrCardinality = errors.New("metrics: series cap exceeded")
	ErrLabels      = errors.New("metrics: labels not allowlisted")
	ErrUpdate      = errors.New("metrics: invalid update")
)

var (
	metricName = regexp.MustCompile(`^zedhub_[a-zA-Z_][a-zA-Z0-9_]*$`)
	category   = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
)

type Labels map[string]string

// Definition lists the complete finite label domains (ADR-124, AB-21).
// Reason domains must be static reviewed categories, never observed user values.
type Definition struct {
	Name   string
	Help   string
	Kind   Kind
	Labels map[string][]string
	// Bounds are the upper bounds of a histogram in ascending order, without +Inf.
	Bounds []float64
}

type sample struct {
	labels string
	value  float64
}

type family struct {
	name    string
	help    string
	kind    Kind
	keys    []string
	samples map[string]*sample
	order   []string
	// bounds, buckets and count belong to a histogram; its sum is in samples.
	bounds  []float64
	buckets []uint64
	count   uint64
}

// Registry owns all samples under mu; exporting never invokes a writer under mu.
// Zero values are not usable; New requires an explicit cardinality budget.
type Registry struct {
	mu       sync.RWMutex
	cap      int
	series   int
	families map[string]*family
}

func New(maxSeries int) (*Registry, error) {
	if maxSeries < 1 || maxSeries > MaxSeries {
		return nil, ErrCardinality
	}
	return &Registry{cap: maxSeries, families: make(map[string]*family)}, nil
}

// Register eagerly creates zero-valued samples so observations cannot grow storage
// or create new label values (AB-05, AB-21). Refusal leaves the registry unchanged.
func (r *Registry) Register(d Definition) error {
	if r == nil || r.families == nil {
		return ErrDefinition
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !metricName.MatchString(d.Name) || !validKind(d) || strings.ContainsRune(d.Help, '\r') || r.families[d.Name] != nil {
		return ErrDefinition
	}
	f := &family{name: d.Name, help: d.Help, kind: d.Kind, samples: make(map[string]*sample), bounds: slices.Clone(d.Bounds)}
	for k := range d.Labels {
		f.keys = append(f.keys, k)
	}
	slices.Sort(f.keys)
	domains := make([][]string, len(f.keys))
	count := 1
	if d.Kind == Histogram {
		f.buckets = make([]uint64, len(f.bounds)+1)
		count = len(f.buckets) + 2 // The sum and the count are samples too.
		if count > r.cap {
			return ErrCardinality
		}
	}
	for i, k := range f.keys {
		if k != "component" && k != "outcome" && k != "reason" {
			return ErrDefinition
		}
		values := slices.Clone(d.Labels[k])
		if len(values) == 0 {
			return ErrDefinition
		}
		slices.Sort(values)
		for j, v := range values {
			if !category.MatchString(v) || (j > 0 && values[j-1] == v) {
				return ErrDefinition
			}
			if k == "component" && v != "zedhubd" && v != "zedhub-controller" {
				return ErrDefinition
			}
			if k == "outcome" && v != "success" && v != "failure" {
				return ErrDefinition
			}
		}
		// Check division first to avoid integer overflow from a large Cartesian product.
		if len(values) > r.cap/count {
			return ErrCardinality
		}
		count *= len(values)
		domains[i] = values
	}
	if count > r.cap-r.series {
		return ErrCardinality
	}
	var expand func(int, []string)
	expand = func(i int, values []string) {
		if i < len(f.keys) {
			for _, v := range domains[i] {
				expand(i+1, append(values, v))
			}
			return
		}
		key := strings.Join(values, "\x00")
		var pairs []string
		for j, k := range f.keys {
			pairs = append(pairs, k+"="+strconv.Quote(values[j]))
		}
		labelText := ""
		if len(pairs) > 0 {
			labelText = "{" + strings.Join(pairs, ",") + "}"
		}
		f.samples[key] = &sample{labels: labelText}
		f.order = append(f.order, key)
	}
	expand(0, nil)
	r.families[d.Name] = f
	r.series += count
	return nil
}

func validKind(d Definition) bool {
	switch d.Kind {
	case Counter, Gauge:
		return len(d.Bounds) == 0
	case Histogram:
		for i, b := range d.Bounds {
			if math.IsNaN(b) || math.IsInf(b, 0) || i > 0 && b <= d.Bounds[i-1] {
				return false
			}
		}
		return len(d.Bounds) != 0 && len(d.Labels) == 0
	default:
		return false
	}
}

// Observe records one value in a histogram.
func (r *Registry) Observe(name string, value float64) error {
	if r == nil || r.families == nil {
		return ErrUpdate
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.families[name]
	if f == nil || f.kind != Histogram || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		return ErrUpdate
	}
	sum := f.samples[""]
	if math.IsInf(sum.value+value, 0) {
		return ErrUpdate
	}
	i, _ := slices.BinarySearch(f.bounds, value)
	f.buckets[i]++
	f.count++
	sum.value += value
	return nil
}

// SetTotal copies a counter that lives elsewhere in the process. A smaller value
// comes from an older snapshot and is ignored, because a counter never falls.
func (r *Registry) SetTotal(name string, labels Labels, total uint64) error {
	return r.change(name, labels, float64(total), Counter, func(old, value float64) float64 { return max(old, value) })
}

func (r *Registry) Add(name string, labels Labels, delta float64) error {
	return r.change(name, labels, delta, Counter, func(old, value float64) float64 { return old + value })
}

func (r *Registry) Set(name string, labels Labels, value float64) error {
	return r.change(name, labels, value, Gauge, func(_, value float64) float64 { return value })
}

func (r *Registry) change(name string, labels Labels, value float64, kind Kind, merge func(old, value float64) float64) error {
	if r == nil || r.families == nil {
		return ErrUpdate
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.families[name]
	if f == nil || f.kind != kind || math.IsNaN(value) || math.IsInf(value, 0) || (kind == Counter && value < 0) {
		return ErrUpdate
	}
	if len(labels) != len(f.keys) {
		return ErrLabels
	}
	values := make([]string, len(f.keys))
	for i, k := range f.keys {
		v, ok := labels[k]
		// Category syntax also prevents separator collisions before lookup (AB-21).
		if !ok || !category.MatchString(v) {
			return ErrLabels
		}
		values[i] = v
	}
	s := f.samples[strings.Join(values, "\x00")]
	if s == nil {
		return ErrLabels
	}
	value = merge(s.value, value)
	if math.IsInf(value, 0) {
		return ErrUpdate
	}
	if value == 0 {
		value = 0
	}
	s.value = value
	return nil
}

func (f *family) appendHistogram(out []byte) []byte {
	var total uint64
	for i, n := range f.buckets {
		total += n
		bound := "+Inf"
		if i < len(f.bounds) {
			bound = strconv.FormatFloat(f.bounds[i], 'g', -1, 64)
		}
		out = append(out, f.name+`_bucket{le="`+bound+`"} `...)
		out = append(strconv.AppendUint(out, total, 10), '\n')
	}
	out = append(out, f.name+"_sum "...)
	out = append(strconv.AppendFloat(out, f.samples[""].value, 'g', -1, 64), '\n')
	out = append(out, f.name+"_count "...)
	return append(strconv.AppendUint(out, f.count, 10), '\n')
}

// Text returns an independent Prometheus text snapshot, with no collector I/O.
func (r *Registry) Text() []byte {
	if r == nil || r.families == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.families))
	for name := range r.families {
		names = append(names, name)
	}
	slices.Sort(names)
	var out []byte
	for _, name := range names {
		f := r.families[name]
		help := strings.ReplaceAll(strings.ReplaceAll(f.help, "\\", "\\\\"), "\n", "\\n")
		out = append(out, "# HELP "+name+" "+help+"\n# TYPE "+name+" "+string(f.kind)+"\n"...)
		if f.kind == Histogram {
			out = f.appendHistogram(out)
			continue
		}
		for _, key := range f.order {
			s := f.samples[key]
			out = append(out, name+s.labels+" "...)
			out = strconv.AppendFloat(out, s.value, 'g', -1, 64)
			out = append(out, '\n')
		}
	}
	return out
}

// WriteTo snapshots before calling the collector; the caller owns I/O deadlines
// and cancellation (P1-xx-metrics §08). No detached writer goroutine is created.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	if w == nil {
		return 0, ErrUpdate
	}
	if r == nil || r.families == nil {
		return 0, nil
	}
	return io.Copy(w, bytes.NewReader(r.Text()))
}

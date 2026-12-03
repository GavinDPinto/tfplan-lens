package analyze

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/GavinDPinto/tfplan-lens/internal/plan"
)

// Placeholders used instead of real values.
const (
	SensitivePlaceholder = "(sensitive)"
	UnknownPlaceholder   = "(known after apply)"
)

// AttrDiff is a single attribute-level difference between the before and
// after values of a resource. Sensitive values are always masked.
type AttrDiff struct {
	Path string `json:"path"`
	// Before and After are the values rendered for display; nil means the
	// attribute is null or absent on that side.
	Before *string `json:"-"`
	After  *string `json:"-"`
	// BeforeValue and AfterValue are the same values as JSON (strings,
	// numbers, lists, ...), with masked values replaced by placeholders.
	BeforeValue       any  `json:"before"`
	AfterValue        any  `json:"after"`
	Sensitive         bool `json:"sensitive,omitempty"`
	Unknown           bool `json:"unknown,omitempty"`
	ForcesReplacement bool `json:"forces_replacement,omitempty"`
}

// DiffKind describes the shape of an attribute change.
type DiffKind int

// Kinds of attribute change.
const (
	Changed DiffKind = iota
	Added
	Removed
)

// Kind reports whether the attribute was added, removed or changed.
func (d AttrDiff) Kind() DiffKind {
	switch {
	case d.Before == nil && d.After != nil:
		return Added
	case d.Before != nil && d.After == nil:
		return Removed
	}
	return Changed
}

// sensitiveName matches attribute names whose values should be hidden even
// when the provider did not mark them as sensitive.
var sensitiveName = regexp.MustCompile(`(?i)(password|passwd|secret|token|private_key|api_key|access_key|credential|connection_string)`)

type differ struct {
	beforeSensitive any
	afterSensitive  any
	afterUnknown    any
	replacePaths    [][]any
	out             []AttrDiff
}

// DiffAttributes returns the attribute-level differences for a change, in a
// stable order (object keys sorted, list elements by index).
func DiffAttributes(c plan.Change) []AttrDiff {
	d := &differ{
		beforeSensitive: c.BeforeSensitive,
		afterSensitive:  c.AfterSensitive,
		afterUnknown:    c.AfterUnknown,
		replacePaths:    c.ReplacePaths,
	}
	d.walk(nil, nil, c.Before, c.After)
	return d.out
}

// walk compares b (at path bp in the before value) with a (at path ap in the
// after value). The two paths differ only when elements of a set-like list
// were matched up out of order.
func (d *differ) walk(bp, ap []any, b, a any) {
	unknown := maskAt(d.afterUnknown, ap)
	if unknown == true {
		d.emit(bp, ap, b, nil, true)
		return
	}
	hasUnknown := containsTrue(unknown)
	if !hasUnknown && reflect.DeepEqual(b, a) {
		return
	}
	// null <-> empty ("", [], {}) is not a meaningful change, and listing the
	// empty fields of an added or removed block is noise.
	if !hasUnknown && (b == nil && isEmptyNonBool(a) || a == nil && isEmptyNonBool(b)) {
		return
	}

	// JSON documents stored as strings (IAM policies, container definitions,
	// ...) are expanded so the diff points at what actually changed.
	if bd, ad, ok := expandJSONDocs(b, a); ok {
		b, a = bd, ad
	}

	bm, bIsMap := b.(map[string]any)
	am, aIsMap := a.(map[string]any)
	um, _ := unknown.(map[string]any)
	if (bIsMap || b == nil) && (aIsMap || a == nil) && (len(bm) > 0 || len(am) > 0 || len(um) > 0 && hasUnknown) {
		for _, k := range unionKeys(bm, am, um) {
			d.walk(appendPath(bp, k), appendPath(ap, k), bm[k], am[k])
		}
		return
	}

	bl, bIsList := b.([]any)
	al, aIsList := a.([]any)
	ul, _ := unknown.([]any)
	if (bIsList || b == nil) && (aIsList || a == nil) && (bIsList || aIsList || len(ul) > 0) {
		if len(al) < len(ul) && hasUnknown {
			padded := make([]any, len(ul))
			copy(padded, al)
			al = padded
		}
		if !hasUnknown && isScalarList(bl) && isScalarList(al) {
			d.emit(bp, ap, b, a, false)
			return
		}
		d.walkList(bp, ap, bl, al)
		return
	}

	d.emit(bp, ap, b, a, false)
}

// walkList diffs two lists element by element. Terraform encodes sets as
// lists, so identical elements are matched first regardless of position;
// the remaining elements are paired with their most similar counterpart (most
// equal fields, ties broken by position), or else with the element at the same
// position. Unpaired elements are reported as removed or added. For ordered lists where one element changed this gives
// the same result as an index-by-index comparison.
func (d *differ) walkList(bp, ap []any, bl, al []any) {
	used := make([]bool, len(al))
	var bRest []int
	for i, bv := range bl {
		match := -1
		if i < len(al) && !used[i] && d.sameElement(ap, i, bv, al[i]) {
			match = i
		}
		for j := 0; match < 0 && j < len(al); j++ {
			if !used[j] && d.sameElement(ap, j, bv, al[j]) {
				match = j
			}
		}
		if match >= 0 {
			used[match] = true
		} else {
			bRest = append(bRest, i)
		}
	}
	type op struct{ bi, aj int } // -1 marks a missing side
	var ops []op
	for _, i := range bRest {
		best, bestScore := -1, 0
		for j := range al {
			if used[j] {
				continue
			}
			score := similarity(bl[i], al[j])
			if score > bestScore || score == bestScore && score > 0 && j == i {
				best, bestScore = j, score
			}
		}
		if best < 0 && i < len(al) && !used[i] {
			best = i // nothing in common: fall back to the same position
		}
		if best >= 0 {
			used[best] = true
		}
		ops = append(ops, op{i, best})
	}
	for j := range al {
		if !used[j] {
			ops = append(ops, op{-1, j})
		}
	}
	// Report in list order: by after index, or before index for removals.
	pos := func(o op) int {
		if o.aj >= 0 {
			return o.aj
		}
		return o.bi
	}
	sort.SliceStable(ops, func(x, y int) bool {
		if pos(ops[x]) != pos(ops[y]) {
			return pos(ops[x]) < pos(ops[y])
		}
		return ops[x].aj < 0 // removals first
	})
	for _, o := range ops {
		switch {
		case o.aj < 0:
			d.walk(appendPath(bp, o.bi), appendPath(ap, o.bi), bl[o.bi], nil)
		case o.bi < 0:
			d.walk(appendPath(bp, o.aj), appendPath(ap, o.aj), nil, al[o.aj])
		default:
			d.walk(appendPath(bp, o.bi), appendPath(ap, o.aj), bl[o.bi], al[o.aj])
		}
	}
}

func (d *differ) sameElement(ap []any, j int, bv, av any) bool {
	return !containsTrue(maskAt(d.afterUnknown, appendPath(ap, j))) && reflect.DeepEqual(bv, av)
}

// similarity counts the non-empty fields two objects have in common. Empty
// values ("", [], false, ...) are ignored because unrelated blocks often share
// them.
func similarity(b, a any) int {
	bm, bok := b.(map[string]any)
	am, aok := a.(map[string]any)
	if !bok || !aok {
		return 0
	}
	n := 0
	for k, bv := range bm {
		if av, ok := am[k]; ok && !isEmptyValue(bv) && reflect.DeepEqual(bv, av) {
			n++
		}
	}
	return n
}

func (d *differ) emit(bp, ap []any, b, a any, unknown bool) {
	path := ap
	if a == nil && !unknown {
		path = bp
	}
	sensitive := maskAt(d.beforeSensitive, bp) == true ||
		maskAt(d.afterSensitive, ap) == true ||
		hasSensitiveName(path)

	diff := AttrDiff{
		Path:              FormatPath(path),
		Before:            display(b, sensitive),
		After:             display(a, sensitive),
		BeforeValue:       masked(b, sensitive),
		AfterValue:        masked(a, sensitive),
		Sensitive:         sensitive,
		Unknown:           unknown,
		ForcesReplacement: d.forcesReplacement(bp) || d.forcesReplacement(ap),
	}
	if unknown {
		s := UnknownPlaceholder
		diff.After, diff.AfterValue = &s, s
	}
	d.out = append(d.out, diff)
}

func (d *differ) forcesReplacement(path []any) bool {
	for _, rp := range d.replacePaths {
		n := min(len(rp), len(path))
		match := n > 0
		for i := 0; i < n && match; i++ {
			match = segEqual(rp[i], path[i])
		}
		if match {
			return true
		}
	}
	return false
}

// segEqual compares a replace_paths segment (string or json.Number) with a
// walker path segment (string key or int index).
func segEqual(rp, p any) bool {
	switch p := p.(type) {
	case string:
		s, ok := rp.(string)
		return ok && s == p
	case int:
		switch n := rp.(type) {
		case json.Number:
			i, err := strconv.Atoi(n.String())
			return err == nil && i == p
		case float64:
			return int(n) == p
		case int:
			return n == p
		}
	}
	return false
}

// maskAt navigates a sensitivity/unknown mask along path. A `true` found on
// the way applies to everything below it.
func maskAt(mask any, path []any) any {
	cur := mask
	for _, seg := range path {
		switch m := cur.(type) {
		case bool:
			if m {
				return true
			}
			return nil
		case map[string]any:
			k, ok := seg.(string)
			if !ok {
				return nil
			}
			cur = m[k]
		case []any:
			i, ok := seg.(int)
			if !ok || i < 0 || i >= len(m) {
				return nil
			}
			cur = m[i]
		default:
			return nil
		}
	}
	return cur
}

func containsTrue(mask any) bool {
	switch m := mask.(type) {
	case bool:
		return m
	case map[string]any:
		for _, v := range m {
			if containsTrue(v) {
				return true
			}
		}
	case []any:
		for _, v := range m {
			if containsTrue(v) {
				return true
			}
		}
	}
	return false
}

func hasSensitiveName(path []any) bool {
	for _, seg := range path {
		// Only attribute-like names are checked; keys such as policy
		// condition names ("token.actions.githubusercontent.com:sub") are not.
		if s, ok := seg.(string); ok && identifier.MatchString(s) && sensitiveName.MatchString(s) {
			return true
		}
	}
	return false
}

// expandJSONDocs decodes b and a when they are JSON documents encoded as
// strings. A nil side is allowed so that adding or removing a document is
// also expanded.
func expandJSONDocs(b, a any) (any, any, bool) {
	bd, bok := decodeJSONDoc(b)
	ad, aok := decodeJSONDoc(a)
	if (bok || b == nil) && (aok || a == nil) && (bok || aok) {
		return bd, ad, true
	}
	return b, a, false
}

func decodeJSONDoc(v any) (any, bool) {
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	s = strings.TrimSpace(s)
	if len(s) < 2 || (s[0] != '{' && s[0] != '[') {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil || dec.More() {
		return nil, false
	}
	return out, true
}

func unionKeys(maps ...map[string]any) []string {
	seen := map[string]bool{}
	var keys []string
	for _, m := range maps {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	return keys
}

func isEmptyNonBool(v any) bool {
	_, isBool := v.(bool)
	return !isBool && isEmptyValue(v)
}

func isEmptyValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case bool:
		return !t
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

func isScalarList(l []any) bool {
	for _, v := range l {
		switch v.(type) {
		case map[string]any, []any:
			return false
		}
	}
	return true
}

func appendPath(path []any, seg any) []any {
	out := make([]any, len(path), len(path)+1)
	copy(out, path)
	return append(out, seg)
}

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// FormatPath renders a path the way Terraform users write it, for example
// `ingress[0].cidr_blocks` or `tags["kubernetes.io/role"]`.
func FormatPath(path []any) string {
	var sb strings.Builder
	for i, seg := range path {
		switch s := seg.(type) {
		case int:
			sb.WriteString("[" + strconv.Itoa(s) + "]")
		case string:
			if identifier.MatchString(s) {
				if i > 0 {
					sb.WriteByte('.')
				}
				sb.WriteString(s)
			} else {
				sb.WriteString("[" + strconv.Quote(s) + "]")
			}
		}
	}
	return sb.String()
}

func display(v any, sensitive bool) *string {
	if v == nil {
		return nil
	}
	s := SensitivePlaceholder
	if !sensitive {
		s = RenderValue(v)
	}
	return &s
}

func masked(v any, sensitive bool) any {
	if v != nil && sensitive {
		return SensitivePlaceholder
	}
	return v
}

// RenderValue renders a JSON value compactly (strings are quoted).
func RenderValue(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "?"
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

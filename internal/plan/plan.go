// Package plan decodes the JSON document produced by `terraform show -json <planfile>`.
//
// Only the parts of the format that tfplan-lens needs are modelled. Attribute
// values are kept as generic JSON values (map[string]any, []any, string,
// json.Number, bool, nil) so that numbers keep their exact textual form.
package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Plan is the top-level plan representation.
type Plan struct {
	FormatVersion    string           `json:"format_version"`
	TerraformVersion string           `json:"terraform_version"`
	ResourceChanges  []ResourceChange `json:"resource_changes"`
	Errored          bool             `json:"errored"`
}

// ResourceChange describes a planned change to a single resource instance.
type ResourceChange struct {
	Address         string `json:"address"`
	PreviousAddress string `json:"previous_address,omitempty"`
	ModuleAddress   string `json:"module_address,omitempty"`
	Mode            string `json:"mode"`
	Type            string `json:"type"`
	Name            string `json:"name"`
	ProviderName    string `json:"provider_name"`
	Deposed         string `json:"deposed,omitempty"`
	Change          Change `json:"change"`
	ActionReason    string `json:"action_reason,omitempty"`
}

// Change holds the before/after values of a resource change.
type Change struct {
	Actions         []string   `json:"actions"`
	Before          any        `json:"before"`
	After           any        `json:"after"`
	AfterUnknown    any        `json:"after_unknown"`
	BeforeSensitive any        `json:"before_sensitive"`
	AfterSensitive  any        `json:"after_sensitive"`
	ReplacePaths    [][]any    `json:"replace_paths,omitempty"`
	Importing       *Importing `json:"importing,omitempty"`
}

// Importing is present when the change imports an existing object.
type Importing struct {
	ID string `json:"id"`
}

// Action is the normalised action for a resource change.
type Action string

// Normalised actions. Terraform expresses replacement as a pair of actions
// (delete+create or create+delete); tfplan-lens collapses that into Replace.
const (
	NoOp    Action = "no-op"
	Create  Action = "create"
	Read    Action = "read"
	Update  Action = "update"
	Replace Action = "replace"
	Destroy Action = "destroy"
	Forget  Action = "forget"
)

// Action returns the normalised action for the change.
func (c Change) Action() Action {
	a := c.Actions
	switch {
	case len(a) == 1 && a[0] == "create":
		return Create
	case len(a) == 1 && a[0] == "update":
		return Update
	case len(a) == 1 && a[0] == "delete":
		return Destroy
	case len(a) == 1 && a[0] == "read":
		return Read
	case len(a) == 1 && a[0] == "forget":
		return Forget
	case len(a) == 2 && (a[0] == "delete" && a[1] == "create" || a[0] == "create" && a[1] == "delete"):
		return Replace
	case len(a) == 0 || len(a) == 1 && a[0] == "no-op":
		return NoOp
	default:
		return Action(strings.Join(a, ","))
	}
}

// CreateBeforeDestroy reports whether a replacement creates the new object
// before destroying the old one.
func (c Change) CreateBeforeDestroy() bool {
	return len(c.Actions) == 2 && c.Actions[0] == "create" && c.Actions[1] == "delete"
}

// ErrNotJSON is returned when the input is not a JSON document, which usually
// means a binary plan file was passed directly.
var ErrNotJSON = errors.New("input is not JSON: pass the output of `terraform show -json plan.out`, not the binary plan file")

// Decode reads a JSON plan from r.
func Decode(r io.Reader) (*Plan, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("reading plan: %w", err)
	}
	return Parse(data)
}

// Parse decodes a JSON plan from data.
func Parse(data []byte) (*Plan, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("input is empty: expected the output of `terraform show -json plan.out`")
	}
	if trimmed[0] != '{' {
		return nil, ErrNotJSON
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var p Plan
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("decoding plan JSON: %w", err)
	}
	if p.FormatVersion == "" {
		return nil, errors.New("input has no format_version: it does not look like `terraform show -json` output")
	}
	if major, _, _ := strings.Cut(p.FormatVersion, "."); major != "1" {
		return nil, fmt.Errorf("unsupported plan format_version %q (expected 1.x)", p.FormatVersion)
	}
	return &p, nil
}

package render

import (
	"encoding/json"
	"io"

	"github.com/GavinDPinto/tfplan-lens/internal/analyze"
)

// jsonReport is the JSON output document. Changes and reasons are always
// arrays (never null) so consumers can iterate without nil checks.
type jsonReport struct {
	Tool    string `json:"tool"`
	Version string `json:"version,omitempty"`
	*analyze.Report
}

func renderJSON(w io.Writer, r *analyze.Report, o Options) error {
	cp := *r
	if cp.Changes == nil {
		cp.Changes = []analyze.Change{}
	}
	if cp.Risk.Reasons == nil {
		cp.Risk.Reasons = []analyze.Reason{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(jsonReport{Tool: "tfplan-lens", Version: o.Version, Report: &cp})
}

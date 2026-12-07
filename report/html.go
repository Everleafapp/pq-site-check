package report

import (
	_ "embed"
	"encoding/json"
	"io"
	"strings"

	"github.com/Everleafapp/pq-site-check/check"
)

// Page is the static report page. Opened on its own it asks for a JSON report file; HTML writes a copy with the
// report embedded.
//
//go:embed index.html
var Page string

const placeholder = "/*REPORT*/"

// HTML writes a self-contained page with the report embedded. json.Marshal escapes <, > and &, so the data cannot
// close the script element.
func HTML(w io.Writer, r *check.Report) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, strings.Replace(Page, placeholder, string(b), 1))
	return err
}

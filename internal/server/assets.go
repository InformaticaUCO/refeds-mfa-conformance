package server

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"html/template"
	"io"
	"strings"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

//go:embed assets
var assets embed.FS

//go:embed assets/theme.js
var themeJS string

//go:embed assets/report.js
var reportJS string

//go:embed assets/live.js
var liveJS string

// The policies allow our scripts and no other. Only the live pages can connect, and only to the suite.
var (
	pageCSP       = allow(themeJS)
	savedCSP      = allow(themeJS, reportJS)
	liveCSP       = allow(themeJS, liveJS) + "; connect-src 'self'"
	liveReportCSP = allow(themeJS, reportJS, liveJS) + "; connect-src 'self'"
)

func allow(scripts ...string) string {
	src := "script-src"
	for _, js := range scripts {
		src += " '" + scriptHash(js) + "'"
	}
	return strings.Replace(csp, "; ", "; "+src+"; ", 1)
}

// inMeta leaves out what a <meta> cannot have.
func inMeta(policy string) string {
	return strings.Replace(policy, "; frame-ancestors 'none'", "", 1)
}

func scriptHash(js string) string {
	sum := sha256.Sum256([]byte(js))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

var viewFuncs = template.FuncMap{
	"css": func(name string) (template.CSS, error) {
		b, err := assets.ReadFile("assets/" + name)
		return template.CSS(b), err //nolint:gosec // our own file
	},
	"icon":         func(o suite.Outcome) template.HTML { return icons[o] },
	"list":         list,
	"timeline":     timeline,
	"xml":          newXMLView,
	"exact":        exact,
	"terms":        func() []string { return terms },
	"status":       func(o suite.Outcome) statusText { return statuses[o] },
	"statuses":     func() []suite.Outcome { return severity },
	"uncited":      uncited,
	"linked":       linked,
	"kind":         kindName,
	"replies":      repliesOffered,
	"maxNote":      func() int { return suite.MaxNote },
	"declaredIcon": func() template.HTML { return declaredIcon },
	"themeScript":  func() template.JS { return template.JS(themeJS) },  //nolint:gosec // our own file, verbatim to match its hash
	"reportScript": func() template.JS { return template.JS(reportJS) }, //nolint:gosec // the same
	"liveScript":   func() template.JS { return template.JS(liveJS) },   //nolint:gosec // the same
}

func svg(paths string) template.HTML {
	return template.HTML(`<svg class="icon" viewBox="0 0 16 16" aria-hidden="true">` + paths + `</svg>`) //nolint:gosec // constants only
}

var icons = map[suite.Outcome]template.HTML{
	suite.NotMet:        svg(`<path d="M3.5 3.5l9 9M12.5 3.5l-9 9"/>`),
	suite.Departs:       svg(`<path d="M8 2L1.5 13.5h13zM8 6.5v3M8 11.6v.1"/>`),
	suite.NotJudged:     svg(`<circle cx="8" cy="8" r="6" stroke-dasharray="2.2 2.5"/>`),
	suite.Met:           svg(`<path d="M2.5 8.5l3.5 3.5 7.5-8"/>`),
	suite.Recorded:      svg(`<path d="M8 7.5v5M8 3.5v.1"/>`),
	suite.NotApplicable: svg(`<path d="M3 8h10"/>`),
	suite.Manual:        svg(`<rect x="2.5" y="2.5" width="11" height="11" rx="1"/>`),
}

// declaredIcon is a person: somebody says it, nothing shows it.
var declaredIcon = svg(`<circle cx="8" cy="5" r="2.7"/><path d="M2.8 13.8c.3-3 2.4-4.3 5.2-4.3s4.9 1.3 5.2 4.3"/>`)

// exact escapes s for a <pre>, with the carriage returns that an HTML parser would drop.
func exact(s string) template.HTML {
	return template.HTML(strings.ReplaceAll(template.HTMLEscapeString(s), "\r", "&#13;")) //nolint:gosec // escaped here
}

// WriteReport writes the readable report.
func WriteReport(w io.Writer, r *suite.Report) error {
	return pages.ExecuteTemplate(w, "report.html", newReportView(r))
}

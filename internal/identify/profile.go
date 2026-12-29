// Package identify applies the pinned enterprise and ordered device rules.
package identify

import (
	"regexp"
	"strings"

	"github.com/gatework/snmp/internal/model"
)

// Identity contains observations about one managed device. Services is the
// sysServices bit mask, not an OSI layer number.
type Identity struct {
	ObjectID    model.OID
	Description string
	Services    uint8
}

// Profile is an identification hint, not a guarantee that a device implements
// the corresponding capabilities. Driver is the native strategy identifier.
type Profile struct{ Driver, Rule string }

// Evidence is optional, previously observed data. No additional I/O is done.
type Evidence struct {
	Firmware        string // previously observed software version for read-only rules
	TeltonikaModel  string
	SynologyVersion string
}

type rule struct {
	id, driver           string
	product, descr, also *regexp.Regexp
	guard                string
}

var (
	pattern      = regexp.MustCompile
	modelPattern = pattern(`(?i)^(RUT[A-Z]{0,2}|TRB|OTD|TCR|TSW|TAP)\d`)
	tsw          = pattern(`^TSW\d`)
	dsm          = pattern(`(?i)^\s*DSM\s+\S+`)
	newline      = pattern("[\r\n]+")
)

type facts struct {
	product, enterprise, description string
	evidence                         Evidence
}

func (r rule) matches(f facts) bool {
	if r.product != nil && !r.product.MatchString(f.product) ||
		r.descr != nil && !r.descr.MatchString(f.description) ||
		r.also != nil && !r.also.MatchString(f.description) {
		return false
	}
	switch r.guard {
	case "":
		return true
	case "noKnownL3":
		return enterprises[3][f.enterprise] == ""
	case "rutOS":
		return (f.product == "8072.3.2.10" || f.enterprise == "48690" || f.product == "24686" && tsw.MatchString(f.description)) && modelPattern.MatchString(f.evidence.TeltonikaModel)
	case "dsm":
		return dsm.MatchString(f.evidence.SynologyVersion)
	default:
		return false
	}
}

func evaluate(stage string, f facts) (Profile, bool) {
	var selected Profile
	for _, r := range identityRules[stage] {
		if r.matches(f) {
			selected = Profile{r.driver, r.id}
			if stage == "early" {
				break
			}
		}
	}
	return selected, selected.Driver != ""
}

// Match classifies an identity without supplemental evidence.
func Match(in Identity) (Profile, error) { return MatchWith(in, Evidence{}) }

// MatchWith evaluates the early exceptions, layer-specific candidates,
// enterprise fallback, and final overrides. A matched class is a hint only.
func MatchWith(in Identity, evidence Evidence) (Profile, error) {
	if in.Services == 0 && (in.Description == "" || in.Description == "undef") {
		return Profile{}, model.ErrMissing
	}
	f, err := in.facts(evidence)
	if err != nil {
		return Profile{}, err
	}
	return f.classify(in.Services), nil
}

func (in Identity) facts(evidence Evidence) (facts, error) {
	if in.Services > 127 {
		return facts{}, model.ErrMalformed
	}
	f := facts{description: newline.ReplaceAllString(in.Description, " "), evidence: evidence}
	if in.ObjectID != "" {
		oid, e := model.ParseOID(string(in.ObjectID))
		if e != nil {
			return facts{}, e
		}
		if suffix, ok := strings.CutPrefix(string(oid), "1.3.6.1.4.1."); ok {
			f.product = suffix
			f.enterprise, _, _ = strings.Cut(suffix, ".")
		}
	}
	return f, nil
}

func (f facts) classify(services uint8) Profile {
	if p, ok := evaluate("early", f); ok {
		return p
	}
	stage := "other"
	fallback := []int{3, 2, 7}
	candidate := Profile{"standard", "generic"}
	switch {
	case services&4 != 0:
		stage = "layer3"
		fallback = []int{3}
		candidate.Driver = "layer3"
	case services&2 != 0:
		stage = "layer2"
		fallback = []int{2}
		candidate.Driver = "layer2"
		if f.description != "" && strings.TrimSpace(f.description) == "" {
			return candidate
		}
	case services&1 != 0:
		stage = "layer1"
		fallback = []int{1}
		candidate.Driver = "layer1"
	case services&64 != 0:
		candidate.Driver = "layer7"
	}
	if p, ok := evaluate(stage, f); ok {
		candidate = p
	} else {
		for _, layer := range fallback {
			if c := enterprises[layer][f.enterprise]; c != "" {
				candidate = Profile{c, "enterprise"}
				break
			}
		}
	}
	if p, ok := evaluate("post", f); ok {
		return p
	}
	return candidate
}

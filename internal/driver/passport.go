package driver

import (
	"context"
	"regexp"
	"strings"
)

var (
	passportCPU   = regexp.MustCompile(`^8[86]`)
	passportLabel = regexp.MustCompile(`(?i)^rca?`)
)

func (r *componentReader) passportModel(ctx context.Context) Field[sourceValue] {
	id := r.scalar(ctx, "id")
	if id.State != Present {
		return id
	}
	// RAPID-CITY registers the chassis directly below the enterprise.
	suffix, ok := strings.CutPrefix(strings.TrimPrefix(id.Value.Text, "."), "1.3.6.1.4.1.2272.")
	if !ok || strings.Contains(suffix, ".") {
		return id
	}
	for _, o := range r.client.Directory.LookupOID(OID(id.Value.Text)) {
		if o.Module == "RAPID-CITY" && o.Kind == "registration" && strings.HasPrefix(o.Name, "rc") {
			return sourceText(passportLabel.ReplaceAllString(o.Name, ""))
		}
	}
	return id
}

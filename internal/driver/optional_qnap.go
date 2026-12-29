package driver

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/gatework/snmp/internal/catalog"
)

const qnapClass = "layer7.qnap"

var qnapVersion = regexp.MustCompile(`^Linux\s+(?:(?:TS|TVS|TBS|HS|SS|IS|TES|ES|GM|TL|TR|QGD|QVP)-\S+|QBoat\S*)\s+([hH]?(?:\d+\.){2,3}\d+(?:[-+][[:alnum:]._-]+)?)(?:\s|$)`)
var heroVersion = regexp.MustCompile(`^[hH][0-9]`)

// qnapInventory selects QTS or QuTS hero by sysObjectID. Only a successful
// empty read permits a fallback to the other family. The three fields are
// independent, so one unavailable definition need not hide the other two.
func (c *Client) qnapInventory(ctx context.Context, data *Inventory) error {
	var issues []error
	read := func(key string) Field[string] {
		col, err := c.source(ctx, qnapClass, key)
		if err != nil {
			issues = append(issues, err)
		}
		f := col.Data.Scalar
		text := strings.TrimSpace(strings.TrimRight(f.Value.Text, "\x00"))
		if f.State == Present && text == "" {
			f.State = Absent
		}
		return Field[string]{State: f.State, Value: text}
	}
	id := read("id")
	first, second := "qnap_qts_", "qnap_quts_"
	switch {
	case strings.HasPrefix(id.Value+".", "1.3.6.1.4.1.55062.2."):
		data.OS = "quts hero"
		first, second = second, first
	case strings.HasPrefix(id.Value+".", "1.3.6.1.4.1.55062.1."):
		data.OS = "qts"
	case id.State != Present:
		return errors.Join(issues...)
	}
	current := func(key string) Field[string] {
		f := read(first + key)
		if f.State == Absent {
			return read(second + key)
		}
		return f
	}
	data.Model = current("model")
	if data.Model.State == Absent {
		data.Model = read("qnap_legacy_model")
	}
	if data.Model.State == Absent {
		if label, ok := catalog.Product(id.Value); ok {
			data.Model = Field[string]{State: Present, Value: label}
		}
	}
	data.SerialCandidate = current("serial")
	data.Version = current("firmware")
	if data.Version.State == Absent {
		if m := qnapVersion.FindStringSubmatch(read("description").Value); m != nil {
			data.Version = Field[string]{State: Present, Value: m[1]}
		}
	}
	if data.OS == "" && data.Version.State == Present {
		data.OS = "qts"
		if heroVersion.MatchString(data.Version.Value) {
			data.OS = "quts hero"
		}
	}
	return errors.Join(issues...)
}

package accessline

import (
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestDescribe(t *testing.T) {
	d := Describe("VENDOR: First; VENDOR: Last; SW_REV: ; MODEL: X>>")
	if d.Vendor != "First" || d.Model.Value != "X" || d.Version.State != model.Present || d.Version.Value != "" {
		t.Fatal(d)
	}
	d = Describe("vendor: Other; SW_REV: unfinished\n; MODEL: incomplete")
	if d.OS != "CM" || d.Vendor != "" || d.Model.State != model.Absent || d.Version.State != model.Absent {
		t.Fatal(d)
	}
}

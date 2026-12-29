package ports

import (
	"errors"
	"strings"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestSessionIDBounds(t *testing.T) {
	t.Parallel()
	row, err := Session(model.Index("2147483647" + strings.Repeat(".255", 64)))
	if err != nil || row.Interface != 2147483647 || row.ID != strings.Repeat("\xff", 64) {
		t.Fatal(row, err)
	}
	for _, idx := range []string{"0.42", "1", "1.256", "1.-1", "1.01", "2147483648.42", "1" + strings.Repeat(".0", 65)} {
		if _, err := Session(model.Index(idx)); !errors.Is(err, model.ErrMalformed) {
			t.Errorf("%q accepted", idx)
		}
	}
}

func TestNominalRate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		suffix string
		speed  uint64
		duplex Duplex
	}{
		{"10", 10_000_000, "half"}, {"16", 100_000_000, "full"}, {"30", 1_000_000_000, "full"},
		{"41", 10_000_000_000, ""}, {"58", 10_000_000_000, ""}, {"88", 25_000_000_000, ""},
		{"75", 100_000_000_000, ""}, {"97", 40_000_000_000, ""}, {"999", 0, ""}, {"60", 0, ""},
	} {
		oid := model.OID("1.3.6.1.2.1.26.4." + tc.suffix)
		got := Type(oid)
		if got.Type != oid || got.Speed.Value != tc.speed || got.Duplex.Value != tc.duplex || (got.Speed.State == model.Present) != (tc.speed != 0) || (got.Duplex.State == model.Present) != (tc.duplex != "") {
			t.Errorf("%s: %+v", tc.suffix, got)
		}
	}
}

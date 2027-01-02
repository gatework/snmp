package snmp_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gatework/snmp"
)

const (
	entityClassColumn  = entityEntry + ".5"
	entitySerialColumn = entityEntry + ".11"
)

func projectionReplay(t *testing.T, coverage map[snmp.OID]snmp.Completion, records ...snmp.VarBind) *snmp.Replay {
	t.Helper()
	r, err := snmp.NewReplay(records, coverage, time.Unix(31, 0))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMethodColumnDependencies(t *testing.T) {
	t.Parallel()
	r := &projectionSpy{Replay: projectionReplay(t, map[snmp.OID]snmp.Completion{
		entityClassColumn: snmp.Complete, entitySerialColumn: snmp.Complete, authState: snmp.Complete,
	},
		snmp.VarBind{OID: entityClassColumn + ".2", Value: integer(3)},
		snmp.VarBind{OID: entityClassColumn + ".11", Value: integer(9)},
		snmp.VarBind{OID: entitySerialColumn + ".2", Value: snmp.Value{Kind: snmp.Octets, BERType: 4, Bytes: []byte("R\t2")}},
		snmp.VarBind{OID: entitySerialColumn + ".3", Value: octets("orphan")},
		snmp.VarBind{OID: authState + ".8", Value: integer(5)},
	)}
	d := openClient(t, r).Device()
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Methods: []snmp.MethodQuery{
		{Name: "chassis.serial"}, {Name: "access.authenticator_state"},
	}})
	if err != nil || len(r.gets) != 0 || !slices.Equal(r.walks, []snmp.OID{entityClassColumn, entitySerialColumn, authState}) {
		t.Fatal(r.gets, r.walks, err)
	}
	results := slices.Collect(s.MethodResults())
	for _, result := range results {
		if !result.Conclusive() || result.PresentCount() != 1 || len(result.Attempts) != len(result.Descriptor.Objects)+1 {
			t.Fatal(result)
		}
	}
	rows := results[0].Sample.Data
	if len(rows) != 2 || rows[0].Index != "2" || rows[1].Index != "11" || rows[1].Value.State != snmp.Absent {
		t.Fatal(rows)
	}
	serial := rows[0]
	if len(serial.Inputs) != 1 || serial.Inputs[0].Raw.Value.Int != 3 || serial.Raw.Value.BERType != 4 ||
		string(serial.Raw.Value.Bytes) != "R\t2" || string(serial.Value.Value.Bytes) != "R 2" {
		t.Fatal(serial)
	}
	auth := results[1].Sample.Data[0]
	if auth.Index != "8" || auth.Raw.Value.Int != 5 || auth.Value.Value.Uint != 5 {
		t.Fatal(auth)
	}
}

func TestAuthenticatorStateEnumCoverage(t *testing.T) {
	t.Parallel()
	const control snmp.OID = "1.0.8802.1.1.1.1.2.1.1.5"
	r := projectionReplay(t, map[snmp.OID]snmp.Completion{authState: snmp.Complete, control: snmp.Complete},
		snmp.VarBind{OID: authState + ".7", Value: integer(10)},
		snmp.VarBind{OID: authState + ".8", Value: snmp.Value{Kind: snmp.Integer, BERType: 2, Int: 100}},
		snmp.VarBind{OID: control + ".7", Value: integer(3)})
	d := openClient(t, r).Device()
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Methods: []snmp.MethodQuery{
		{Name: "access.authenticator_state"}, {Name: "access.authenticator_state", Exact: "8"},
		{Name: "IEEE8021-PAE-MIB::dot1xAuthPaeState"}, {Name: "IEEE8021-PAE-MIB::dot1xAuthPaeState", Exact: "8"},
	}})
	if !errors.Is(err, snmp.ErrMalformed) {
		t.Fatal(err)
	}
	for result := range s.MethodResults() {
		rows := result.Sample.Data
		want := 1
		if result.Query.Exact != "" {
			want = 0
		}
		if !errors.Is(result.Err, snmp.ErrMalformed) || result.Conclusive() || result.Sample.Completion != snmp.Partial ||
			result.PresentCount() != want || len(rows) != want+1 {
			t.Fatal(result)
		}
		bad := rows[want]
		if bad.Index != "8" || bad.Value.State != snmp.Invalid || bad.Raw.Value.Int != 100 || bad.Raw.Value.BERType != 2 {
			t.Fatal(bad)
		}
	}
	ports, err := d.Ports().Authentication(t.Context())
	if !errors.Is(err, snmp.ErrMalformed) || ports.Completion != snmp.Partial || len(ports.Data) != 2 ||
		ports.Data[0].AuthenticatorState.Value != 10 || ports.Data[0].ControlledPortStatus.State != snmp.Invalid ||
		ports.Data[1].AuthenticatorState.State != snmp.Invalid {
		t.Fatal(ports, err)
	}
}

func TestSerialRequiredForMethodOnly(t *testing.T) {
	t.Parallel()
	r := projectionReplay(t, map[snmp.OID]snmp.Completion{
		"1.3.6.1.2.1.47": snmp.Complete, entitySerialColumn: snmp.Unsupported,
	},
		snmp.VarBind{OID: entityClassColumn + ".2", Value: integer(3)},
		snmp.VarBind{OID: entitySerialColumn + ".2", Value: snmp.Value{Kind: snmp.Missing, BERType: 0x80}})
	d := openClient(t, r).Device()
	s, err := d.Collect(t.Context(), snmp.CollectionQuery{Methods: []snmp.MethodQuery{
		{Name: "chassis.serial"}, {Name: "chassis.serial", Exact: "2"},
	}})
	if !errors.Is(err, snmp.ErrNoSuchObject) || !errors.Is(err, snmp.ErrIncomplete) {
		t.Fatal(err)
	}
	for result := range s.MethodResults() {
		if result.Conclusive() || !errors.Is(result.Err, snmp.ErrUnsupported) || result.Sample.Completion != snmp.Partial ||
			len(result.Sample.Data) != 1 || result.Sample.Data[0].Value.State != snmp.Unknown ||
			len(result.Attempts) != 3 || result.Attempts[1].Completion != snmp.Unsupported {
			t.Fatal(result)
		}
	}
	entity, err := d.Chassis().Get(t.Context(), 2)
	if err != nil || entity.Completion != snmp.Complete || entity.Data.Serial.State != snmp.Unknown {
		t.Fatal(entity, err)
	}
}

func TestSerialProjectionKeepsInterruptedEvidence(t *testing.T) {
	t.Parallel()
	r := projectionReplay(t, map[snmp.OID]snmp.Completion{
		entityClassColumn: snmp.Complete, entitySerialColumn: snmp.Partial,
	},
		snmp.VarBind{OID: entityClassColumn + ".2", Value: integer(3)},
		snmp.VarBind{OID: entityClassColumn + ".3", Value: integer(9)},
		snmp.VarBind{OID: entitySerialColumn + ".2", Value: octets("unit2")})
	d := openClient(t, r).Device()
	m, err := d.Methods().Resolve("chassis.serial")
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.Read(t.Context())
	if !errors.Is(err, snmp.ErrIncomplete) || s.Completion != snmp.Partial || len(s.Data) != 2 ||
		string(s.Data[0].Value.Value.Bytes) != "unit2" || s.Data[1].Value.State != snmp.Unknown {
		t.Fatal(s, err)
	}
}

func TestMethodPrimaryExceptions(t *testing.T) {
	t.Parallel()
	r := projectionReplay(t, nil,
		snmp.VarBind{OID: authState + ".7", Value: snmp.Value{Kind: snmp.Missing, BERType: 0x80}},
		snmp.VarBind{OID: authState + ".8", Value: snmp.Value{Kind: snmp.Missing, BERType: 0x81}})
	d := openClient(t, r).Device()
	m, err := d.Methods().Resolve("access.authenticator_state")
	if err != nil {
		t.Fatal(err)
	}
	unavailable, err := m.At(t.Context(), "7")
	if !errors.Is(err, snmp.ErrNoSuchObject) || unavailable.Completion != snmp.Unsupported || len(unavailable.Data) != 0 {
		t.Fatal(unavailable, err)
	}
	absent, err := m.At(t.Context(), "8")
	if err != nil || absent.Completion != snmp.Complete || len(absent.Data) != 1 || absent.Data[0].Value.State != snmp.Absent {
		t.Fatal(absent, err)
	}
}

func TestBatchProjectionCoverage(t *testing.T) {
	t.Parallel()
	r := projectionReplay(t, map[snmp.OID]snmp.Completion{authState: snmp.Complete},
		snmp.VarBind{OID: "1.3.6.1.2.1.1.1.0", Value: octets("test switch")},
		snmp.VarBind{OID: "1.3.6.1.2.1.1.2.0", Value: snmp.Value{Kind: snmp.ObjectID, OID: "1.3.6.1.4.1.32473.1"}},
		snmp.VarBind{OID: "1.3.6.1.2.1.1.7.0", Value: integer(72)},
		snmp.VarBind{OID: authState + ".8", Value: integer(100)},
		snmp.VarBind{OID: entityClassColumn + ".2", Value: integer(3)},
		snmp.VarBind{OID: entitySerialColumn + ".2", Value: snmp.Value{Kind: snmp.Missing, BERType: 0x80}})
	b := snmp.BatchCollector{Dial: func(_ context.Context, id string) (*snmp.Client, error) {
		return snmp.New(r, snmp.WithDeviceID(id))
	}}
	for _, tc := range []struct {
		query snmp.MethodQuery
		want  error
	}{
		{snmp.MethodQuery{Name: "chassis.serial", Exact: "2"}, snmp.ErrNoSuchObject},
		{snmp.MethodQuery{Name: "access.authenticator_state"}, snmp.ErrMalformed},
	} {
		q := snmp.CollectionQuery{Methods: []snmp.MethodQuery{tc.query}}
		report, err := b.Collect(t.Context(), []string{"switch1"}, q, func(_ context.Context, result snmp.DeviceResult) error {
			if result.Status != snmp.DevicePartial || !errors.Is(result.Err, tc.want) {
				t.Error(result.Status, result.Err)
			}
			return nil
		})
		if err != nil || report.Complete != 0 || report.Partial != 1 || report.Delivered != 1 {
			t.Fatal(report, err)
		}
	}
}

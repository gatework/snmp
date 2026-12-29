package driver

import (
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/neighbors"
	"github.com/gatework/snmp/internal/schema"
)

func TestStrategySnapshot(t *testing.T) {
	r := new(overlayReader)
	c, err := New(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	initial := c.Capabilities()
	if initial.DriverID != "standard" || initial.ADSL || initial.DOCSISHeadend || initial.Service != "" || initial.Bridge != qBridgeFDB || !slices.Equal(initial.Neighbors, []NeighborProtocol{LLDP}) {
		t.Fatalf("unexpected default %+v", initial)
	}
	ctx := c.operation(t.Context())
	c.profile.Store(&Profile{Driver: "layer3.nexus"})
	nexus := c.Capabilities()
	if nexus.DriverID != "layer3.nexus" || nexus.Service != cnvoVNetVLAN || nexus.PowerExtension != cpeExtPsePortPwrConsumption || nexus.VLAN != vtpVLANName || !slices.Equal(nexus.Neighbors, []NeighborProtocol{LLDP, CDP}) {
		t.Fatalf("unexpected Nexus strategy %+v", nexus)
	}
	nexus.Neighbors[0] = FDP
	if c.Capabilities().Neighbors[0] != LLDP {
		t.Fatal("caller mutated strategy")
	}
	if c.strategy(ctx).services.source != "" {
		t.Fatal("operation used a profile selected after its start")
	}
	if len(r.reads) > 0 || len(r.walks) > 0 {
		t.Fatal("capability query contacted transport")
	}
}

func TestStrategyColumnsAreReadable(t *testing.T) {
	var dir schema.Catalog
	for _, sym := range []Symbol{juniperVLANTag, juniperDatabaseID, huaweiFDB, huaweiPortIndex,
		docsisDomain, docsisAddress, docsisType, docsisUp, docsisDown,
		atuc.delay, atuc.current, atuc.previous, atuc.crc, atur.delay, atur.current, atur.previous, atur.crc,
		s5EnMsTopNmmChassisType, s5EnMsTopNmmEnhancedChassisType} {
		o, ok := dir.Lookup(sym)
		if !ok || !schema.Readable(o) || !o.Column || len(o.Indexes) == 0 {
			t.Errorf("%s is not a readable MIB column", sym)
		}
	}
}

func TestStrategyNumbering(t *testing.T) {
	for _, tc := range []struct {
		id         string
		slot, port int64
		want       IfIndex
	}{
		{"layer3.passport", 1, 7, 0}, {"layer2.baystack", 1, 7, 0}, {"layer1.bayhub", 1, 7, 0},
		{"layer2.centillion", 1, 7, 263}, {"layer2.n2270", 0, 7, 7}, {"layer3.n1600", 2, 7, 71},
		{"layer2.nap222x", 2, 7, 39}, {"layer2.nap222x", 0, 7, 0}, {"layer2.nap222x", 1, 33, 0},
		{"layer2.centillion", 2147483647, 7, 0},
	} {
		layout := neighbors.ForDriver(tc.id).SONMP
		v := layout.InterfaceIndex(tc.slot, tc.port, 0)
		if v.Value != tc.want || (v.State == Present) != (tc.want != 0) {
			t.Errorf("%+v yielded %+v", tc, v)
		}
		if layout.InterfaceIndex(tc.slot, tc.port, 1).State == Present {
			t.Errorf("%s guessed an index for a subport", tc.id)
		}
	}
}

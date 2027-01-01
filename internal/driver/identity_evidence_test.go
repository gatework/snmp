package driver

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/snmp/internal/model"
)

func TestSystemRejectsConflictingWireTypes(t *testing.T) {
	t.Parallel()
	facts := identityFixture("1.3.6.1.4.1.9.1.366", "Cisco C3550", 6)
	facts[2].Value = Value{Kind: Unsigned, Uint: 42, BERType: 0x41}
	facts[4].Value = Value{Kind: Unsigned, Uint: 6, BERType: 0x41}
	c := observedClient(t, facts, nil)
	if _, err := c.Discover(t.Context()); !errors.Is(err, ErrMalformed) || !errors.Is(err, ErrIncomplete) || c.Profile().Driver != "standard" {
		t.Fatalf("accepted Counter32 as sysServices: %v %v", c.Profile(), err)
	}
	system, err := c.System(t.Context())
	if !errors.Is(err, ErrMalformed) || system.Completion != Partial || system.Data.Services.State != Invalid ||
		system.Data.UptimeTicks.State != Invalid || system.Data.Description.State != Present {
		t.Fatal(system, err)
	}
}

type interruptedAsset struct {
	Reader
	key   Index
	value Value
	err   error
	walks int
}

func (s *interruptedAsset) Walk(_ context.Context, _ OID, yield func(Index, Value) error) (Observation, error) {
	s.walks++
	if s.walks > 1 {
		return Observation{Completion: Complete}, yield("1.0.4.192.0.2.1.1", capBytes(2, 3, 4, 5, 6, 7))
	}
	if s.key != "" {
		if err := yield(s.key, s.value); err != nil {
			return Observation{Completion: Partial}, err
		}
	}
	return Observation{Completion: Unsupported}, s.err
}

func TestAssetSelectionRetainsInterruptedWalk(t *testing.T) {
	t.Parallel()
	for _, rows := range []bool{false, true} {
		for _, cause := range []error{ErrTransport, context.Canceled, nil} {
			src := &interruptedAsset{err: errors.Join(ErrUnsupported, cause)}
			if rows {
				src.key, src.value = "1.0.192.0.2.1.1", capBytes(2, 3, 4, 5, 6, 7)
			}
			c, err := New(src)
			if err != nil {
				t.Fatal(err)
			}
			c.profile.Store(&Profile{Driver: "layer2.baystack"})
			mac, err := c.BaseMAC(t.Context())
			if !rows && cause == nil {
				if err != nil || mac.Completion != Complete || mac.Data.State != Present || src.walks != 2 {
					t.Error("pure unsupported should try alternate table", mac, err, src.walks)
				}
			} else if !errors.Is(err, ErrIncomplete) || cause != nil && !errors.Is(err, cause) || mac.Completion != Partial || src.walks != 1 {
				t.Error("interrupted base MAC", mac, err, src.walks)
			}
			src.walks = 0
			if rows {
				src.key, src.value = "1.1.192.0.2.1", Value{Kind: Address, Bytes: []byte{192, 0, 2, 1}}
			}
			c.profile.Store(&Profile{Driver: "layer2.allied"})
			ip, err := c.RootAddress(t.Context())
			if !rows && cause == nil {
				if !model.Only(err, ErrUnsupported) {
					t.Error("pure unsupported should stay unsupported", ip, err)
				}
			} else if !errors.Is(err, ErrIncomplete) || cause != nil && !errors.Is(err, cause) || ip.State != Unknown {
				t.Error("interrupted root address", ip, err)
			}
		}
	}
}

func TestRelaxedRouteIndexStillValidatesWireType(t *testing.T) {
	t.Parallel()
	const key = "3.1.192.0.2.1"
	c := capClient(t, "", nil, capRecord{ipNetToPhysicalPhysAddress, key, Value{Kind: Octets, Bytes: []byte{2, 3, 4, 5, 6, 7}, BERType: 0x41}})
	p := project(t.Context(), c.reader, ipNetToPhysicalPhysAddress)
	col, err := p.finish(p.keys())
	if !errors.Is(err, ErrMalformed) || col.Completion != Partial || p.raw(ipNetToPhysicalPhysAddress, key).State != Invalid {
		t.Fatal(col, err)
	}
}

func TestTimeMarkPrefixValidatesFDBType(t *testing.T) {
	t.Parallel()
	for _, tag := range []uint8{0x42, 0x41} {
		c := capClient(t, "", nil,
			capRecord{dot1qVLANFdbID, "0.100", Value{Kind: Unsigned, Uint: 7, BERType: tag}},
			capRecord{dot1qVLANFdbID, "1.101", Value{Kind: Unsigned, Uint: 7, BERType: 0x42}})
		c.profile.Store(&Profile{Driver: "layer3.enterasys"})
		rows, err := c.vlanIndex(t.Context())
		if tag == 0x41 {
			if !errors.Is(err, ErrMalformed) {
				t.Fatal(rows, err)
			}
		} else if err != nil || len(rows[7]) != 1 || rows[7][0] != 100 {
			t.Fatal(rows, err)
		}
	}
}

func TestBridgeAddressNeedsInstanceEvidence(t *testing.T) {
	t.Parallel()
	for _, tag := range []uint8{0x80, 0x81} {
		f := newLinkFixture("layer3.dell")
		f.put(t, "b_mac", "", Value{Kind: Missing, BERType: tag})
		f.put(t, "mac", "", capBytes(2, 3, 4, 5, 6, 7))
		mac, err := f.client(t).BaseMAC(t.Context())
		if tag == 0x80 {
			if !errors.Is(err, model.ErrNoSuchObject) || mac.Completion != Unsupported || mac.Data.State != Unknown {
				t.Fatal(mac, err)
			}
		} else if err != nil || mac.Completion != Complete || mac.Data.State != Present {
			t.Fatal(mac, err)
		}
	}
}

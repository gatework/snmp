package driver

import (
	"context"
	"errors"
	"testing"
)

func TestBindingSourcesAreComplementary(t *testing.T) {
	c := vrfClient(t, "layer3", "", nil, vrfGoldenRows()...)
	got, err := c.Bindings(t.Context())
	if err != nil || got.Completion != Complete || len(got.Data) != 8 {
		t.Fatalf("mixed legacy IPv4 and modern IPv6: %d rows %v %v", len(got.Data), got.Completion, err)
	}
	records := []capRecord{
		{ipNetToPhysicalPhysAddress, "4.1.4.192.0.2.10", capBytes(1, 2, 3, 4, 5, 6)},
		{vrfIPv6MAC, "7." + vrfLocal, capBytes(0, 0, 0, 0, 0, 1)},
	}
	c = vrfClient(t, "layer3", "", nil, records...)
	got, err = c.Bindings(t.Context())
	if err != nil || len(got.Data) != 2 || !got.Data[1].Address.Is6() {
		t.Fatal(got, err)
	}
}

func TestBindingPartialCannotBeMasked(t *testing.T) {
	c := vrfClient(t, "layer3", "", map[Symbol]Completion{ipNetToMediaPhysAddress: Partial}, vrfGoldenRows()...)
	got, err := c.Bindings(t.Context())
	if !errors.Is(err, ErrIncomplete) || got.Completion != Partial || len(got.Data) != 8 {
		t.Fatalf("partial legacy table alongside complete modern rows: %d rows %v %v", len(got.Data), got.Completion, err)
	}
}

func TestVRFBindingPreservesZoneAndConflicts(t *testing.T) {
	rows := append(vrfGoldenRows(),
		capRecord{ipNetToPhysicalPhysAddress, "4.1.4.192.0.2.2", capBytes(0, 1, 2, 3, 4, 5)},
		capRecord{ipNetToPhysicalPhysAddress, "4.4.20." + vrfLocal + ".0.0.0.9", capBytes(0, 17, 34, 51, 68, 85, 1, 2)},
		capRecord{ipNetToPhysicalPhysAddress, "4.4.20." + vrfLocal + ".0.0.0.8", capBytes(0, 1, 2, 3, 4, 7)},
	)
	c := vrfClient(t, "layer3", "", nil, rows...)
	got, err := c.VRFNeighbors(t.Context(), "red", nil)
	if err != nil || len(got.Data) != 5 {
		t.Fatal(got, err)
	}
	found := false
	for _, x := range got.Data {
		if x.Zone == 9 && len(x.PhysicalAddress.Value) == 8 {
			found = true
		}
	}
	if !found {
		t.Fatal("missing non-Ethernet address with Zone 9")
	}
}

func TestVRFAddressesUnsupportedIsNotEmpty(t *testing.T) {
	c := vrfClient(t, "layer3", "", map[Symbol]Completion{ipAddressIfIndex: Unsupported, ipAdEntIfIndex: Unsupported}, vrfGoldenRows()...)
	got, err := c.VRFAddresses(t.Context(), "red", nil)
	if !errors.Is(err, ErrUnsupported) || got.Completion != Unsupported {
		t.Fatal(got, err)
	}
}

func TestBindingValidityAndCoverage(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		source, kind, valid Symbol
		index               Index
		active              bool
		wantUsable          bool
	}{
		{ipNetToPhysicalPhysAddress, ipNetToPhysicalType, ipNetToPhysicalRowStatus, "5.1.192.0.2.1", true, false},
		{vrfIPv6MAC, "IPV6-MIB::ipv6NetToMediaType", ipv6NetToMediaValid, "5." + vrfLocal, true, true},
		{vrfIPv6MAC, "IPV6-MIB::ipv6NetToMediaType", ipv6NetToMediaValid, "5." + vrfLocal, false, false},
	} {
		valid := uint64(2)
		if test.active {
			valid = 1
		}
		c := vrfClient(t, "layer3", "", map[Symbol]Completion{ipNetToMediaPhysAddress: Unsupported},
			capRecord{test.source, test.index, capBytes(0, 1, 2, 3, 4, 5)},
			capRecord{test.kind, test.index, capUint(2)},
			capRecord{test.valid, test.index, capUint(valid)})
		got, sources, err := c.BindingSources(t.Context())
		if err != nil || len(got.Data) != 1 || got.Data[0].Valid.State != Present || got.Data[0].Valid.Value != test.active || got.Data[0].Usable() != test.wantUsable {
			t.Fatal(test, got, err)
		}
		if len(sources) != 4 || sources[1].Source != ipNetToMediaPhysAddress || sources[1].Completion != Unsupported || !errors.Is(sources[1].Err, ErrUnsupported) || sources[1].ObservedAt.IsZero() {
			t.Fatal(sources)
		}
	}
}

func TestBindingLegacyARPAndCancellation(t *testing.T) {
	t.Parallel()
	c := vrfClient(t, "layer3", "", map[Symbol]Completion{ipNetToMediaPhysAddress: Unsupported},
		capRecord{vrfOldARPMAC, "5.1.192.0.2.1", capBytes(0, 1, 2, 3, 4, 5)})
	got, _, err := c.BindingSources(t.Context())
	if err != nil || len(got.Data) != 1 || got.Data[0].Source != vrfOldARPMAC || got.Data[0].Address.String() != "192.0.2.1" {
		t.Fatal(got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, sources, err := c.BindingSources(ctx)
	if !errors.Is(err, context.Canceled) || got.Completion == Complete || len(sources) > 0 {
		t.Fatal(got, sources, err)
	}
}

func TestBindingUncoveredAndUnsupportedSources(t *testing.T) {
	t.Parallel()
	cols := map[Symbol]Completion{ipNetToMediaPhysAddress: Unsupported, vrfOldARPMAC: Unsupported, vrfIPv6MAC: Unsupported, ipNetToPhysicalPhysAddress: Unsupported}
	c := vrfClient(t, "layer3", "", cols)
	got, observed, err := c.BindingSources(t.Context())
	if !errors.Is(err, ErrUnsupported) || got.Completion != Unsupported || len(observed) != 4 {
		t.Fatal(got, observed, err)
	}
	cols[vrfIPv6MAC] = Unverified
	c = vrfClient(t, "layer3", "", cols)
	got, observed, err = c.BindingSources(t.Context())
	if !errors.Is(err, ErrOfflineMiss) || got.Completion != Unverified || len(observed) != 4 {
		t.Fatal(got, observed, err)
	}
	cols[vrfIPv6MAC] = Complete
	c = vrfClient(t, "layer3", "", cols)
	got, observed, err = c.BindingSources(t.Context())
	if err != nil || got.Completion != Complete || len(observed) != 4 || len(got.Data) != 0 {
		t.Fatal(got, observed, err)
	}
}

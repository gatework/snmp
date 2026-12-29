package driver

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/snmp/internal/schema"
)

func TestNeighborEDP(t *testing.T) {
	const parent Index = "17.0.1.2.3.4.5.6.7"
	const key = parent + ".3.114.101.100"
	c := capClient(t, "", nil,
		capRecord{extremeEDPNeighborVLANIPAddress, key, capBytes(192, 0, 2, 4)},
		capRecord{extremeEDPNeighborVLANIPAddress, parent + ".1.97", capBytes(0, 0, 0, 0)},
		capRecord{extremeEdpNeighborSlot, parent, capUint(2)},
		capRecord{extremeEdpNeighborPort, parent, capUint(42)},
		capRecord{extremeEdpNeighborName, parent, capText("edge")},
		capRecord{extremeEdpNeighborSoftwareVersion, parent, capText("v1")})
	sample, err := c.Neighbors(t.Context(), EDP, EDP)
	if err != nil || len(sample.Data) != 1 || sample.Data[0].Key != key || sample.Data[0].Protocol != EDP {
		t.Fatalf("%+v %v", sample, err)
	}
	c = capClient(t, "", nil, capRecord{extremeEDPNeighborVLANIPAddress, parent + ".3.114", capBytes(192, 0, 2, 4)})
	sample, err = c.Neighbors(t.Context(), EDP)
	if !errors.Is(err, ErrMalformed) || sample.Completion != Partial || len(sample.Data) != 0 {
		t.Fatalf("%+v %v", sample, err)
	}
}

func TestNeighborAMAP(t *testing.T) {
	const key Index = "101.0.1.2.3.4.5.8"
	const mac Index = "0.1.2.3.4.5"
	fixtures := []capRecord{
		{aipAMAPIPAddr, mac + ".192.0.2.10", capBytes(192, 0, 2, 10)},
		{aipAMAPIPAddr, mac + ".192.0.2.2", capBytes(192, 0, 2, 2)},
		{aipAMAPIPAddr, mac + ".0.0.0.0", capBytes(0, 0, 0, 0)},
		{aipAMAPLocalIfIndex, key, capUint(91)},
		{aipAMAPLocalSlot, key, capUint(2)},
		{aipAMAPLocalPort, key, capUint(12)},
		{aipAMAPRemHostname, key, capText("peer")},
		{aipAMAPRemDeviceType, key, capUint(2)},
	}
	c := capClient(t, "", nil, fixtures...)
	sample, err := c.Neighbors(t.Context(), AMAP)
	if err != nil || len(sample.Data) != 1 || !slices.Equal(sample.Data[0].ManagementAddresses, []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.10")}) {
		t.Fatalf("%+v %v", sample, err)
	}
	c = capClient(t, "", map[Symbol]Completion{aipAMAPIPAddr: Partial}, fixtures...)
	sample, err = c.Neighbors(t.Context(), AMAP)
	if !errors.Is(err, ErrIncomplete) || sample.Completion != Partial || len(sample.Data) != 1 {
		t.Fatalf("%+v %v", sample, err)
	}
}

func TestNeighborFDP(t *testing.T) {
	const key Index = "17.4"
	c := capClient(t, "", nil,
		capRecord{snFdpCacheAddress, key, capBytes(192, 0, 2, 6)},
		capRecord{snFdpCacheAddressType, key, capUint(1)},
		capRecord{snFdpCacheDeviceID, key, capBytes(0, 1, 2, 3, 4, 255)},
		capRecord{snFdpCacheDevicePort, key, capText("Gi1/2\x00")},
		capRecord{snFdpCacheAddress, "17.5", capBytes(192, 0, 2, 7)},
		capRecord{snFdpCacheAddressType, "17.5", capUint(2)},
		capRecord{snFdpCacheDeviceID, "17.5", capText("switch")})
	sample, err := c.Neighbors(t.Context(), FDP)
	if err != nil || len(sample.Data) != 2 || sample.Data[0].Name.Value != "00:01:02:03:04:ff" || string(sample.Data[0].PortID.Value) != "Gi1/2" || len(sample.Data[0].ManagementAddresses) != 1 || len(sample.Data[1].ManagementAddresses) != 0 || sample.Data[1].Name.Value != "switch" {
		t.Fatalf("%+v %v", sample, err)
	}
}

func TestNeighborSONMP(t *testing.T) {
	const key Index = "2.4.192.0.2.41.515"
	c := capClient(t, "", nil,
		capRecord{s5EnMsTopNmmChassisType, key, capUint(1)},
		capRecord{s5EnMsTopNmmChassisType, "2.5.192.0.2.42.1", capUint(99)},
		capRecord{s5EnMsTopNmmChassisType, "2.6.192.0.2.43.1", capUint(25)})
	sample, err := c.Neighbors(t.Context(), SONMP)
	if err != nil || len(sample.Data) != 3 || !sample.Data[0].Inferred || string(sample.Data[1].PortID.Value) != "dp0" || string(sample.Data[2].PortID.Value) != "unknown" {
		t.Fatalf("%+v %v", sample, err)
	}
	c = capClient(t, "", nil,
		capRecord{s5EnMsTopNmmEnhancedChassisType, "2.4.1.192.0.2.41.515", capUint(1)},
		capRecord{ifName, "49", capText("2.4.1")})
	sample, err = c.Neighbors(t.Context(), SONMP)
	if err != nil || len(sample.Data) != 1 || sample.Data[0].Interface.Value != 49 || sample.Data[0].Inferred {
		t.Fatalf("%+v %v", sample, err)
	}
}

func TestNeighborMNDP(t *testing.T) {
	c := capClient(t, "layer3.mikrotik", nil,
		capRecord{mtxrNeighborInterfaceID, "1", capUint(42)}, capRecord{mtxrNeighborIdentity, "1", capText("peer")}, capRecord{mtxrNeighborIPAddress, "1", capBytes(192, 0, 2, 1)},
		capRecord{mtxrNeighborMACAddress, "1", capBytes(0, 1, 2, 3, 4, 5)}, capRecord{mtxrNeighborPlatform, "1", capText("router")},
		capRecord{mtxrNeighborInterfaceID, "2", capUint(43)}, capRecord{mtxrNeighborIdentity, "2", capText("zero")}, capRecord{mtxrNeighborIPAddress, "2", capBytes(0, 0, 0, 0)},
		capRecord{mtxrNeighborInterfaceID, "3", capUint(44)}, capRecord{mtxrNeighborIdentity, "3", capText("second")}, capRecord{mtxrNeighborIPAddress, "3", capBytes(192, 0, 2, 3)},
		capRecord{lldpRemChassisID, "0.44.1", capBytes(0, 1, 2, 3, 4, 6)}, capRecord{lldpRemSysName, "0.44.1", capText("second")})
	sample, err := c.Neighbors(t.Context(), LLDP, MNDP)
	if err != nil || len(sample.Data) != 3 || sample.Data[0].Protocol != LLDP || sample.Data[2].Interface.Value != 44 {
		t.Fatalf("%+v %v", sample, err)
	}
}

func TestNeighborFDPHP9300(t *testing.T) {
	const key Index = "51.1"
	c := capClient(t, "layer3.hp9300", nil,
		capRecord{snFdpCacheAddress, "17.1", capBytes(192, 0, 2, 6)},
		capRecord{hpFdpCacheAddress, key, capBytes(192, 0, 2, 7)},
		capRecord{hpFdpCacheAddressType, key, capUint(1)},
		capRecord{hpFdpCacheDeviceID, key, capText("hp-peer")})
	sample, err := c.Neighbors(t.Context(), FDP)
	if err != nil || len(sample.Data) != 1 || sample.Data[0].Name.Value != "hp-peer" || sample.Data[0].Source != hpFdpCacheAddress {
		t.Fatalf("%+v %v", sample, err)
	}
}

func TestNeighborObjectCatalog(t *testing.T) {
	for _, sym := range []Symbol{
		hpFdpCacheDeviceID,
		hpFdpCacheAddressType,
		hpFdpCacheAddress,
		hpFdpCacheVersion,
		hpFdpCacheDevicePort,
		hpFdpCachePlatform,
		hpFdpCacheCapabilities,
		lldpRemSysDesc,
		lldpRemPortDesc,
		lldpRemSysCapSupported,
		lldpV2RemSysDesc,
		lldpV2RemPortDesc,
		lldpV2RemSysCapSupported,
		cdpCacheCapabilities,
		cdpCacheVersion,
		aipAMAPIPAddr,
		aipAMAPLocalIfIndex,
		aipAMAPLocalPort,
		aipAMAPLocalSlot,
		aipAMAPRemDeviceType,
		aipAMAPRemHostname,
		extremeEDPNeighborVLANIPAddress,
		extremeEdpNeighborSlot,
		extremeEdpNeighborPort,
		extremeEdpNeighborSoftwareVersion,
		extremeEdpNeighborName,
		snFdpCacheDeviceID,
		snFdpCacheAddressType,
		snFdpCacheAddress,
		snFdpCacheVersion,
		snFdpCacheDevicePort,
		snFdpCachePlatform,
		snFdpCacheCapabilities,
		s5EnMsTopNmmChassisType,
		s5EnMsTopNmmMACAddr,
		s5EnMsTopNmmEnhancedChassisType,
		s5EnMsTopNmmEnhancedMACAddr,
		mtxrNeighborInterfaceID,
		mtxrNeighborIdentity,
		mtxrNeighborMACAddress,
		mtxrNeighborIPAddress,
		mtxrNeighborPlatform,
	} {
		b, ok := (schema.Catalog{}).Lookup(sym)
		if !ok || !b.Column || !schema.Readable(b) || len(b.Indexes) == 0 {
			t.Errorf("invalid neighbor object %s", sym)
		}
	}
}

func TestConflictingLocalIdentity(t *testing.T) {
	c := capClient(t, "standard", nil, capRecord{lldpRemChassisID, "0.7.1", capText("peer")},
		capRecord{lldpLocPortDesc, "7", capText("eth7")}, capRecord{ifDescr, "2", capText("eth7")},
		capRecord{ifAlias, "4", capText("eth7")})
	rows, err := c.Neighbors(t.Context(), LLDP)
	if err != nil || len(rows.Data) != 1 || rows.Data[0].Interface.State != Invalid {
		t.Fatalf("ambiguous neighbor %+v %v", rows, err)
	}
}

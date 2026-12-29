package inventory

import (
	"testing"

	"github.com/gatework/snmp/internal/model"
)

// The mock reader supplies no private values. These examples exercise
// description-only product detection for these drivers.
func TestDescriptions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		class, desc, vendor, os, product, version string
	}{
		{"layer3.cisco", "Cisco IOS Software, Version 15.2(7)E9, RELEASE", "cisco", "ios", "", "15.2(7)E9"},
		{"layer3.c9800", "Cisco IOS XE Software, Version 17.09.04a, RELEASE", "cisco", "ios-xe", "", "17.09.04a"},
		{"layer3.cisco", "Cisco IOS XR Software, Version 7.8.2x", "cisco", "ios-xr", "", "7.8.2"},
		{"layer2.cisco", "Catalyst switch V5.01.02", "cisco", "catalyst", "", "5.01.02"},
		{"layer3.ciscoasa", "Cisco Adaptive Security Appliance Version 9.12(4)50", "cisco", "asa", "", "9.12(4)50"},
		{"layer3.ciscofwsm", "Firewall Services Module Version 4.1(6)abc", "cisco", "fwsm", "", "4.1(6)"},
		{"layer3.cisco", "Cisco IOS Software, Version unavailable", "cisco", "ios", "", ""},
		{"layer3.nexus", "Cisco Nexus (N9K), Version 10.3(1), RELEASE", "cisco", "nx-os", "", "10.3(1)"},
		{"layer3.aruba", "ArubaOS Version 8.10.0.7 build", "aruba", "arubaos", "", "8.10.0.7"},
		{"layer3.arubainstant", "Version 8.6.0.12", "aruba", "arubaos", "", "8.6.0.12"},
		{"layer3.extreme", "ExtremeXOS version 32.4.1.5 by release", "extreme", "xos", "", "32.4.1.5"},
		{"layer3.extreme", "ExtremeWare Version 7.8.4", "extreme", "extremeware", "", "7.8.4"},
		{"layer3.huawei", "VRP Version 5.170 (V200R021C00SPC100)", "huawei", "VRP", "", "V200R021C00SPC100"},
		{"layer3.huawei", "VRP Version 3.10, Release 0008", "huawei", "VRP", "", "3.10 0008"},
		{"layer3.huawei", "YunShan OS Version V600R023C00", "huawei", "YunShan OS", "", "V600R023C00"},
		{"layer3.h3c", "Comware Platform Software Version 7.1.070, Release 3506P01\r\nS5130-52S-EI\r\nHardware", "h3c", "Comware", "S5130-52S-EI", "7.1.070 Release 3506P01"},
		{"layer3.f5os", "F5 Appliance services version 1.8.2-456", "f5", "f5os", "", "1.8.2"},
		{"layer3.f5os", "F5 appliance services version beta-11", "f5", "f5os", "", "beta-11"},
		{"layer2.hp", "ProCurve revision K.15.09", "hp", "hp", "", "K.15.09"},
		{"layer3.sonic", "SONiC Software Version: SONiC.202405.1 - HwSku: DellEMC-S5248f", "dell", "sonic", "DellEMC-S5248f", "202405.1"},
		{"layer3.sonic", "SONiC Software Version: SONiC.2024 - HwSku: Other-a", "sonic", "sonic", "Other-a", "2024"},
		{"layer3.mikrotik", "RouterOS CCR2004-1G-12S+2XS 7.13.5 (stable)", "mikrotik", "routeros", "CCR2004-1G-12S+2XS", ""}, //nolint:misspell // Canonical RouterOS name in SNMP::Info.
		{"layer3.meraki", "Meraki MR44 Cloud Managed AP", "cisco meraki", "", "MR44", ""},
		{"layer3.meraki", "Meraki Cloud Controller", "cisco meraki", "", "", ""},
		{"layer3.onyx", "Onyx, MSN2700, SWv3.10.4206", "mellanox", "onyx", "MSN2700", "3.10.4206"},
		{"layer3.timetra", "TiMOS-B-23.10.R1 Nokia 7750 SR", "nokia", "TiMOS", "7750", "B-23.10.R1"},
		{"layer3.dlink", "D-Link DGS-1210 HW B1 Firmware V6.30 SerialNo dummy", "dlink", "", "DGS-1210", "6.30"},
		{"layer3.pica8", "PicOS Platform Software version 4.2.1 Hardware model P-3297", "pica8", "PicOS", "P-3297", "4.2.1"},
		{"layer3.siemens", "Siemens SIMATIC S7, CPU 1511, FW: V2 8 1", "siemens", "siemens", "CPU 1511", "2.8.1"},
		{"layer3.alcatellucent", "OmniSwitch OS6860E 8.9.41R01 GA, release", "alcatel-lucent", "AOS", "OS6860E", "8.9.41R01"},
		{"layer3.vyos", "VyOS release 1.4.1", "VyOS", "VyOS", "VyOS", "1.4.1"},
		{"layer3.netsnmp", "Linux host 6.12.0 #1", "Net-SNMP", "Linux", "", "6.12.0"},
		{"layer3.foundry", "Ruckus, Inc. ICX7150-24, Version 08.0.95", "brocade", "brocade", "ICX7150-24", "08.0.95"},
		{"layer3.cumulus", "Cumulus-Linux version 5.10.2 release", "cumulus networks", "cumulus", "", "5.10.2"},
		{"layer3.force10", "FTOS Application Software Version: 9.14.2.17", "force10", "ftos", "", "9.14.2.17"},
		{"layer3.voss", "VSP7400 (8.8.1.0)", "extreme", "voss", "", "8.8.1.0"},
		{"layer2.aerohive", "HiveAP330 HiveOS 6.5r12", "aerohive", "hiveos", "AP330", "6.5r12"},
		{"layer2.ruckusap", "Ruckus Wireless R750", "ruckus", "ruckus", "R750", ""},
		{"layer2.tplink", "TL-SG3428 1.3.2", "TP-Link", "tplink", "TL-SG3428 1.3.2", "1.3.2"},
		{"layer7.arbor", "Peakflow SP 8.1.3 Model: APS-2800 revision", "arbor", "ArbOS", "APS-2800", "8.1.3"},
	} {
		p := Provider{Driver: tc.class, Description: tc.desc}
		out, err := p.Inventory(t.Context(), &observation{})
		if err != nil || out.Model.Value != tc.product || out.Version.Value != tc.version || out.Vendor != tc.vendor || out.OS != tc.os {
			t.Errorf("%s: %+v %v", tc.desc, out, err)
		}
	}
}

func TestEnterprise(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ cls, enterprise, os string }{
		{"layer3.aruba", "6486", "aos-w"}, {"layer3.aruba", "64860", "arubaos"}, {"layer3.dell", "2", "ibm"}, {"layer3.dell", "3955", "linksys"}, {"layer3.dell", "674", "dell"},
	} {
		p := Provider{Driver: tc.cls, ObjectID: model.OID(".1.3.6.1.4.1." + tc.enterprise + ".1")}
		if got := p.Identity(); got.OS != tc.os {
			t.Errorf("%s got %+v", p.ObjectID, got)
		}
	}
}

func TestProductLabel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ cls, label, want string }{
		{"layer3.cisco", "ciscoCat9300", "9300"}, {"layer2.cisco", "catalyst2950SysID", "2950"},
		{"layer3.alteonad", "acedirector3", "AD3"}, {"layer3.alteonad", "copperModule2", "BladeCenter GbESM2"},
		{"layer3.nexus", "cevChassisN9K", "N9K"}, {"layer3.arista", "arista7358", "7358"},
		{"layer3.juniper", "jnxProductNameEX2300", "EX2300"}, {"layer3.dell", "dellN3048EP-ONSwitch", "N3048EP-ON"},
		{"layer3.arubacx", "arubaWiredSwitchJL675A", "JL675A"}, {"layer2.hp", "arubaJL259A", "JL259A"},
		{"layer3.foundry", "snFastIronSwitch", "FastIron"}, {"layer3.fortinet", "fgT61F", "61F"},
	} {
		p := Provider{Driver: tc.cls}
		if got := p.strategy().label(tc.label); got != tc.want {
			t.Errorf("%s got %q, want %q", tc.cls, got, tc.want)
		}
	}
}

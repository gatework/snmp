package mib

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func definition(t *testing.T, mod, name string) Object {
	t.Helper()
	o, ok := Lookup(mod, name)
	if !ok {
		t.Fatalf("missing %s::%s", mod, name)
	}
	return o
}

func TestGeneratedCoverage(t *testing.T) {
	mods := Modules()
	if len(mods) < 520 || !slices.IsSorted(mods) {
		t.Fatalf("unexpected module set %d", len(mods))
	}
	if digest, err := hex.DecodeString(Version()); err != nil || len(digest) != 32 {
		t.Fatalf("invalid version %s", Version())
	}
	if _, ok := Lookup("STEELFUSIN-MIB", "model"); ok || Objects("STEELFUSIN-MIB") != nil {
		t.Fatal("misspelled module resolved")
	}
	if slices.Contains(mods, "SYNOLOGY-ACTIVE-PROTECT-MANAGER-MIB") {
		t.Fatal("unrequested vendor module included")
	}
	for _, test := range []struct{ module, name, oid string }{
		{"SNMPv2-MIB", "sysName", "1.3.6.1.2.1.1.5"},
		{"IF-MIB", "ifName", "1.3.6.1.2.1.31.1.1.1.1"},
		{"LIGO-WIRELESS-MIB", "ligoWiRmtNodeAssociated", "1.3.6.1.4.1.32750.3.10.1.3.2.1.2"},
		{"TACHYON-MIB", "wirelessPeerMac", "1.3.6.1.4.1.57344.1.2.6.1.1"},
		{"SYNOLOGY-SYSTEM-MIB", "serialNumber", "1.3.6.1.4.1.6574.1.5.2"},
		{"G6-FACTORY-MIB", "factoryArticleNumber", "1.3.6.1.4.1.3181.10.6.1.32.1"},
		{"SFOS-FIREWALL-MIB", "sfosDeviceFWVersion", "1.3.6.1.4.1.2604.5.1.1.3"},
		{"FASTPATH-SWITCHING-MIB", "agentInventorySoftwareVersion", "1.3.6.1.4.1.4526.10.1.1.1.13"},
		{"LCOS-MIB", "lcsStatusHardwareInfoSwVersion", "1.3.6.1.4.1.2356.11.1.47.9"},
	} {
		o := definition(t, test.module, test.name)
		if o.OID != test.oid {
			t.Fatalf("OID %s, want %s", o.OID, test.oid)
		}
		if !slices.ContainsFunc(LookupOID("."+test.oid), func(r Object) bool { return r.Module == test.module && r.Name == test.name }) {
			t.Errorf("missing reverse mapping for %s", o.OID)
		}
	}
}

func TestDefinitionsAreIndependent(t *testing.T) {
	o := definition(t, "IF-MIB", "ifAdminStatus")
	if !o.Column || o.Access != "ReadWrite" || o.Enums["down"] != 2 || len(o.Indexes) != 1 || len(o.Indexes[0].Ranges) != 1 {
		t.Fatalf("invalid admin state %+v", o)
	}
	o.Enums["down"] = -1
	o.Indexes[0].Ranges[0][0] = 9999
	o.Indexes[0].Name = "bad"
	fresh := definition(t, "IF-MIB", "ifAdminStatus")
	if fresh.Enums["down"] != 2 || fresh.Indexes[0].Name != "ifIndex" || fresh.Indexes[0].Ranges[0][0] != 1 {
		t.Fatal("mutated shared state")
	}
	label := definition(t, "IF-MIB", "ifName")
	if label.Entry != "IF-MIB::ifXEntry" || len(label.Indexes) != 1 || label.Indexes[0].Name != "ifIndex" || !slices.Equal(label.Ranges, [][2]int64{{0, 255}}) {
		t.Fatalf("bad AUGMENTS %+v", label)
	}
	label.Ranges[0][1] = 3
	if definition(t, "IF-MIB", "ifName").Ranges[0][1] != 255 {
		t.Fatal("constraint mutation leaked")
	}
	implied := definition(t, "ADSL-LINE-MIB", "adslAtucChanConfFastMaxTxRate")
	if len(implied.Indexes) != 1 || !implied.Indexes[0].Implied {
		t.Fatalf("missing IMPLIED %+v", implied)
	}
	mac := definition(t, "LIGO-WIRELESS-MIB", "ligoWiRmtNodeAssociated")
	if len(mac.Indexes) != 2 || mac.Indexes[0].Module != "IF-MIB" || !slices.Equal(mac.Indexes[1].Ranges, [][2]uint32{{6, 6}}) {
		t.Fatalf("external INDEX %+v", mac)
	}
}

func TestAmbiguityAndUnresolvedDefinitions(t *testing.T) {
	if name, ok := Product("1.3.6.1.4.1.9.1.1"); !ok || name != "ciscoGatewayServer" {
		t.Fatalf("unexpected product %q", name)
	}
	const reused = "1.3.6.1.4.1.9303.1.3.7"
	if _, ok := Product(reused); ok || len(LookupOID(reused)) != 2 {
		t.Fatal("ambiguous product was collapsed")
	}
	if _, ok := Product("1.3.6.1.2.1.1.5"); ok {
		t.Fatal("standard scalar considered a product")
	}
	if _, ok := Lookup("CISCO-FRAME-RELAY-MIB", "cfrMapAddress"); ok {
		t.Fatal("accepted partial INDEX")
	}
	if _, ok := Lookup("ALTEON-CHEETAH-SWITCH-MIB", "agTftpImageAdc"); ok {
		t.Fatal("accepted duplicate definition")
	}
	if len(LookupOID("1.3.6.1.4.1.32750.3.10.1.3.2.1.7")) != 0 {
		t.Fatal("unsupported peer address was inferred")
	}
}

func TestEveryGeneratedModule(t *testing.T) {
	total := 0
	for _, mod := range Modules() {
		previous := ""
		objects := Objects(mod)
		total += len(objects)
		for _, o := range objects {
			if o.Module != mod || o.Name <= previous || o.OID == "" || strings.HasPrefix(o.OID, ".") {
				t.Fatalf("invalid or duplicate %s::%s", mod, o.Name)
			}
			previous = o.Name
			switch o.Kind {
			case "column":
				if !o.Column || o.Entry == "" || len(o.Indexes) == 0 {
					t.Fatalf("missing layout %+v", o)
				}
			case "scalar", "registration":
				if o.Column || len(o.Indexes) != 0 {
					t.Fatalf("unexpected layout %+v", o)
				}
			default:
				t.Fatalf("unknown role %+v", o)
			}
			if o.Kind != "registration" && (o.Type == "" || o.Access == "") {
				t.Fatalf("incomplete metadata %+v", o)
			}
		}
	}
	if total < 148000 {
		t.Fatalf("unexpected object count %d", total)
	}
}

package switching

// Profile selects independently verified read strategies for one device.
type Profile struct {
	Members                                              MemberSource
	Domains                                              DomainSource
	IST                                                  bool
	PortSecurity, Authorization, STPProtection, CiscoMST bool
}

// MemberSource selects a group attachment strategy. The zero value reads
// IEEE8023-LAG-MIB, then falls back to an active IF-MIB stack.
type MemberSource uint8

// Vendor-specific member resolution strategies.
const (
	CiscoMembers MemberSource = iota + 1
	ExtremeMembers
	ArubaMembers
	JuniperMembers
	RapidMembers
	FoundryMembers
	HuaweiMembers
	BitmapMembers
	AttachedMembers
	StackMembers
)

// DomainSource selects multi-chassis enrichment separately from local links.
type DomainSource uint8

// Peer-domain protocols. The zero value has no private enrichment.
const (
	VPC DomainSource = iota + 1
	VSX
	RapidIST
	ExtremeMLAG
)

// For composes an immutable policy from the exact identified product family.
// Unknown identities stay on the standard path.
func For(id string) Profile {
	var p Profile
	switch id {
	case "layer3.nexus", "layer3.c3550", "layer3.c4000", "layer3.c6500", "layer3.ciscoswitch":
		p.Members = CiscoMembers
		p.STPProtection, p.PortSecurity, p.Authorization = true, true, true
		if id == "layer3.nexus" {
			p.Domains = VPC
		}
	case "layer2.c1900", "layer2.c2900", "layer2.catalyst", "layer2.cisco":
		p.Members = CiscoMembers
		p.STPProtection = true
		p.PortSecurity = id != "layer2.c1900"
	case "layer3.cisco":
		p.STPProtection = true
	case "layer3.extreme":
		p.Members, p.Domains = ExtremeMembers, ExtremeMLAG
	case "layer3.arubacx":
		p.Members, p.Domains = ArubaMembers, VSX
	case "layer3.juniper":
		p.Members = JuniperMembers
	case "layer2.baystack", "layer3.passport", "layer3.voss", "rapidcity":
		p.Members, p.Domains = RapidMembers, RapidIST
		p.IST = id == "layer2.baystack" || id == "layer3.passport"
	case "layer3.foundry":
		p.Members = FoundryMembers
	case "layer3.huawei":
		p.Members = HuaweiMembers
	case "layer3.vmware", "layer3.cumulus":
		p.Members = BitmapMembers
	case "layer3.h3c", "layer3.maipu":
		p.Members = AttachedMembers
	case "layer2.hp", "layer3.arista", "layer3.timetra", "layer3.fortinet":
		p.Members = StackMembers
	}
	p.CiscoMST = p.STPProtection
	return p
}

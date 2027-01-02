package identify

// Product refinements used only for reads. Do not add them to identityRules,
// which also selects the native driver for changes.
var readProducts = []rule{
	{id: "swos", driver: "layer2.mikrotikswos", product: pattern(`^14988\.2$`),
		descr: pattern(`(?i)^(?:CSS106-1G-4P-1S|CSS326-24G-2S\+|CSS610-8P-2S\+)\s+SwOS\s+v?\d\S*$`)},
	{id: "avaya-gateway", driver: "layer3.avayagateway", product: pattern(`^6889\.1\.45\.`),
		descr: pattern(`^Avaya Inc\.,\s+\S+\s+Media Gateway\b`)},
	{id: "lancom-sx", driver: "layer3.lancomsx", product: pattern(`^2356\.1[46]\.8\.`)},
	{id: "viptela", driver: "layer7.viptela", product: pattern(`^41916(?:\.|$)`)},
	{id: "aos10", driver: "layer3.arubainstant", product: pattern(`^14823\.1\.2\.\d+$`),
		descr: pattern(`(?:ArubaOS\b|AOS-10\b).*Version\s+10\.`)},
}

func (f facts) readProduct(base Profile, banner string) Profile {
	for _, r := range readProducts {
		if r.matches(f) {
			if conflict(base.Driver, r.driver) || banner == "layer3.arubacx" {
				return Profile{"standard", "conflict"}
			}
			return Profile{r.driver, r.id}
		}
	}
	return base
}

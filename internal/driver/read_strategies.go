package driver

import (
	"slices"

	"github.com/gatework/snmp/internal/profile"
)

// ReadStrategy names the selected provider and its candidate source objects.
// Sources are in selection order. Some queries combine independent tables.
// An empty list means the provider has no source for this query.
type ReadStrategy struct {
	Provider string
	Sources  []Symbol
}

// ReadStrategies describes the primary columns involved in domain queries.
// It omits auxiliary joins, per-instance selectors and private inventory
// probes. Only the result of a read establishes coverage.
type ReadStrategies struct {
	PortIdentity, Authentication, Power                 ReadStrategy
	VLANs, PVID, Memberships, Forwarding                ReadStrategy
	Addresses, BGPPeers, OSPFNeighbors, OSPFv3Neighbors ReadStrategy
	Entities, Radios, SSIDs, Services                   ReadStrategy
	ADSLChannels, DOCSISHeadend, CableModem             ReadStrategy
	// Neighbors includes only default protocols. Explicit selection is separate.
	Neighbors map[NeighborProtocol]ReadStrategy
}

func (s *networkStrategy) describe(view profile.View) ReadStrategies {
	read := func(domain string, sources ...Symbol) ReadStrategy {
		return ReadStrategy{Provider: view.Provider(domain, s.id), Sources: slices.DeleteFunc(sources, func(sym Symbol) bool { return sym == "" })}
	}
	access := func(enabled bool, sources ...Symbol) ReadStrategy {
		if !enabled {
			sources = nil
		}
		return read("access", sources...)
	}
	out := ReadStrategies{
		ADSLChannels:    access(s.ADSL, atuc.delay, atuc.current, atuc.previous, atuc.crc, atur.delay, atur.current, atur.previous, atur.crc),
		DOCSISHeadend:   access(s.DOCSISHeadend, docsisType, docsisAddress, docsisDown, docsisUp, docsisDomain),
		CableModem:      access(s.CableModem, "SNMPv2-MIB::sysDescr"),
		PortIdentity:    read("ports", s.portIdentity),
		Authentication:  read("ports", dot1xAuthPaeState),
		Power:           read("power", s.power.source, s.power.extension),
		VLANs:           read("switching", s.switching.vlanSources()...),
		Memberships:     read("switching", s.switching.membershipSources()...),
		PVID:            read("switching", s.switching.pvidSources()...),
		Forwarding:      read("switching", s.switching.forwardingSources()...),
		Addresses:       read("routing", ipAddressIfIndex, ipAdEntIfIndex),
		BGPPeers:        read("routing", s.bgpSources()...),
		OSPFNeighbors:   read("routing", ospfState),
		OSPFv3Neighbors: read("routing", ospfv3State),
		Entities:        read("chassis", entPhysicalClass),
		Radios:          read("wireless", s.wireless.radio.channel),
		SSIDs:           read("wireless", s.wireless.ssid),
		Services:        read("services", s.services.source),
		Neighbors:       make(map[NeighborProtocol]ReadStrategy, len(s.Neighbors)),
	}
	for _, p := range s.Neighbors {
		out.Neighbors[p] = read("topology", s.neighborSources(p)...)
	}
	return out
}

func (s *networkStrategy) bgpSources() []Symbol {
	if ciscoRouting(s.routing) {
		return []Symbol{cbgpPeer + "State", bgpPeer + "State"}
	}
	return []Symbol{bgpPeer + "State"}
}

func (s *networkStrategy) neighborSources(p NeighborProtocol) []Symbol {
	switch p {
	case LLDP:
		return []Symbol{lldpRemChassisID, lldpV2RemChassisID}
	case CDP:
		return []Symbol{cdpCacheDeviceID}
	case SONMP:
		return []Symbol{s5EnMsTopNmmChassisType, s5EnMsTopNmmEnhancedChassisType}
	case EDP:
		return []Symbol{extremeEDPNeighborVLANIPAddress}
	case AMAP:
		return []Symbol{aipAMAPLocalPort}
	case FDP:
		if s.neighbor.HPFDP {
			return []Symbol{hpFdpCacheAddress}
		}
		return []Symbol{snFdpCacheAddress}
	case MNDP:
		return []Symbol{mtxrNeighborInterfaceID}
	default:
		return nil
	}
}

func (s switchingDriver) vlanSources() []Symbol {
	switch s.vlans.source {
	case ieeeDatabase:
		return []Symbol{ieeeDatabase, ieeeVLANName, dot1qVLANFdbID, dot1qVLANStaticName}
	case vtpVLANName:
		return []Symbol{vtpVLANName, dot1qVLANFdbID, dot1qVLANStaticName}
	case dot1qVLANDescription:
		return []Symbol{dot1qVLANDescription, dot1qVLANStaticName}
	case hh3cdot1qVLANName:
		return []Symbol{dot1qVLANStaticName, hh3cdot1qVLANName}
	default:
		return []Symbol{dot1qVLANFdbID, dot1qVLANStaticName}
	}
}

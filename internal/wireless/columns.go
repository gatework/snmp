// Package wireless describes controller-specific observation tables. It has no
// access to a connection, and never combines rows from unrelated index spaces.
package wireless

import (
	"time"

	"github.com/gatework/snmp/internal/model"
)

// APColumns lists fields sharing one six-octet AP identity.
type APColumns struct {
	Name, Model, Serial, Address, Ethernet model.Symbol
	Site, Policy, RF, TagSource            model.Symbol
	CDP                                    bool
}

// APs returns the inventory selected by the discovered controller.
func APs(driver string) APColumns {
	switch driver {
	case "layer3.c9800":
		// Tags, Ethernet MAC and CDP use cLApSysMacAddress, the AP radio MAC.
		// The AIRESPACE table is separately indexed by the Dot3 MAC.
		return APColumns{
			Name: "CISCO-LWAPP-AP-MIB::cLApName", Ethernet: "CISCO-LWAPP-AP-MIB::cLApIfMacAddress",
			Site: "CISCO-LWAPP-AP-MIB::cLApSiteTagName", Policy: "CISCO-LWAPP-AP-MIB::cLApPolicyTagName",
			RF: "CISCO-LWAPP-AP-MIB::cLApRfTagName", TagSource: "CISCO-LWAPP-AP-MIB::cLApTagSource", CDP: true,
		}
	case "layer2.airespace", "layer2.n2270":
		return APColumns{
			Name: "AIRESPACE-WIRELESS-MIB::bsnAPName", Model: "AIRESPACE-WIRELESS-MIB::bsnAPModel",
			Serial: "AIRESPACE-WIRELESS-MIB::bsnAPSerialNumber", Address: "AIRESPACE-WIRELESS-MIB::bsnApIpAddress",
			Ethernet: "AIRESPACE-WIRELESS-MIB::bsnAPEthernetMacAddress",
		}
	case "layer3.aruba":
		return APColumns{
			Name: "WLSX-WLAN-MIB::wlanAPName", Model: "WLSX-WLAN-MIB::wlanAPModelName",
			Serial: "WLSX-WLAN-MIB::wlanAPSerialNumber", Address: "WLSX-WLAN-MIB::wlanAPIpAddress",
		}
	case "layer3.arubainstant":
		return APColumns{
			Name: "AI-AP-MIB::aiAPName", Model: "AI-AP-MIB::aiAPModelName",
			Serial: "AI-AP-MIB::aiAPSerialNum", Address: "AI-AP-MIB::aiAPIPAddress",
		}
	}
	return APColumns{}
}

// Uplink columns share cLApSysMacAddress and clcCdpApCacheDeviceIndex.
const (
	UplinkName    model.Symbol = "CISCO-LWAPP-CDP-MIB::clcCdpApCacheNeighName"
	UplinkPort    model.Symbol = "CISCO-LWAPP-CDP-MIB::clcCdpApCacheNeighInterface"
	UplinkAddress model.Symbol = "CISCO-LWAPP-CDP-MIB::clcCdpApCacheNeighAddress"
)

// ClientColumns keeps counter direction and units with the originating MIB.
type ClientColumns struct {
	RXBytes, TXBytes, RXPackets, TXPackets model.Symbol
	RSSI, SNR, Quality, Uptime, Rate       model.Symbol
	UptimeUnit                             time.Duration
	RateDecoder                            func(model.Value) ([]uint64, error)
	Perspective                            string
	Unicast                                bool
}

// Clients selects a single set of compatible client indexes per controller.
func Clients(driver string) ClientColumns {
	switch driver {
	case "layer2.airespace", "layer2.n2270", "layer3.c9800":
		return ClientColumns{
			RXBytes: "AIRESPACE-WIRELESS-MIB::bsnMobileStationBytesReceived", TXBytes: "AIRESPACE-WIRELESS-MIB::bsnMobileStationBytesSent",
			RXPackets: "AIRESPACE-WIRELESS-MIB::bsnMobileStationPacketsReceived", TXPackets: "AIRESPACE-WIRELESS-MIB::bsnMobileStationPacketsSent",
			RSSI: "AIRESPACE-WIRELESS-MIB::bsnMobileStationRSSI", SNR: "AIRESPACE-WIRELESS-MIB::bsnMobileStationSnr",
			Rate: "CISCO-LWAPP-DOT11-CLIENT-MIB::cldcClientCurrentTxRateSet", RateDecoder: lwappRate, Perspective: "access-point",
		}
	case "layer3.aruba":
		return ClientColumns{
			RXBytes: "WLSX-SWITCH-MIB::staRxBytes", TXBytes: "WLSX-SWITCH-MIB::staTxBytes",
			RXPackets: "WLSX-SWITCH-MIB::staRxPackets", TXPackets: "WLSX-SWITCH-MIB::staTxPackets",
			SNR: "WLSX-SWITCH-MIB::staSignalToNoiseRatio", Rate: "WLSX-SWITCH-MIB::staTransmitRate", RateDecoder: arubaRate, Perspective: "station",
		}
	case "layer3.arubainstant":
		return ClientColumns{
			RXBytes: "AI-AP-MIB::aiClientRxDataBytes", TXBytes: "AI-AP-MIB::aiClientTxDataBytes",
			RXPackets: "AI-AP-MIB::aiClientRxDataFrames", TXPackets: "AI-AP-MIB::aiClientTxDataFrames",
			SNR: "AI-AP-MIB::aiClientSNR", Uptime: "AI-AP-MIB::aiClientUptime", UptimeUnit: 10 * time.Millisecond,
			Rate: "AI-AP-MIB::aiClientTxRate", RateDecoder: scaledRate(1_000_000), Perspective: "station",
		}
	case "layer2.aironet":
		return ClientColumns{
			RXBytes: "CISCO-DOT11-ASSOCIATION-MIB::cDot11ClientBytesReceived", TXBytes: "CISCO-DOT11-ASSOCIATION-MIB::cDot11ClientBytesSent",
			RXPackets: "CISCO-DOT11-ASSOCIATION-MIB::cDot11ClientPacketsReceived", TXPackets: "CISCO-DOT11-ASSOCIATION-MIB::cDot11ClientPacketsSent",
			RSSI: "CISCO-DOT11-ASSOCIATION-MIB::cDot11ClientSignalStrength", Quality: "CISCO-DOT11-ASSOCIATION-MIB::cDot11ClientSigQuality",
			Uptime: "CISCO-DOT11-ASSOCIATION-MIB::cDot11ClientUpTime", UptimeUnit: time.Second,
			Rate: "CISCO-DOT11-ASSOCIATION-MIB::cDot11ClientCurrentTxRateSet", RateDecoder: aironetRates, Perspective: "access-point",
		}
	case "layer2.aerohive":
		return ClientColumns{
			RXBytes: "AH-INTERFACE-MIB::ahClientRxDataOctets", TXBytes: "AH-INTERFACE-MIB::ahClientTxDataOctets",
			RXPackets: "AH-INTERFACE-MIB::ahClientRxDataFrames", TXPackets: "AH-INTERFACE-MIB::ahClientTxDataFrames",
			RSSI: "AH-INTERFACE-MIB::ahClientRSSI", Uptime: "AH-INTERFACE-MIB::ahClientLinkUptime", UptimeUnit: time.Second,
			Rate: "AH-INTERFACE-MIB::ahClientLastTxRate", RateDecoder: scaledRate(1_000), Perspective: "access-point",
		}
	case "layer2.ruckusap":
		return ClientColumns{
			RXBytes: "RUCKUS-WLAN-MIB::ruckusWLANStaStatsRxBytes", TXBytes: "RUCKUS-WLAN-MIB::ruckusWLANStaStatsTxBytes",
			RXPackets: "RUCKUS-WLAN-MIB::ruckusWLANStaStatsRxDataFrames", TXPackets: "RUCKUS-WLAN-MIB::ruckusWLANStaStatsTxDataFrames",
			RSSI: "RUCKUS-WLAN-MIB::ruckusWLANStaStatsRSSI",
		}
	case "layer2.trapeze", "layer2.nwss2300":
		return ClientColumns{
			RXBytes: "TRAPEZE-NETWORKS-CLIENT-SESSION-MIB::trpzClSessClientSessStatsUniOctetIn", TXBytes: "TRAPEZE-NETWORKS-CLIENT-SESSION-MIB::trpzClSessClientSessStatsUniOctetOut",
			RXPackets: "TRAPEZE-NETWORKS-CLIENT-SESSION-MIB::trpzClSessClientSessStatsUniPktIn", TXPackets: "TRAPEZE-NETWORKS-CLIENT-SESSION-MIB::trpzClSessClientSessStatsUniPktOut",
			RSSI: "TRAPEZE-NETWORKS-CLIENT-SESSION-MIB::trpzClSessClientSessStatsLastRssi", SNR: "TRAPEZE-NETWORKS-CLIENT-SESSION-MIB::trpzClSessClientSessStatsLastSNR",
			Rate: "TRAPEZE-NETWORKS-CLIENT-SESSION-MIB::trpzClSessClientSessStatsLastRate", RateDecoder: scaledRate(100_000), Unicast: true,
		}
	}
	return ClientColumns{}
}

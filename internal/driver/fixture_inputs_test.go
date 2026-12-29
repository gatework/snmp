package driver

import (
	"slices"

	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/schema"
)

var fixtureInputs = []catalog.Source{
	{Key: "acs8k_ps2_status", Symbol: "ACS8000-MIB::acsPowerSupplyStatePw2", OID: "1.3.6.1.4.1.10418.26.2.1.8.3.0", Column: false, Drivers: []string{"layer1.cyclades"}},
	{Key: "acs_ps1_status", Symbol: "ACS-MIB::acsPowerSupplyStatePw1", OID: "1.3.6.1.4.1.10418.16.2.1.8.2.0", Column: false, Drivers: []string{"layer1.cyclades"}},
	{Key: "acs_ps2_status", Symbol: "ACS-MIB::acsPowerSupplyStatePw2", OID: "1.3.6.1.4.1.10418.16.2.1.8.3.0", Column: false, Drivers: []string{"layer1.cyclades"}},
	{Key: "ah_c_ip", Symbol: "AH-INTERFACE-MIB::ahClientIP", OID: "1.3.6.1.4.1.26928.1.1.1.2.1.2.1.2", Column: true, Drivers: []string{"layer2.aerohive"}},
	{Key: "ah_c_txrate", Symbol: "AH-INTERFACE-MIB::ahClientLastTxRate", OID: "1.3.6.1.4.1.26928.1.1.1.2.1.2.1.14", Column: true, Drivers: []string{"layer2.aerohive"}},
	{Key: "airespace_ap_ethermac", Symbol: "AIRESPACE-WIRELESS-MIB::bsnAPEthernetMacAddress", OID: "1.3.6.1.4.1.14179.2.2.1.1.33", Column: true, Drivers: []string{"airespace"}},
	{Key: "airespace_ap_ip", Symbol: "AIRESPACE-WIRELESS-MIB::bsnApIpAddress", OID: "1.3.6.1.4.1.14179.2.2.1.1.19", Column: true, Drivers: []string{"airespace"}},
	{Key: "airespace_sta_ip", Symbol: "AIRESPACE-WIRELESS-MIB::bsnMobileStationIpAddress", OID: "1.3.6.1.4.1.14179.2.1.4.1.2", Column: true, Drivers: []string{"airespace"}},
	{Key: "alu_chas_oper_status", Symbol: "ALCATEL-IND1-CHASSIS-MIB::chasEntPhysOperStatus", OID: "1.3.6.1.4.1.6486.800.1.1.1.1.1.1.1.2", Column: true, Drivers: []string{"layer3.alcatellucent"}},
	{Key: "aruba_ap_ip", Symbol: "WLSX-WLAN-MIB::wlanAPIpAddress", OID: "1.3.6.1.4.1.14823.2.2.1.5.2.1.4.1.2", Column: true, Drivers: []string{"layer3.aruba"}},
	{Key: "aruba_user_bssid", Symbol: "WLSX-USER-MIB::nUserApBSSID", OID: "1.3.6.1.4.1.14823.2.2.1.4.1.2.1.11", Column: true, Drivers: []string{"layer3.aruba"}},
	{Key: "at_netaddr", Symbol: "RFC1213-MIB::ipNetToMediaNetAddress", OID: "1.3.6.1.2.1.4.22.1.3", Column: true, Drivers: []string{"layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "at_paddr", Symbol: "RFC1213-MIB::ipNetToMediaPhysAddress", OID: "1.3.6.1.2.1.4.22.1.2", Column: true, Drivers: []string{"layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "cat_cpu_1min", Symbol: "CISCO-PROCESS-MIB::cpmCPUTotal1min", OID: "1.3.6.1.4.1.9.9.109.1.1.1.1.4.9", Column: false, Drivers: []string{"layer3.cisco", "layer3.ciscofwsm", "layer3.nexus"}},
	{Key: "cisco_flash_size", Symbol: "CISCO-FLASH-MIB::ciscoFlashDeviceSize", OID: "1.3.6.1.4.1.9.9.10.1.1.2.1.2", Column: true, Drivers: []string{"layer3.cisco", "layer3.ciscofwsm", "layer3.nexus"}},
	{Key: "cisco_mem_free", Symbol: "CISCO-MEMORY-POOL-MIB::ciscoMemoryPoolFree", OID: "1.3.6.1.4.1.9.9.48.1.1.1.6", Column: true, Drivers: []string{"layer3.cisco", "layer3.ciscofwsm", "layer3.nexus"}},
	{Key: "cisco_mem_used", Symbol: "CISCO-MEMORY-POOL-MIB::ciscoMemoryPoolUsed", OID: "1.3.6.1.4.1.9.9.48.1.1.1.5", Column: true, Drivers: []string{"layer3.cisco", "layer3.ciscofwsm", "layer3.nexus"}},
	{Key: "cpoePdCurrentPowerLevel", Symbol: "CISCO-POE-PD-MIB::cpoePdCurrentPowerLevel", OID: "1.3.6.1.4.1.9.9.414.1.1.1.0", Column: false, Drivers: []string{"layer2.aironet"}},
	{Key: "cpoePdSupportedPower", Symbol: "CISCO-POE-PD-MIB::cpoePdSupportedPower", OID: "1.3.6.1.4.1.9.9.414.1.1.3.1.2", Column: true, Drivers: []string{"layer2.aironet"}},
	{Key: "cpoePdSupportedPowerMode", Symbol: "CISCO-POE-PD-MIB::cpoePdSupportedPowerMode", OID: "1.3.6.1.4.1.9.9.414.1.1.3.1.3", Column: true, Drivers: []string{"layer2.aironet"}},
	{Key: "cy5k_ps2_status", Symbol: "CYCLADES-ACS5K-SYS-MIB::cyACS5KPw2", OID: "1.3.6.1.4.1.2925.8.1.3.3.0", Column: false, Drivers: []string{"layer1.cyclades"}},
	{Key: "dell_fan_desc", Symbol: "RADLAN-HWENVIROMENT::rlEnvMonFanStatusDescr", OID: "1.3.6.1.4.1.89.83.1.1.1.2", Column: true, Drivers: []string{"layer3.dell"}},
	{Key: "dell_fan_state", Symbol: "RADLAN-HWENVIROMENT::rlEnvMonFanState", OID: "1.3.6.1.4.1.89.83.1.1.1.3", Column: true, Drivers: []string{"layer3.dell"}},
	{Key: "dell_os10_fan_ent", Symbol: "DELLEMC-OS10-CHASSIS-MIB::os10FanEntity", OID: "1.3.6.1.4.1.674.11000.5000.100.4.1.2.3.1.4", Column: true, Drivers: []string{"layer3.dell"}},
	{Key: "dell_os10_fan_slot", Symbol: "DELLEMC-OS10-CHASSIS-MIB::os10FanEntitySlot", OID: "1.3.6.1.4.1.674.11000.5000.100.4.1.2.3.1.5", Column: true, Drivers: []string{"layer3.dell"}},
	{Key: "dell_os10_fan_state", Symbol: "DELLEMC-OS10-CHASSIS-MIB::os10FanOperStatus", OID: "1.3.6.1.4.1.674.11000.5000.100.4.1.2.3.1.7", Column: true, Drivers: []string{"layer3.dell"}},
	{Key: "dell_pwr_src", Symbol: "RADLAN-HWENVIROMENT::rlEnvMonSupplySource", OID: "1.3.6.1.4.1.89.83.1.2.1.4", Column: true, Drivers: []string{"layer3.dell"}},
	{Key: "dell_pwr_state", Symbol: "RADLAN-HWENVIROMENT::rlEnvMonSupplyState", OID: "1.3.6.1.4.1.89.83.1.2.1.3", Column: true, Drivers: []string{"layer3.dell"}},
	{Key: "description", Symbol: "SNMPv2-MIB::sysDescr", OID: "1.3.6.1.2.1.1.1.0", Column: false, Drivers: []string{"airespace", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.tachyon", "layer3.voss"}},
	{Key: "e_class", Symbol: "ENTITY-MIB::entPhysicalClass", OID: "1.3.6.1.2.1.47.1.1.1.1.5", Column: true, Drivers: []string{"layer3.alcatellucent"}},
	{Key: "e_descr", Symbol: "ENTITY-MIB::entPhysicalDescr", OID: "1.3.6.1.2.1.47.1.1.1.1.2", Column: true, Drivers: []string{"layer3.alcatellucent"}},
	{Key: "el_duplex", Symbol: "EtherLike-MIB::dot3StatsDuplexStatus", OID: "1.3.6.1.2.1.10.7.2.1.19", Column: true, Drivers: []string{"layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "el_index", Symbol: "EtherLike-MIB::dot3StatsIndex", OID: "1.3.6.1.2.1.10.7.2.1.1", Column: true, Drivers: []string{"layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "fan1_alarm", Symbol: "ALTIGA-HARDWARE-STATS-MIB::alHardwareFan1RpmAlarm", OID: "1.3.6.1.4.1.3076.2.1.2.22.1.38.0", Column: false, Drivers: []string{"layer3.altiga"}},
	{Key: "fan2_alarm", Symbol: "ALTIGA-HARDWARE-STATS-MIB::alHardwareFan2RpmAlarm", OID: "1.3.6.1.4.1.3076.2.1.2.22.1.42.0", Column: false, Drivers: []string{"layer3.altiga"}},
	{Key: "fan3_alarm", Symbol: "ALTIGA-HARDWARE-STATS-MIB::alHardwareFan3RpmAlarm", OID: "1.3.6.1.4.1.3076.2.1.2.22.1.46.0", Column: false, Drivers: []string{"layer3.altiga"}},
	{Key: "fan_descr", Symbol: "CISCO-ENVMON-MIB::ciscoEnvMonFanStatusDescr", OID: "1.3.6.1.4.1.9.9.13.1.4.1.2", Column: true, Drivers: []string{"layer3.c4000"}},
	{Key: "fan_name", Symbol: "WWP-LEOS-CHASSIS-MIB::wwpLeosChassisFanModuleNum", OID: "1.3.6.1.4.1.6141.2.60.11.1.1.4.1.1.1", Column: true, Drivers: []string{"layer3.ciena"}},
	{Key: "fan_names", Symbol: "ARUBAWIRED-FAN-MIB::arubaWiredFanName", OID: "1.3.6.1.4.1.47196.4.1.1.3.11.5.1.1.4", Column: true, Drivers: []string{"layer3.arubacx"}},
	{Key: "fan_state", Symbol: "CISCO-ENVMON-MIB::ciscoEnvMonFanState", OID: "1.3.6.1.4.1.9.9.13.1.4.1.3", Column: true, Drivers: []string{"layer3.c4000"}},
	{Key: "fan_state", Symbol: "EXTREME-SYSTEM-MIB::extremeFanOperational", OID: "1.3.6.1.4.1.1916.1.1.1.9.1.2", Column: true, Drivers: []string{"layer3.extreme"}},
	{Key: "fan_state", Symbol: "F5-BIGIP-SYSTEM-MIB::sysChassisFanStatus", OID: "1.3.6.1.4.1.3375.2.1.3.2.1.2.1.2", Column: true, Drivers: []string{"layer3.f5"}},
	{Key: "fan_states", Symbol: "ARUBAWIRED-FAN-MIB::arubaWiredFanState", OID: "1.3.6.1.4.1.47196.4.1.1.3.11.5.1.1.5", Column: true, Drivers: []string{"layer3.arubacx"}},
	{Key: "fan_status", Symbol: "WWP-LEOS-CHASSIS-MIB::wwpLeosChassisFanModuleStatus", OID: "1.3.6.1.4.1.6141.2.60.11.1.1.4.1.1.3", Column: true, Drivers: []string{"layer3.ciena"}},
	{Key: "fan_type", Symbol: "WWP-LEOS-CHASSIS-MIB::wwpLeosChassisFanModuleType", OID: "1.3.6.1.4.1.6141.2.60.11.1.1.4.1.1.2", Column: true, Drivers: []string{"layer3.ciena"}},
	{Key: "hp_s_name", Symbol: "HP-ICF-CHASSIS::hpicfSensorDescr", OID: "1.3.6.1.4.1.11.2.14.11.1.2.6.1.7", Column: true, Drivers: []string{"layer2.hp", "layer2.hp4000"}},
	{Key: "hp_s_oid", Symbol: "HP-ICF-CHASSIS::hpicfSensorObjectId", OID: "1.3.6.1.4.1.11.2.14.11.1.2.6.1.2", Column: true, Drivers: []string{"layer2.hp", "layer2.hp4000"}},
	{Key: "hp_s_status", Symbol: "HP-ICF-CHASSIS::hpicfSensorStatus", OID: "1.3.6.1.4.1.11.2.14.11.1.2.6.1.4", Column: true, Drivers: []string{"layer2.hp", "layer2.hp4000"}},
	{Key: "hw_fan_descr", Symbol: "HUAWEI-ENTITY-EXTENT-MIB::hwEntityFanDesc", OID: "1.3.6.1.4.1.2011.5.25.31.1.1.10.1.8", Column: true, Drivers: []string{"layer3.huawei"}},
	{Key: "hw_fan_state", Symbol: "HUAWEI-ENTITY-EXTENT-MIB::hwEntityFanState", OID: "1.3.6.1.4.1.2011.5.25.31.1.1.10.1.7", Column: true, Drivers: []string{"layer3.huawei"}},
	{Key: "hw_pwr_descr", Symbol: "HUAWEI-ENTITY-EXTENT-MIB::hwEntityPwrDesc", OID: "1.3.6.1.4.1.2011.5.25.31.1.1.18.1.9", Column: true, Drivers: []string{"layer3.huawei"}},
	{Key: "hw_pwr_state", Symbol: "HUAWEI-ENTITY-EXTENT-MIB::hwEntityPwrState", OID: "1.3.6.1.4.1.2011.5.25.31.1.1.18.1.6", Column: true, Drivers: []string{"layer3.huawei"}},
	{Key: "i_alias", Symbol: "IF-MIB::ifAlias", OID: "1.3.6.1.2.1.31.1.1.1.18", Column: true, Drivers: []string{"airespace", "layer2.aerohive", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "i_description", Symbol: "IF-MIB::ifDescr", OID: "1.3.6.1.2.1.2.2.1.2", Column: true, Drivers: []string{"airespace", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.tachyon", "layer3.voss"}},
	{Key: "i_index", Symbol: "IF-MIB::ifIndex", OID: "1.3.6.1.2.1.2.2.1.1", Column: true, Drivers: []string{"airespace", "layer2.aerohive", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "i_mac", Symbol: "IF-MIB::ifPhysAddress", OID: "1.3.6.1.2.1.2.2.1.6", Column: true, Drivers: []string{"airespace", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.tachyon", "layer3.voss"}},
	{Key: "i_name", Symbol: "IF-MIB::ifName", OID: "1.3.6.1.2.1.31.1.1.1.1", Column: true, Drivers: []string{"airespace", "layer2.aerohive", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "i_speed", Symbol: "IF-MIB::ifSpeed", OID: "1.3.6.1.2.1.2.2.1.5", Column: true, Drivers: []string{"airespace", "layer2.aerohive", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "i_type", Symbol: "IF-MIB::ifType", OID: "1.3.6.1.2.1.2.2.1.3", Column: true, Drivers: []string{"airespace", "layer2.aerohive", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "i_up", Symbol: "IF-MIB::ifOperStatus", OID: "1.3.6.1.2.1.2.2.1.8", Column: true, Drivers: []string{"airespace", "layer2.aerohive", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "i_up_admin", Symbol: "IF-MIB::ifAdminStatus", OID: "1.3.6.1.2.1.2.2.1.7", Column: true, Drivers: []string{"airespace", "layer2.aerohive", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "id", Symbol: "SNMPv2-MIB::sysObjectID", OID: "1.3.6.1.2.1.1.2.0", Column: false, Drivers: []string{"airespace", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze"}},
	{Key: "ios_cpu", Symbol: "OLD-CISCO-CPU-MIB::busyPer", OID: "1.3.6.1.4.1.9.2.1.56.0", Column: false, Drivers: []string{"layer3.ciscofwsm"}},
	{Key: "ios_cpu", Symbol: "OLD-CISCO-SYS-MIB::busyPer", OID: "1.3.6.1.4.1.9.2.1.56.0", Column: false, Drivers: []string{"layer3.cisco", "layer3.nexus"}},
	{Key: "ios_cpu_1min", Symbol: "OLD-CISCO-CPU-MIB::avgBusy1", OID: "1.3.6.1.4.1.9.2.1.57.0", Column: false, Drivers: []string{"layer3.ciscofwsm"}},
	{Key: "ios_cpu_1min", Symbol: "OLD-CISCO-SYS-MIB::avgBusy1", OID: "1.3.6.1.4.1.9.2.1.57.0", Column: false, Drivers: []string{"layer3.cisco", "layer3.nexus"}},
	{Key: "ios_cpu_5min", Symbol: "OLD-CISCO-CPU-MIB::avgBusy5", OID: "1.3.6.1.4.1.9.2.1.58.0", Column: false, Drivers: []string{"layer3.ciscofwsm"}},
	{Key: "ios_cpu_5min", Symbol: "OLD-CISCO-SYS-MIB::avgBusy5", OID: "1.3.6.1.4.1.9.2.1.58.0", Column: false, Drivers: []string{"layer3.cisco", "layer3.nexus"}},
	{Key: "layers", Symbol: "SNMPv2-MIB::sysServices", OID: "1.3.6.1.2.1.1.7.0", Column: false, Drivers: []string{"airespace", "layer2.aerohive", "layer2.ligowave", "layer2.nwss2300", "layer2.trapeze", "layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "ligo_peer_associated", Symbol: "LIGO-WIRELESS-MIB::ligoWiRmtNodeAssociated", OID: "1.3.6.1.4.1.32750.3.10.1.3.2.1.2", Column: true, Drivers: []string{"layer2.ligowave"}},
	{Key: "ligo_peer_mac", Symbol: "LIGO-WIRELESS-MIB::ligoWiRmtNodeMacAddress", OID: "1.3.6.1.4.1.32750.3.10.1.3.2.1.1", Column: true, Drivers: []string{"layer2.ligowave"}},
	{Key: "ligo_peer_noise", Symbol: "LIGO-WIRELESS-MIB::ligoWiRmtNodeNoiseLevel", OID: "1.3.6.1.4.1.32750.3.10.1.3.2.1.6", Column: true, Drivers: []string{"layer2.ligowave"}},
	{Key: "ligo_peer_rx_bytes", Symbol: "LIGO-WIRELESS-MIB::ligoWiRmtNodeRxBytes", OID: "1.3.6.1.4.1.32750.3.10.1.3.2.1.4", Column: true, Drivers: []string{"layer2.ligowave"}},
	{Key: "ligo_peer_signal", Symbol: "LIGO-WIRELESS-MIB::ligoWiRmtNodeSignalLevel", OID: "1.3.6.1.4.1.32750.3.10.1.3.2.1.5", Column: true, Drivers: []string{"layer2.ligowave"}},
	{Key: "ligo_peer_tx_bytes", Symbol: "LIGO-WIRELESS-MIB::ligoWiRmtNodeTxBytes", OID: "1.3.6.1.4.1.32750.3.10.1.3.2.1.3", Column: true, Drivers: []string{"layer2.ligowave"}},
	{Key: "ligo_wifi_channel", Symbol: "LIGO-WIRELESS-MIB::ligoWiIfChannel", OID: "1.3.6.1.4.1.32750.3.10.1.2.1.1.7", Column: true, Drivers: []string{"layer2.ligowave"}},
	{Key: "ligo_wifi_essid", Symbol: "LIGO-WIRELESS-MIB::ligoWiIfESSID", OID: "1.3.6.1.4.1.32750.3.10.1.2.1.1.4", Column: true, Drivers: []string{"layer2.ligowave"}},
	{Key: "ligo_wifi_mac", Symbol: "LIGO-WIRELESS-MIB::ligoWiIfMacAddress", OID: "1.3.6.1.4.1.32750.3.10.1.2.1.1.1", Column: true, Drivers: []string{"layer2.ligowave"}},
	{Key: "mt_backup_psu_state", Symbol: "MIKROTIK-MIB::mtxrHlBackupPowerSupplyState", OID: "1.3.6.1.4.1.14988.1.1.3.16.0", Column: false, Drivers: []string{"layer3.mikrotik"}},
	{Key: "mt_fan1_speed", Symbol: "MIKROTIK-MIB::mtxrHlFanSpeed1", OID: "1.3.6.1.4.1.14988.1.1.3.17.0", Column: false, Drivers: []string{"layer3.mikrotik"}},
	{Key: "mt_fan2_speed", Symbol: "MIKROTIK-MIB::mtxrHlFanSpeed2", OID: "1.3.6.1.4.1.14988.1.1.3.18.0", Column: false, Drivers: []string{"layer3.mikrotik"}},
	{Key: "mt_gauge_name", Symbol: "MIKROTIK-MIB::mtxrGaugeName", OID: "1.3.6.1.4.1.14988.1.1.3.100.1.2", Column: true, Drivers: []string{"layer3.mikrotik"}},
	{Key: "mt_gauge_value", Symbol: "MIKROTIK-MIB::mtxrGaugeValue", OID: "1.3.6.1.4.1.14988.1.1.3.100.1.3", Column: true, Drivers: []string{"layer3.mikrotik"}},
	{Key: "mt_psu_state", Symbol: "MIKROTIK-MIB::mtxrHlPowerSupplyState", OID: "1.3.6.1.4.1.14988.1.1.3.15.0", Column: false, Drivers: []string{"layer3.mikrotik"}},
	{Key: "n2p_paddr", Symbol: "IP-MIB::ipNetToPhysicalPhysAddress", OID: "1.3.6.1.2.1.4.35.1.4", Column: true, Drivers: []string{"layer3.aruba", "layer3.cisco", "layer3.ciscofwsm", "layer3.netscreen", "layer3.netsnmp", "layer3.nexus", "layer3.sonic", "layer3.tachyon", "layer3.voss"}},
	{Key: "new_ps_stat", Symbol: "ALTEON-CHEETAH-SWITCH-MIB::hwPowerSupplyStatus", OID: "1.3.6.1.4.1.1872.2.5.1.3.1.29.2.0", Column: false, Drivers: []string{"layer3.alteonad"}},
	{Key: "nsIpArpIp", Symbol: "NETSCREEN-IP-ARP-MIB::nsIpArpIp", OID: "1.3.6.1.4.1.3224.17.1.3.1.2", Column: true, Drivers: []string{"layer3.netscreen"}},
	{Key: "nsIpArpMac", Symbol: "NETSCREEN-IP-ARP-MIB::nsIpArpMac", OID: "1.3.6.1.4.1.3224.17.1.3.1.3", Column: true, Drivers: []string{"layer3.netscreen"}},
	{Key: "ns_at_paddr", Symbol: "NETSCREEN-IP-ARP-MIB::nsIpArpMac", OID: "1.3.6.1.4.1.3224.17.1.3.1.3", Column: true, Drivers: []string{"layer3.netscreen"}},
	{Key: "nwss2300_sta_ip", Symbol: "NTWS-CLIENT-SESSION-MIB::ntwsClSessClientSessIpAddress", OID: "1.3.6.1.4.1.45.6.1.4.4.1.1.1.1.4", Column: true, Drivers: []string{"layer2.nwss2300"}},
	{Key: "old_ps1_stat", Symbol: "ALTEON-TIGON-SWITCH-MIB::hwPowerSupplyStatus", OID: "1.3.6.1.4.1.1872.2.1.1.3.0", Column: false, Drivers: []string{"layer3.alteonad"}},
	{Key: "old_ps2_stat", Symbol: "ALTEON-TIGON-SWITCH-MIB::hwRedundantPSStatus", OID: "1.3.6.1.4.1.1872.2.1.1.5.0", Column: false, Drivers: []string{"layer3.alteonad"}},
	{Key: "ps1_3v_alarm", Symbol: "ALTIGA-HARDWARE-STATS-MIB::alHardwarePs1Voltage3vAlarm", OID: "1.3.6.1.4.1.3076.2.1.2.22.1.6.0", Column: false, Drivers: []string{"layer3.altiga"}},
	{Key: "ps1_5v_alarm", Symbol: "ALTIGA-HARDWARE-STATS-MIB::alHardwarePs1Voltage5vAlarm", OID: "1.3.6.1.4.1.3076.2.1.2.22.1.10.0", Column: false, Drivers: []string{"layer3.altiga"}},
	{Key: "ps1_status_new", Symbol: "EXTREME-SYSTEM-MIB::extremePowerSupplyStatus", OID: "1.3.6.1.4.1.1916.1.1.1.27.1.2.1", Column: false, Drivers: []string{"layer3.extreme"}},
	{Key: "ps2_3v_alarm", Symbol: "ALTIGA-HARDWARE-STATS-MIB::alHardwarePs2Voltage3vAlarm", OID: "1.3.6.1.4.1.3076.2.1.2.22.1.14.0", Column: false, Drivers: []string{"layer3.altiga"}},
	{Key: "ps2_5v_alarm", Symbol: "ALTIGA-HARDWARE-STATS-MIB::alHardwarePs2Voltage5vAlarm", OID: "1.3.6.1.4.1.3076.2.1.2.22.1.18.0", Column: false, Drivers: []string{"layer3.altiga"}},
	{Key: "ps2_status_new", Symbol: "EXTREME-SYSTEM-MIB::extremePowerSupplyStatus", OID: "1.3.6.1.4.1.1916.1.1.1.27.1.2.2", Column: false, Drivers: []string{"layer3.extreme"}},
	{Key: "ps2_status_old", Symbol: "EXTREME-SYSTEM-MIB::extremeRedundantPowerStatus", OID: "1.3.6.1.4.1.1916.1.1.1.11.0", Column: false, Drivers: []string{"layer3.extreme"}},
	{Key: "ps_status", Symbol: "WWP-LEOS-CHASSIS-MIB::wwpLeosChassisPowerSupplyState", OID: "1.3.6.1.4.1.6141.2.60.11.1.1.3.1.1.2", Column: true, Drivers: []string{"layer3.ciena"}},
	{Key: "ps_type", Symbol: "WWP-LEOS-CHASSIS-MIB::wwpLeosChassisPowerSupplyType", OID: "1.3.6.1.4.1.6141.2.60.11.1.1.3.1.1.3", Column: true, Drivers: []string{"layer3.ciena"}},
	{Key: "rc_isid_if_cvid", Symbol: "RAPID-CITY::rcIsidInterfaceCvid", OID: "1.3.6.1.4.1.2272.1.87.5.1.4", Column: true, Drivers: []string{"layer3.voss"}},
	{Key: "rc_isid_if_type", Symbol: "RAPID-CITY::rcIsidInterfaceType", OID: "1.3.6.1.4.1.2272.1.87.5.1.5", Column: true, Drivers: []string{"layer3.voss"}},
	{Key: "rc_isid_if_vlan", Symbol: "RAPID-CITY::rcIsidInterfaceVlan", OID: "1.3.6.1.4.1.2272.1.87.5.1.3", Column: true, Drivers: []string{"layer3.voss"}},
	{Key: "rc_mlt_index", Symbol: "RAPID-CITY::rcMltIfIndex", OID: "1.3.6.1.4.1.2272.1.17.10.1.11", Column: true, Drivers: []string{"layer3.voss"}},
	{Key: "rc_mlt_ports", Symbol: "RAPID-CITY::rcMltPortMembers", OID: "1.3.6.1.4.1.2272.1.17.10.1.3", Column: true, Drivers: []string{"layer3.voss"}},
	{Key: "rc_vlan_isid", Symbol: "RAPID-CITY::rcVlanPlsbIsid", OID: "1.3.6.1.4.1.2272.1.3.2.1.61", Column: true, Drivers: []string{"layer3.voss"}},
	{Key: "rom_id", Symbol: "OLD-CISCO-SYS-MIB::romId", OID: "1.3.6.1.4.1.9.2.1.1.0", Column: false, Drivers: []string{"layer3.cisco", "layer3.nexus"}},
	{Key: "rom_id", Symbol: "OLD-CISCO-SYSTEM-MIB::romId", OID: "1.3.6.1.4.1.9.2.1.1.0", Column: false, Drivers: []string{"layer3.ciscofwsm"}},
	{Key: "slc_psu_a_status", Symbol: "LANTRONIX-SLC-MIB::slcDevPowerSupplyA", OID: "1.3.6.1.4.1.244.1.1.4.4.2.0", Column: false, Drivers: []string{"layer3.lantronix"}},
	{Key: "slc_psu_b_status", Symbol: "LANTRONIX-SLC-MIB::slcDevPowerSupplyB", OID: "1.3.6.1.4.1.244.1.1.4.4.3.0", Column: false, Drivers: []string{"layer3.lantronix"}},
	{Key: "tachyon_description", Symbol: "TACHYON-MIB::deviceDescription", OID: "1.3.6.1.4.1.57344.1.3.9.0", Column: false, Drivers: []string{"layer3.tachyon"}},
	{Key: "tachyon_device_model", Symbol: "TACHYON-MIB::deviceModel", OID: "1.3.6.1.4.1.57344.1.3.1.0", Column: false, Drivers: []string{"layer3.tachyon"}},
	{Key: "tachyon_ethernet_admin", Symbol: "TACHYON-MIB::ethernetEnabled", OID: "1.3.6.1.4.1.57344.1.1.3.1.10", Column: true, Drivers: []string{"layer3.tachyon"}},
	{Key: "tachyon_ethernet_duplex", Symbol: "TACHYON-MIB::ethernetDuplex", OID: "1.3.6.1.4.1.57344.1.1.3.1.8", Column: true, Drivers: []string{"layer3.tachyon"}},
	{Key: "tachyon_ethernet_ifname", Symbol: "TACHYON-MIB::ethernetIfaceName", OID: "1.3.6.1.4.1.57344.1.1.3.1.2", Column: true, Drivers: []string{"layer3.tachyon"}},
	{Key: "tachyon_ethernet_link", Symbol: "TACHYON-MIB::ethernetLink", OID: "1.3.6.1.4.1.57344.1.1.3.1.5", Column: true, Drivers: []string{"layer3.tachyon"}},
	{Key: "tachyon_firmware", Symbol: "TACHYON-MIB::firmwareVersion", OID: "1.3.6.1.4.1.57344.1.3.4.0", Column: false, Drivers: []string{"layer3.tachyon"}},
	{Key: "tachyon_peer_ifindex", Symbol: "TACHYON-MIB::wirelessPeerVapIfIndex", OID: "1.3.6.1.4.1.57344.1.2.6.1.3", Column: true, Drivers: []string{"layer3.tachyon"}},
	{Key: "tachyon_peer_mac", Symbol: "TACHYON-MIB::wirelessPeerMac", OID: "1.3.6.1.4.1.57344.1.2.6.1.1", Column: true, Drivers: []string{"layer3.tachyon"}},
	{Key: "tachyon_serial", Symbol: "TACHYON-MIB::deviceSerialNo", OID: "1.3.6.1.4.1.57344.1.3.2.0", Column: false, Drivers: []string{"layer3.tachyon"}},
	{Key: "tmnx_fan_state", Symbol: "TIMETRA-CHASSIS-MIB::tmnxChassisFanOperStatus", OID: "1.3.6.1.4.1.6527.3.1.2.2.1.4.1.2", Column: true, Drivers: []string{"layer3.timetra"}},
	{Key: "tmnx_ps1_state", Symbol: "TIMETRA-CHASSIS-MIB::tmnxChassisPowerSupply1Status", OID: "1.3.6.1.4.1.6527.3.1.2.2.1.5.1.6", Column: true, Drivers: []string{"layer3.timetra"}},
	{Key: "tmnx_ps2_state", Symbol: "TIMETRA-CHASSIS-MIB::tmnxChassisPowerSupply2Status", OID: "1.3.6.1.4.1.6527.3.1.2.2.1.5.1.7", Column: true, Drivers: []string{"layer3.timetra"}},
	{Key: "trapeze_sta_ip", Symbol: "TRAPEZE-NETWORKS-CLIENT-SESSION-MIB::trpzClSessClientSessIpAddress", OID: "1.3.6.1.4.1.14525.4.4.1.1.1.1.4", Column: true, Drivers: []string{"layer2.trapeze"}},
}

func Lookup(driver, key string) (Binding, bool) {
	if b, ok := lookupBinding(driver, key); ok {
		return b, true
	}
	for _, s := range fixtureInputs {
		if s.Key == key && slices.Contains(s.Drivers, driver) {
			return s.Resolve(schema.Catalog{}), true
		}
	}
	return Binding{}, false
}
func Fields(driver string) []string {
	keys := catalog.Inputs(driver)
	for _, s := range fixtureInputs {
		if slices.Contains(s.Drivers, driver) {
			keys = append(keys, s.Key)
		}
	}
	return keys
}

package driver

const (
	pseStatus    Symbol = "POWER-ETHERNET-MIB::pethMainPseOperStatus"
	pseThreshold Symbol = "POWER-ETHERNET-MIB::pethMainPseUsageThreshold"

	aluDetection   Symbol = "ALU-POWER-ETHERNET-MIB::pethPsePortDetectionStatus"
	aluClass       Symbol = "ALU-POWER-ETHERNET-MIB::pethPsePortPowerClassifications"
	aluAdmin       Symbol = "ALU-POWER-ETHERNET-MIB::pethPsePortAdminEnable"
	aluCapacity    Symbol = "ALU-POWER-ETHERNET-MIB::pethMainPsePower"
	aluConsumption Symbol = "ALU-POWER-ETHERNET-MIB::pethMainPseConsumptionPower"
	aluStatus      Symbol = "ALU-POWER-ETHERNET-MIB::pethMainPseOperStatus"
	aluThreshold   Symbol = "ALU-POWER-ETHERNET-MIB::pethMainPseUsageThreshold"

	tpCapacity    Symbol = "TPLINK-POWER-OVER-ETHERNET-MIB::tpSystemPowerLimit"
	tpConsumption Symbol = "TPLINK-POWER-OVER-ETHERNET-MIB::tpSystemPowerConsumption"
	tpStatus      Symbol = "TPLINK-POWER-OVER-ETHERNET-MIB::tpPoePowerStatus"
	tpClass       Symbol = "TPLINK-POWER-OVER-ETHERNET-MIB::tpPoeClass"
	tpPower       Symbol = "TPLINK-POWER-OVER-ETHERNET-MIB::tpPoePower"
	tpLimit       Symbol = "TPLINK-POWER-OVER-ETHERNET-MIB::tpPoePowerLimit"
	tpAdmin       Symbol = "TPLINK-POWER-OVER-ETHERNET-MIB::tpPoePortStatus"

	mtStatus Symbol = "MIKROTIK-MIB::mtxrPOEStatus"
	mtPower  Symbol = "MIKROTIK-MIB::mtxrPOEPower"

	arubaAdmin       Symbol = "WLSX-POE-MIB::wlsxPsePortAdminStatus"
	arubaPowerState  Symbol = "WLSX-POE-MIB::wlsxPsePortState"
	arubaPowerReason Symbol = "WLSX-POE-MIB::wlsxPsePortStatus"
	arubaClass       Symbol = "WLSX-POE-MIB::wlsxPsePortPdClass"
	arubaDraw        Symbol = "WLSX-POE-MIB::wlsxPsePortPowerConsumed"
	arubaAllocation  Symbol = "WLSX-POE-MIB::wlsxPsePortPowerAllocated"
	arubaCapacity    Symbol = "WLSX-POE-MIB::wlsxPseSlotPowerAvailable"
	arubaConsumption Symbol = "WLSX-POE-MIB::wlsxPseSlotPowerConsumption"

	foundryPowerPort Symbol = "FDRY-POE-MIB::snAgentPoePortNumber"
	foundryAdmin     Symbol = "FDRY-POE-MIB::snAgentPoePortControl"
	foundryClass     Symbol = "FDRY-POE-MIB::snAgentPoePortClass"
	foundryPDClass   Symbol = "FDRY-POE-MIB::snAgentPoePortPDClass"
	foundryDraw      Symbol = "FDRY-POE-MIB::snAgentPoePortConsumed"
	foundryLimit     Symbol = "FDRY-POE-MIB::snAgentPoePortWattage"
	foundryCapacity  Symbol = "FDRY-POE-MIB::snAgentPoeUnitPowerCapacityTotal"
	foundryMode      Symbol = "FDRY-POE-MIB::snAgentPoePwrAllocationType"
	foundryFree      Symbol = "FDRY-POE-MIB::snAgentPoeUnitPowerCapacityFree"
)

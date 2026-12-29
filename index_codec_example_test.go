package snmp_test

import (
	"fmt"

	"github.com/gatework/snmp"
)

func ExampleDecodeIndex() {
	parts, err := snmp.DecodeIndex("1.3.6.1.2.1.17.7.1.2.2.1.2", "7.0.1.2.3.4.255")
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(parts[0].Name, parts[0].Value.Uint)
	fmt.Printf("%s %x\n", parts[1].Name, parts[1].Value.Bytes)
	// Output:
	// dot1qFdbId 7
	// dot1qTpFdbAddress 0001020304ff
}

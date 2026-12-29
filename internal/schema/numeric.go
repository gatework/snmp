package schema

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/gatework/snmp/internal/mib"
	"github.com/gatework/snmp/internal/model"
)

// NumericDefinition finds the most specific definition enclosing a canonical
// OID. Choose the definition before validating the instance. In particular,
// two modules can assign incompatible INDEX layouts to the same column.
func NumericDefinition(dir Catalog, oid model.OID) (mib.Object, error) {
	for root := string(oid); ; {
		objects := dir.LookupOID(model.OID(root))
		// Module and enterprise registrations describe branches, not
		// readable definitions. Several MIBs can register the same branch.
		objects = slices.DeleteFunc(objects, func(o mib.Object) bool { return o.Kind == "registration" })
		switch len(objects) {
		case 0:
			dot := strings.LastIndexByte(root, '.')
			if dot < 0 {
				return mib.Object{}, fmt.Errorf("%s: %w", oid, model.ErrUnsupported)
			}
			root = root[:dot]
		case 1:
			return objects[0], nil
		default:
			if canonical, ok := systemAlias(dir, objects); ok {
				return canonical, nil
			}
			names := make([]string, len(objects))
			for i, o := range objects {
				names[i] = o.Module + "::" + o.Name
			}
			slices.Sort(names)
			return mib.Object{}, fmt.Errorf("%s: %w: %s", root, ErrConflict, strings.Join(names, ", "))
		}
	}
}

// systemAlias recognizes the seven legacy MIB-II system scalars also
// published by SNMPv2-MIB. Require identical SMI constraints and an exact
// pair of embedded definitions. Display hints and provenance may differ.
func systemAlias(dir Catalog, objects []mib.Object) (mib.Object, bool) {
	if len(objects) != 2 {
		return mib.Object{}, false
	}
	old, current := objects[0], objects[1]
	if old.Module == "SNMPv2-MIB" {
		old, current = current, old
	}
	if old.Module != "RFC1213-MIB" || current.Module != "SNMPv2-MIB" || current.Kind != "scalar" ||
		dir.Extension(model.Symbol(old.Module+"::"+old.Name)) || dir.Extension(model.Symbol(current.Module+"::"+current.Name)) {
		return mib.Object{}, false
	}
	switch current.Name {
	case "sysDescr", "sysObjectID", "sysUpTime", "sysContact", "sysName", "sysLocation", "sysServices":
		old.Module, old.DisplayHint, old.Provenance = current.Module, current.DisplayHint, current.Provenance
		return current, reflect.DeepEqual(old, current)
	default:
		return mib.Object{}, false
	}
}

package driver

import (
	"context"
	"errors"
	"time"

	"github.com/gatework/snmp/internal/inventory"
	"github.com/gatework/snmp/internal/model"
)

// Inventory separates the verified chassis serial from a private candidate.
type Inventory = model.Inventory

// InventoryProvider contributes facts to a single device view.
type InventoryProvider interface {
	Inventory(ctx context.Context, reader Reader) (Inventory, error)
}

// PaloAltoInventory explicitly selects the original four PAN-OS observations.
func PaloAltoInventory() InventoryProvider { //nolint:iface // Keep the concrete internal profile private.
	return inventory.Provider{Driver: "layer3.paloalto"}
}

// Inventory uses ENTITY-MIB and the discovered profile. A supplied provider
// instead projects just its own facts, which is useful for targeted replays.
func (c *Client) Inventory(ctx context.Context, providers ...InventoryProvider) (Sample[Inventory], error) {
	ctx = c.Observation(ctx)
	out, err := c.readInventory(ctx, providers...)
	if len(providers) != 0 {
		return out, err
	}
	for _, field := range []struct {
		name  string
		value *Field[string]
	}{{"inventory.model", &out.Data.Model}, {"inventory.version", &out.Data.Version}} {
		if _, ok := c.ReadProfile.Lookup(field.name); !ok {
			continue
		}
		issue := businessScalar(ctx, c, field.name, Text, field.value)
		if field.value.State == Present && model.Only(err, ErrUnsupported) {
			out.Completion = Complete
			err = nil
		}
		if issue != nil {
			err = errors.Join(ErrIncomplete, err, issue)
			out.Completion = Partial
		}
	}
	return out, err
}

func (c *Client) readInventory(ctx context.Context, providers ...InventoryProvider) (Sample[Inventory], error) {
	out := Sample[Inventory]{ObservedAt: time.Now().UTC(), Completion: Unsupported}
	if len(providers) > 1 || len(providers) == 1 && model.IsNil(providers[0]) {
		return out, ErrUnsupported
	}
	if r, ok := c.reader.(interface{ SnapshotTime() time.Time }); ok {
		out.ObservedAt = r.SnapshotTime()
	}
	var err error
	if len(providers) == 1 {
		out.Data, err = providers[0].Inventory(ctx, c.reader)
	} else {
		out.Data, err = c.inventory(ctx)
	}
	if errors.Is(err, ErrUnsupported) && !errors.Is(err, ErrIncomplete) && len(providers) == 0 && c.Provider(ctx, "inventory") == "standard" {
		return out, err
	}
	if err != nil {
		out.Completion = Partial
		return out, errors.Join(ErrIncomplete, err)
	}
	out.Completion = Complete
	return out, nil
}

func (c *Client) inventory(ctx context.Context) (Inventory, error) {
	// Bind family selection to the discovery facts. A second system read
	// could otherwise mix a new product ID with this view's previous driver.
	p := inventory.Provider{Driver: c.Provider(ctx, "inventory")}
	var issues []error
	if p.Driver != "standard" {
		id := c.Identity
		if id == (Identity{}) {
			// Direct internal providers may have no discovered view.
			sys, err := c.system(ctx, false)
			if err != nil {
				issues = append(issues, err)
			}
			id = sys.Data.Identity()
		}
		p.Description, p.ObjectID = id.Description, id.ObjectID
	}
	var data Inventory
	if p.Driver == fortiAPClass || p.Driver == qnapClass {
		data = p.Identity()
		issues = append(issues, c.supplementInventory(ctx, p.Driver, &data))
	} else {
		var err error
		data, err = p.Inventory(ctx, c.reader)
		if err != nil {
			issues = append(issues, err)
		}
	}
	entities, err := c.Entities(ctx)
	if err != nil && entities.Completion != Unsupported {
		issues = append(issues, err)
	}
	if entities.Completion == Complete {
		useEntities(&data, entities.Data)
	}
	if p.Driver == juniperClass && (entities.Completion == Complete || entities.Completion == Unsupported) {
		if err := c.juniperInventory(ctx, &data); err != nil {
			issues = append(issues, err)
		}
	}
	if (entities.Completion == Complete || entities.Completion == Unsupported) && data.Serial.State != Present && data.SerialCandidate.State == Present {
		data.Serial = data.SerialCandidate
	}
	if p.Driver == "layer3.arubainstant" && (entities.Completion == Complete || entities.Completion == Unsupported) {
		if err := c.instantInventory(ctx, &data); err != nil {
			issues = append(issues, err)
		}
	}
	if entities.Completion == Unsupported && p.Driver == "standard" {
		return data, ErrUnsupported
	}
	return data, errors.Join(issues...)
}

func useEntities(data *Inventory, rows []Entity) {
	data.Serial = inventory.ChassisSerial(rows)
	for i := range rows {
		e := &rows[i]
		if e.Class.Value != 3 && !(e.Parent.State == Present && e.Parent.Value == 0) {
			continue
		}
		if data.Model.Value == "" && e.Model.Value != "" {
			data.Model = e.Model
		}
		if data.Version.Value == "" && e.SoftwareRevision.Value != "" {
			data.Version = e.SoftwareRevision
		}
		if data.Vendor == "" {
			data.Vendor = e.Manufacturer.Value
		}
	}
}

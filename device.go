package snmp

import (
	"context"
	"sync"

	"github.com/gatework/snmp/internal/driver"
	"github.com/gatework/snmp/internal/identify"
)

// Device is a stable capability view. It holds no cross-query data cache.
type Device struct {
	modules func() []string
	owner   *Client
	engine  *driver.Client
	scoped  bool
	scope   Scope
}

// ReadStrategy names the provider and primary candidate objects for a query.
// An empty Sources list means the selected provider has no implementation.
type ReadStrategy = driver.ReadStrategy

// ReadStrategies describes domain queries without probing the device.
// Consult Sample.Completion or MethodResult.Attempts for actual observations.
type ReadStrategies = driver.ReadStrategies

// Capabilities describes driver-selected protocols and preferred MIBs.
// These choices do not guarantee that a remote agent implements each table.
type Capabilities = driver.Capabilities

// Capabilities returns a detached description without device I/O.
func (d *Device) Capabilities() Capabilities { return d.engine.Capabilities() }

// Platform is the inferred vendor family, model, software and read strategy.
// Vendor can denote an OEM or software provider. An empty name means unknown.
type Platform = identify.Platform

// Platform returns the facts used for method selection, without any I/O.
// Inventory can provide additional product and serial data on demand.
func (d *Device) Platform() Platform { return d.engine.Platform }

// Profile returns the identification evidence and driver selected for this view.
func (d *Device) Profile() Profile { return d.engine.Profile() }

// Scope returns the logical management context.
func (d *Device) Scope() Scope { return d.scope }

// Catalog returns this view's immutable MIB directory.
func (d *Device) Catalog() Catalog { return d.engine.Directory }

// Reader uses the transport policy of this specific view.
func (d *Device) Reader() Reader { return d.engine.Reader() }

// System reads the standard system group.
func (d *Device) System(ctx context.Context) (Sample[System], error) { return d.engine.System(ctx) }

// Inventory integrates standard chassis and driver-specific product information.
func (d *Device) Inventory(ctx context.Context) (Sample[Inventory], error) {
	return d.engine.Inventory(ctx)
}

// Ports selects interface operations.
func (d *Device) Ports() Ports { return Ports{d} }

// Switching selects VLAN, bridge and aggregation operations.
func (d *Device) Switching() Switching { return Switching{d} }

// Routing selects addresses, neighbor bindings and route operations.
func (d *Device) Routing() Routing { return Routing{d} }

// Topology selects link discovery protocols.
func (d *Device) Topology() Topology { return Topology{d} }

// Chassis selects component and environmental observations.
func (d *Device) Chassis() Chassis { return Chassis{d} }

// Wireless selects controller, radio and station observations.
func (d *Device) Wireless() Wireless { return Wireless{d} }

// Access selects subscriber access operations.
func (d *Device) Access() Access { return Access{d} }

// Services selects service-to-interface associations.
func (d *Device) Services() Services { return Services{d} }

// Changes selects the approval-gated change pipeline.
func (d *Device) Changes() Changes { return Changes{d} }

func (d *Device) withModules() *Device {
	d.modules = sync.OnceValue(d.Methods().activeModules)
	return d
}

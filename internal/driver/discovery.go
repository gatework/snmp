package driver

import (
	"context"
	"errors"

	"github.com/gatework/snmp/internal/catalog"
	"github.com/gatework/snmp/internal/identify"
	"github.com/gatework/snmp/internal/inventory"
	"github.com/gatework/snmp/internal/model"
	"github.com/gatework/snmp/internal/profile"
)

// readIdentity uses one operation budget. sysName and sysUpTime are useful
// observations but neither is required to choose a device implementation.
func (c *Client) readIdentity(ctx context.Context) (Identity, error) {
	ctx = c.operation(ctx)
	var sys System
	if err := scalar(ctx, c.reader, "SNMPv2-MIB::sysObjectID", objectID, &sys.ObjectID); err != nil && !model.Only(err, ErrUnsupported) {
		return Identity{}, errors.Join(ErrIncomplete, err)
	}
	if err := scalar(ctx, c.reader, "SNMPv2-MIB::sysDescr", Text, &sys.Description); err != nil && !model.Only(err, ErrUnsupported) {
		return Identity{}, errors.Join(ErrIncomplete, err)
	}
	if err := scalar(ctx, c.reader, "SNMPv2-MIB::sysServices", services, &sys.Services); err != nil && !model.Only(err, ErrUnsupported) {
		return Identity{}, errors.Join(ErrIncomplete, err)
	}
	return sys.Identity(), ctx.Err()
}

// Identify infers a read platform solely from observed system data and the
// local product directory. It never queries private vendor objects.
func Identify(id Identity, evidence Evidence) (identify.Platform, error) {
	if id.ObjectID != "" {
		oid, err := model.ParseOID(string(id.ObjectID))
		if err != nil {
			return identify.Platform{}, err
		}
		id.ObjectID = oid
	}
	label, _ := catalog.Product(string(id.ObjectID))
	p, err := identify.MatchProduct(id, evidence, label)
	if err != nil {
		return identify.Platform{}, err
	}
	platform := identify.Platform{Profile: p}
	if p.Rule == "conflict" {
		return platform, nil
	}
	facts := inventory.Provider{Driver: p.Driver, ObjectID: id.ObjectID, Description: id.Description}.Identity()
	platform.Vendor, platform.OS = facts.Vendor, facts.OS
	platform.Model, platform.Version = facts.Model, facts.Version
	if evidence.Firmware != "" {
		platform.Version = Field[string]{State: Present, Value: evidence.Firmware}
	}
	return platform, nil
}

// DiscoverView selects the read implementation before publishing any state.
// The owning session retains its independently classified change identity.
func (c *Client) DiscoverView(ctx context.Context, evidence Evidence, rules *profile.Rules) (*Client, error) {
	c.profile.Store(nil)
	c.discoveredOID = ""
	id, err := c.readIdentity(ctx)
	if err != nil {
		return nil, err
	}
	platform, err := Identify(id, evidence)
	if err != nil {
		return nil, err
	}
	var selected profile.View
	if platform.Rule != "conflict" {
		selected, err = rules.BindPlatform(platform, id)
		if err != nil {
			return nil, err
		}
	}
	if err := c.CheckOpen(ctx); err != nil {
		return nil, err
	}
	view := c.viewFor(platform.Profile, selected)
	view.Platform, view.Identity = platform, id
	native, err := MatchWith(id, evidence)
	if err != nil || id.ObjectID == "" || native.Driver != platform.Driver || platform.Rule == "conflict" {
		view.ReadOnly = true
	} else {
		c.discoveredOID = id.ObjectID
		c.profile.Store(&native)
	}
	return view, nil
}

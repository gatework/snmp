package driver

import (
	"context"
	"fmt"
	"strings"

	"github.com/gatework/snmp/internal/indexcodec"
)

// Consult the VC only to fill an actual gap. The first member ID is not
// necessarily the master. Never select a backup or arbitrary FRU serial.
func (c *Client) juniperInventory(ctx context.Context, data *Inventory) error {
	serial := data.Serial.Value == "" && data.SerialCandidate.Value == "" && data.Serial.State != Invalid && data.SerialCandidate.State != Invalid
	model := data.Model.Value == "" && data.Model.State != Invalid
	if !serial && !model || c.Provider(ctx, "inventory") != juniperClass {
		return nil
	}
	j := juniperView{client: c}
	j.roles(ctx)
	if j.issue != nil || j.master == "" {
		return j.issue
	}
	if serial {
		v := j.memberText(ctx, jnxSerials)
		if v.State == Present {
			data.SerialCandidate = v
		}
	}
	if model {
		v := j.memberText(ctx, jnxModels)
		if v.State == Present {
			v.Value = strings.ToUpper(v.Value)
			data.Model = v
		}
	}
	return j.issue
}

func (j *juniperView) memberText(ctx context.Context, key string) Field[string] {
	b, ok := j.client.lookupBinding(juniperClass, key)
	if !ok || !b.Column || !b.Readable() || indexcodec.Validate(b.OID, j.master) != nil {
		j.fail(key, ErrUnsupported)
		return Field[string]{}
	}
	v, err := j.client.reader.Read(ctx, OID(b.OID+"."+string(j.master)))
	if onlyMissing(err) {
		return Field[string]{State: Absent}
	}
	if err != nil {
		j.fail(key, err)
		return Field[string]{}
	}
	text, err := Text(v)
	if err != nil {
		j.fail(key, fmt.Errorf("%s: %w", j.master, err))
		return Field[string]{State: Invalid}
	}
	if text == "" || text == "0" {
		return Field[string]{State: Absent}
	}
	return Field[string]{State: Present, Value: text}
}

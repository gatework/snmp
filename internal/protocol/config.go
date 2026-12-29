package protocol

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"

	"github.com/gatework/snmp/internal/model"
)

// Version identifies an SNMP protocol version for Dial.
type Version string

// Dial defaults to Version2c when Version is empty.
const (
	Version1  Version = "1"
	Version2c Version = "2c"
	Version3  Version = "3"
)

// Config describes a single UDP target. The target is a hostname or unbracketed
// IP address. Set Community for v1/v2c or V3 for v3. Credentials are omitted
// from formatted values and JSON.
type Config struct {
	Target         string
	Port           uint16 // Default 161.
	Version        Version
	ContextID      string // Optional non-secret v1/v2c management scope for change plans.
	Community      string `json:"-"`
	V3             V3Config
	Timeout        time.Duration // Per attempt, default 2 seconds.
	Retries        int           // Extra read attempts, default 0. SET is never retried.
	MaxRows        int           // Per column, default 50,000.
	MaxRepetitions uint32        // GETBULK starts at 20 by default, capped at 255.
	MaxRequests    int           // Per operation including retries and discovery, default 100,000.
	MaxBytes       int64         // Received bytes per operation, default 64 MiB.
	AllowWrite     bool          // Opt into the separately validated change API.
}

// String omits credentials and private target information.
func (Config) String() string { return "snmp.Config{redacted}" }

// GoString keeps Go-syntax formatting safe for logs.
func (c Config) GoString() string { return c.String() }

// V3Config selects USM security according to the specified protocols. Supply
// a protocol and passphrase together. Privacy requires authentication.
// Omit both pairs to request noAuthNoPriv explicitly with only Username.
type V3Config struct {
	Username          string `json:"-"`
	ContextName       string
	AuthProtocol      string // SHA, SHA224, SHA256, SHA384 or SHA512.
	AuthPassphrase    string `json:"-"`
	PrivacyProtocol   string // AES, AES192, AES256, AES192C or AES256C.
	PrivacyPassphrase string `json:"-"`
}

// String omits credentials and context information.
func (V3Config) String() string { return "snmp.V3Config{redacted}" }

// GoString keeps Go-syntax formatting safe for logs.
func (c V3Config) GoString() string { return c.String() }

// NewSession prepares a configured protocol session without dialing it.
func NewSession(ctx context.Context, c Config) (*gosnmp.GoSNMP, error) {
	if c.Target == "" || strings.ContainsAny(c.Target, " \t\r\n/@[]") {
		return nil, fmt.Errorf("snmp: target must be a host or unbracketed IP: %w", model.ErrMalformed)
	}
	if c.ContextID != "" && (len(c.ContextID) > 255 || strings.TrimSpace(c.ContextID) != c.ContextID || strings.IndexFunc(c.ContextID, unicode.IsControl) >= 0 || !utf8.ValidString(c.ContextID) || c.ContextID == c.Community || c.Version == Version3) {
		return nil, fmt.Errorf("snmp: expected a non-secret v1/v2c context ID: %w", model.ErrMalformed)
	}
	if c.Timeout < 0 || c.Retries < 0 || c.MaxRequests < 0 || c.MaxBytes < 0 || c.MaxRows < 0 {
		return nil, fmt.Errorf("snmp: negative timeout, retries or budget: %w", model.ErrMalformed)
	}
	if c.Timeout == 0 {
		c.Timeout = 2 * time.Second
	}
	if c.Port == 0 {
		c.Port = 161
	}
	s := &gosnmp.GoSNMP{Target: c.Target, Port: c.Port, Context: ctx, Transport: "udp", Timeout: c.Timeout, Retries: c.Retries, MaxRepetitions: c.MaxRepetitions}
	switch c.Version {
	case Version1, Version2c, "":
		if c.Community == "" || c.V3 != (V3Config{}) {
			return nil, fmt.Errorf("snmp: expected only a community for v1/v2c: %w", model.ErrMalformed)
		}
		s.Version = gosnmp.Version2c
		if c.Version == Version1 {
			s.Version = gosnmp.Version1
		}
		s.Community = c.Community
	case Version3:
		if c.Community != "" {
			return nil, fmt.Errorf("snmp: unexpected v3 community: %w", model.ErrMalformed)
		}
		if err := c.V3.configure(s); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("snmp: version: %w", model.ErrUnsupported)
	}
	return s, nil
}

func (c V3Config) configure(s *gosnmp.GoSNMP) error {
	if c.Username == "" || len(c.Username) > 32 || len(c.ContextName) > 32 {
		return fmt.Errorf("snmp: invalid v3 user or context length: %w", model.ErrMalformed)
	}
	auth, ok := map[string]gosnmp.SnmpV3AuthProtocol{
		"": gosnmp.NoAuth, "SHA": gosnmp.SHA, "SHA224": gosnmp.SHA224, "SHA256": gosnmp.SHA256,
		"SHA384": gosnmp.SHA384, "SHA512": gosnmp.SHA512,
	}[strings.ToUpper(c.AuthProtocol)]
	if !ok {
		return fmt.Errorf("snmp: authentication protocol: %w", model.ErrUnsupported)
	}
	privacy, ok := map[string]gosnmp.SnmpV3PrivProtocol{
		"": gosnmp.NoPriv, "AES": gosnmp.AES, "AES192": gosnmp.AES192, "AES256": gosnmp.AES256,
		"AES192C": gosnmp.AES192C, "AES256C": gosnmp.AES256C,
	}[strings.ToUpper(c.PrivacyProtocol)]
	if !ok {
		return fmt.Errorf("snmp: privacy protocol: %w", model.ErrUnsupported)
	}
	if !validPassphrase(auth != gosnmp.NoAuth, c.AuthPassphrase) ||
		!validPassphrase(privacy != gosnmp.NoPriv, c.PrivacyPassphrase) ||
		(privacy != gosnmp.NoPriv && auth == gosnmp.NoAuth) {
		return fmt.Errorf("snmp: invalid v3 security parameters: %w", model.ErrMalformed)
	}
	s.Version = gosnmp.Version3
	s.ContextName = c.ContextName
	s.SecurityModel = gosnmp.UserSecurityModel
	s.SecurityParameters = &gosnmp.UsmSecurityParameters{
		UserName: c.Username, AuthenticationProtocol: auth, AuthenticationPassphrase: c.AuthPassphrase,
		PrivacyProtocol: privacy, PrivacyPassphrase: c.PrivacyPassphrase,
	}
	switch {
	case privacy != gosnmp.NoPriv:
		s.MsgFlags = gosnmp.AuthPriv
	case auth != gosnmp.NoAuth:
		s.MsgFlags = gosnmp.AuthNoPriv
	default:
		s.MsgFlags = gosnmp.NoAuthNoPriv
	}
	return nil
}

func validPassphrase(enabled bool, passphrase string) bool {
	if enabled {
		return len(passphrase) >= 8
	}
	return passphrase == ""
}

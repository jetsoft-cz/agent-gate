package passkey

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// File format (FileVersion 1), indented JSON with sorted person keys:
//
//	{
//	  "version": 1,
//	  "people": {
//	    "<entra object id>": [
//	      {
//	        "id": "<base64url credential id>",
//	        "public_key": "<base64url COSE key>",
//	        "sign_count": 0,
//	        "aaguid": "<32 hex digits>",          (optional)
//	        "transports": ["internal", "hybrid"], (optional)
//	        "backup_eligible": true,
//	        "backup_state": true,
//	        "label": "Laptop",
//	        "created_at": "2026-12-05T10:00:00Z",
//	        "last_used_at": "2026-12-05T10:05:00Z" (optional)
//	      }
//	    ]
//	  }
//	}
//
// Parsing is strict: unknown fields, duplicate keys (at any level), trailing
// data, a missing version or people, a person without credentials, more than
// MaxPerPerson credentials, a credential id registered twice, non-canonical
// base64url, labels that are not in sanitised form and out-of-range values are
// errors.

type fileCred struct {
	ID             string     `json:"id"`
	PublicKey      string     `json:"public_key"`
	SignCount      uint32     `json:"sign_count"`
	AAGUID         string     `json:"aaguid,omitempty"`
	Transports     []string   `json:"transports,omitempty"`
	BackupEligible bool       `json:"backup_eligible"`
	BackupState    bool       `json:"backup_state"`
	Label          string     `json:"label"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
}

type fileForm struct {
	Version *int                   `json:"version"`
	People  *map[string][]fileCred `json:"people"`
}

var errSyntax = errors.New("malformed passkeys file")

func encodeFile(st *state) []byte {
	people := make(map[string][]fileCred, len(st.people))
	for oid, cs := range st.people {
		fcs := make([]fileCred, len(cs))
		for i, c := range cs {
			fc := fileCred{
				ID:             base64.RawURLEncoding.EncodeToString(c.ID),
				PublicKey:      base64.RawURLEncoding.EncodeToString(c.PublicKey),
				SignCount:      c.SignCount,
				Transports:     c.Transports,
				BackupEligible: c.BackupEligible,
				BackupState:    c.BackupState,
				Label:          c.Label,
				CreatedAt:      c.CreatedAt.UTC(),
			}
			if len(c.AAGUID) > 0 {
				fc.AAGUID = hex.EncodeToString(c.AAGUID)
			}
			if !c.LastUsedAt.IsZero() {
				t := c.LastUsedAt.UTC()
				fc.LastUsedAt = &t
			}
			fcs[i] = fc
		}
		people[oid] = fcs
	}
	v := FileVersion
	b, err := json.MarshalIndent(fileForm{Version: &v, People: &people}, "", "  ")
	if err != nil {
		panic(err) // cannot happen: strings, numbers, bools and times only
	}
	return append(b, '\n')
}

func parseFile(data []byte) (*state, error) {
	if err := checkJSON(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f fileForm
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %v", errSyntax, err)
	}
	if f.Version == nil {
		return nil, fmt.Errorf("%w: missing version", errSyntax)
	}
	if *f.Version != FileVersion {
		return nil, fmt.Errorf("%w: unsupported version %d (want %d)", errSyntax, *f.Version, FileVersion)
	}
	if f.People == nil || *f.People == nil {
		return nil, fmt.Errorf("%w: missing people", errSyntax)
	}
	st := &state{people: make(map[string][]Credential, len(*f.People))}
	ids := map[string]string{}
	for oid, fcs := range *f.People {
		if err := validateOID(oid); err != nil {
			return nil, fmt.Errorf("%w: person %q: %v", errSyntax, oid, err)
		}
		if len(fcs) == 0 {
			return nil, fmt.Errorf("%w: person %s has an empty credential list (remove the key)", errSyntax, oid)
		}
		if len(fcs) > MaxPerPerson {
			return nil, fmt.Errorf("%w: person %s has %d credentials (at most %d)", errSyntax, oid, len(fcs), MaxPerPerson)
		}
		cs := make([]Credential, len(fcs))
		for i, fc := range fcs {
			c, err := fc.credential()
			if err != nil {
				return nil, fmt.Errorf("%w: person %s, credential %d: %v", errSyntax, oid, i+1, err)
			}
			if other, dup := ids[string(c.ID)]; dup {
				return nil, fmt.Errorf("%w: credential %s registered twice (persons %s and %s)", errSyntax, fc.ID, other, oid)
			}
			ids[string(c.ID)] = oid
			cs[i] = c
		}
		st.people[oid] = cs
	}
	return st, nil
}

func decodeB64(s, what string, max int) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > max || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, fmt.Errorf("%s must be 1-%d bytes in canonical unpadded base64url", what, max)
	}
	return b, nil
}

func (fc fileCred) credential() (Credential, error) {
	var c Credential
	var err error
	if c.ID, err = decodeB64(fc.ID, "id", maxCredentialIDLen); err != nil {
		return c, err
	}
	if c.PublicKey, err = decodeB64(fc.PublicKey, "public_key", maxPublicKeyLen); err != nil {
		return c, err
	}
	c.SignCount = fc.SignCount
	if fc.AAGUID != "" {
		c.AAGUID, err = hex.DecodeString(fc.AAGUID)
		if err != nil || len(c.AAGUID) != 16 || hex.EncodeToString(c.AAGUID) != fc.AAGUID {
			return c, errors.New("aaguid must be 32 lower-case hex digits")
		}
	}
	if fc.Transports != nil {
		if len(fc.Transports) == 0 || len(fc.Transports) > maxTransports {
			return c, fmt.Errorf("transports: 1-%d values (omit the field if none)", maxTransports)
		}
		seen := map[string]bool{}
		for _, t := range fc.Transports {
			if !knownTransports[t] || seen[t] {
				return c, fmt.Errorf("transports: unknown or repeated value %q", t)
			}
			seen[t] = true
		}
		c.Transports = fc.Transports
	}
	c.BackupEligible, c.BackupState = fc.BackupEligible, fc.BackupState
	if c.BackupState && !c.BackupEligible {
		return c, errors.New("backup_state without backup_eligible")
	}
	if fc.Label == "" || SanitizeLabel(fc.Label) != fc.Label {
		return c, errors.New("label is empty or not in sanitised form")
	}
	c.Label = fc.Label
	if fc.CreatedAt.IsZero() {
		return c, errors.New("created_at is missing")
	}
	c.CreatedAt = fc.CreatedAt.UTC()
	if fc.LastUsedAt != nil {
		if fc.LastUsedAt.IsZero() {
			return c, errors.New("last_used_at is zero (omit it if never used)")
		}
		c.LastUsedAt = fc.LastUsedAt.UTC()
	}
	return c, nil
}

// checkJSON walks the token stream and rejects duplicate object keys at any
// level (encoding/json would silently keep the last one) and trailing data.
func checkJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data after the object", errSyntax)
	}
	return nil
}

func walkValue(dec *json.Decoder, depth int) error {
	if depth > 16 {
		return fmt.Errorf("%w: nested too deeply", errSyntax)
	}
	tok, err := dec.Token()
	if err == io.EOF {
		return fmt.Errorf("%w: unexpected end of input", errSyntax)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", errSyntax, err)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: %v", errSyntax, err)
			}
			k, _ := kt.(string)
			if seen[k] {
				return fmt.Errorf("%w: duplicate key %q", errSyntax, k)
			}
			seen[k] = true
			if err := walkValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkValue(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("%w: unexpected %v", errSyntax, d)
	}
	if _, err := dec.Token(); err != nil { // the closing delimiter
		return fmt.Errorf("%w: %v", errSyntax, err)
	}
	return nil
}

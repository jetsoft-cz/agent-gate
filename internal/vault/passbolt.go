package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/passbolt/go-passbolt/api"
	"github.com/passbolt/go-passbolt/helper"
)

// Passbolt as a source of records behind the passkey (0006 §5.5).
//
// The gate's own store (internal/vault/local) is always there and is the
// only thing a person unlocks: with a passkey. Passbolt, if configured, is
// an additional source of records: the Passbolt account's armored private
// key and its passphrase are one record of the store (PassboltRecord), so an
// activation is the passkey first (it opens the store, and with it the
// account key), then an OTP of that account: the gate logs in to Passbolt
// with them, loads the folder and serves the records of both sources
// together (Merge).

// PassboltRecord is the reserved name of the store record that holds the
// Passbolt account key (AccountKey as JSON). Its kind is not a credential
// kind (ValidName is false for it): the vault never loads it as a
// credential, so it can be neither a target's credential nor a masked value;
// Merge takes it out of the records before anything else sees them.
const PassboltRecord = string(KindPassbolt) + ":account"

// KindPassbolt is the kind of PassboltRecord – not a credential kind.
const KindPassbolt Kind = "passbolt"

// AccountKey is the content of PassboltRecord: the Passbolt account's
// armored private key and its passphrase.
type AccountKey struct {
	PrivateKey string `json:"private_key"`
	Passphrase string `json:"passphrase"`
}

// ParseAccountKey reads the value of PassboltRecord. The caller wipes b.
func ParseAccountKey(b []byte) (*AccountKey, error) {
	var k AccountKey
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("%w: the record %s is not the JSON of a key and passphrase", ErrAccountKey, PassboltRecord)
	}
	if !strings.Contains(k.PrivateKey, "PGP PRIVATE KEY BLOCK") || k.Passphrase == "" {
		return nil, fmt.Errorf("%w: the record %s needs an armored private key and its passphrase", ErrAccountKey, PassboltRecord)
	}
	return &k, nil
}

// Passbolt is the optional source of records in the gate's Passbolt folder.
type Passbolt struct {
	URL        string
	FolderID   string       // folder whose resources are loaded
	HTTPClient *http.Client // nil = default client with a 30 s timeout
}

var reOTP = regexp.MustCompile(`^[0-9]{6,8}$`)

// The three ways an activation's OTP can fail. They are distinct on purpose:
// only ErrOTP – the Passbolt server looked at the code and rejected it – is a
// guess that the gate's OTP guard counts.
var (
	// ErrOTP means the Passbolt server rejected the one-time password.
	ErrOTP = errors.New("OTP rejected by Passbolt")
	// ErrOTPFormat means the OTP is not 6 to 8 digits; it never reaches
	// Passbolt.
	ErrOTPFormat = errors.New("OTP must be 6 to 8 digits")
	// ErrUnavailable means Passbolt could not be asked or did not answer
	// (network, TLS, server error, unexpected response), or the login failed
	// for a reason other than the OTP.
	ErrUnavailable = errors.New("Passbolt unavailable")
)

// Errors of the Passbolt source behind the store; neither involves the OTP.
var (
	// ErrAccountKey: PassboltRecord is missing from the store, malformed, or
	// its key does not open with its passphrase.
	ErrAccountKey = errors.New("the Passbolt account key in the gate's secret store is missing or unusable")
	// ErrClash: a credential name is both a record of the store and a
	// resource of the Passbolt folder.
	ErrClash = errors.New("credentials are both in the gate's secret store and in the Passbolt folder")
)

// CheckOTP validates the form of an OTP without contacting anybody.
func CheckOTP(otp string) error {
	if !reOTP.MatchString(otp) {
		return ErrOTPFormat
	}
	return nil
}

// errMFARepeated: the server asked for MFA again after the OTP was accepted.
var errMFARepeated = errors.New("Passbolt asked for MFA again after accepting the OTP")

// errNoMFA: the login succeeded without an MFA challenge, so the OTP was never
// checked. Classified as ErrUnavailable (not counted as a guess).
var errNoMFA = errors.New("the gate's Passbolt account got no MFA challenge, so the OTP was not checked – enable TOTP for that account in Passbolt")

// classify is the one place that decides what a failed login means. err is
// the login's error, verifyErr the error of the MFA verify call (nil if that
// call succeeded or never happened). Only a 4xx answer of the server to the
// verify call (except 429, throttling) is a rejected OTP; a malformed OTP stays
// ErrOTPFormat and an unusable account key ErrAccountKey; everything else is
// ErrUnavailable. In doubt between "rejected" and "unavailable" for a 4xx,
// rejected is chosen – counting a non-guess is harmless, not counting a
// guess is not.
func classify(err, verifyErr error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrOTPFormat) || errors.Is(err, ErrAccountKey) {
		return err
	}
	var ae *api.APIError
	if verifyErr != nil && errors.As(verifyErr, &ae) && ae.StatusCode >= 400 && ae.StatusCode < 500 && ae.StatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("%w (HTTP %d)", ErrOTP, ae.StatusCode)
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

// DropAccountKey removes PassboltRecord from records and wipes it (a gate
// without Passbolt has no use for it).
func DropAccountKey(records map[string]Resource) {
	if r, ok := records[PassboltRecord]; ok {
		Wipe(r.Value)
		delete(records, PassboltRecord)
	}
}

// maxClashNames bounds the names an ErrClash lists.
const maxClashNames = 10

// Merge is the Passbolt source behind the store. records are what the
// person's passkey opened in the gate's store; Merge takes the account key
// out of them (PassboltRecord), logs in to Passbolt with it and otp (a fresh
// login: Passbolt verifies every OTP), loads the folder, logs out and
// returns the records of both sources in one map.
//
// A credential name in both sources is refused (ErrClash, naming them): the
// two records may say different things about where the credential may go
// (URI, username, read-only mark), and the gate does not guess which one an
// administrator meant.
//
// records is consumed: on success its values are in the result, on any
// error every value of records and of the folder is wiped, so a failed
// activation leaves nothing behind. The account key's bytes are wiped as
// soon as they are parsed; the Passbolt client keeps its own copies as Go
// strings (see the package's limitation).
func (p *Passbolt) Merge(ctx context.Context, records map[string]Resource, otp string) (map[string]Resource, error) {
	rec, ok := records[PassboltRecord]
	delete(records, PassboltRecord)
	if !ok {
		wipeResources(records)
		return nil, fmt.Errorf("%w: there is no record %s", ErrAccountKey, PassboltRecord)
	}
	key, err := ParseAccountKey(rec.Value)
	Wipe(rec.Value)
	if err != nil {
		wipeResources(records)
		return nil, err
	}
	folder, err := p.FetchResources(ctx, key, otp)
	if err != nil {
		wipeResources(records)
		return nil, err
	}
	var clash []string
	for name := range folder {
		if _, dup := records[name]; dup && ValidName(name) {
			clash = append(clash, name)
		}
	}
	if len(clash) > 0 {
		wipeResources(records)
		wipeResources(folder)
		slices.Sort(clash)
		more := ""
		if len(clash) > maxClashNames {
			more = fmt.Sprintf(" and %d more", len(clash)-maxClashNames)
			clash = clash[:maxClashNames]
		}
		return nil, fmt.Errorf("%w: %s%s", ErrClash, strings.Join(clash, ", "), more)
	}
	for name, r := range folder {
		if _, dup := records[name]; dup {
			Wipe(r.Value) // not a credential kind (ValidName above): the store's record stays, unused
			continue
		}
		records[name] = r
	}
	return records, nil
}

// FetchResources logs in to Passbolt with the account key and the OTP (a
// fresh login on every call, so the server verifies every OTP), reads every
// resource in the gate's folder with its URI, username and description, and
// logs out.
func (p *Passbolt) FetchResources(ctx context.Context, key *AccountKey, otp string) (map[string]Resource, error) {
	Report(ctx, StageLogin, 0, 0)
	c, err := p.login(ctx, key, otp)
	if err != nil {
		return nil, err
	}
	defer c.Logout(context.WithoutCancel(ctx)) //nolint:errcheck // best effort; also zeroes the client's key

	Report(ctx, StageList, 0, 0)
	// One request for the whole folder with every resource's encrypted
	// secret, instead of three requests per resource (resource, type,
	// secret); the secrets are decrypted here. Resource types are fetched
	// once per type; a secret the list does not carry is fetched as before.
	resources, err := c.GetResources(ctx, &api.GetResourcesOptions{FilterHasParent: []string{p.FolderID},
		ContainSecret: true})
	if err != nil {
		return nil, fmt.Errorf("listing Passbolt folder: %w", err)
	}
	types := map[string]api.ResourceType{}
	out := make(map[string]Resource, len(resources))
	for i, r := range resources {
		Report(ctx, StageFetch, i, len(resources))
		name, username, uri, password, description, err := p.decrypt(ctx, c, r, types)
		if err != nil {
			wipeResources(out)
			return nil, fmt.Errorf("reading Passbolt resource %s: %w", r.ID, err)
		}
		if _, dup := out[name]; dup {
			wipeResources(out)
			return nil, fmt.Errorf("duplicate Passbolt resource name %q in folder", name)
		}
		out[name] = Resource{Value: []byte(password), URI: uri, Username: username, Description: description}
	}
	Report(ctx, StageFetch, len(resources), len(resources))
	return out, nil
}

// decrypt reads one resource of the folder listing: its secret from the
// listing where present (otherwise fetched), its type fetched once per type
// (cached in types), then decrypted locally (helper.GetResourceFromData, as
// helper.GetResource does after its own three requests).
func (p *Passbolt) decrypt(ctx context.Context, c *api.Client, r api.Resource, types map[string]api.ResourceType) (name, username, uri, password, description string, err error) {
	rType, ok := types[r.ResourceTypeID]
	if !ok {
		t, err := c.GetResourceType(ctx, r.ResourceTypeID)
		if err != nil {
			return "", "", "", "", "", fmt.Errorf("getting resource type: %w", err)
		}
		rType = *t
		types[r.ResourceTypeID] = rType
	}
	var secret api.Secret
	if len(r.Secrets) > 0 && r.Secrets[0].Data != "" {
		secret = r.Secrets[0]
	} else {
		s, err := c.GetSecret(ctx, r.ID)
		if err != nil {
			return "", "", "", "", "", fmt.Errorf("getting resource secret: %w", err)
		}
		secret = *s
	}
	_, name, username, uri, password, description, err = helper.GetResourceFromData(c, r, secret, rType)
	return name, username, uri, password, description, err
}

// login returns a logged-in client; its error is ErrOTPFormat, ErrOTP,
// ErrAccountKey or ErrUnavailable (see classify).
func (p *Passbolt) login(ctx context.Context, key *AccountKey, otp string) (*api.Client, error) {
	if err := CheckOTP(otp); err != nil {
		return nil, err
	}
	var verifyErr error
	c, err := p.dial(ctx, key, otp, &verifyErr)
	return c, classify(err, verifyErr)
}

func (p *Passbolt) dial(ctx context.Context, key *AccountKey, otp string, verifyErr *error) (*api.Client, error) {
	if key == nil {
		return nil, fmt.Errorf("%w: no key", ErrAccountKey)
	}
	hc := p.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	c, err := api.NewClient(hc, "agent-gate", p.URL, key.PrivateKey, key.Passphrase)
	if err != nil {
		return nil, fmt.Errorf("%w: creating the Passbolt client: %v", ErrAccountKey, err)
	}

	// The OTP from the UI is submitted exactly once; a rejection goes back to
	// the human instead of being retried.
	used := false
	c.MFACallback = func(ctx context.Context, c *api.Client, _ *api.APIResponse) (http.Cookie, error) {
		if used {
			return http.Cookie{}, errMFARepeated
		}
		used = true
		raw, _, err := c.DoCustomRequestAndReturnRawResponseV5(ctx, "POST", "mfa/verify/totp.json",
			api.MFAChallengeResponse{TOTP: otp}, nil)
		if err != nil {
			*verifyErr = err // classified by login
			return http.Cookie{}, err
		}
		for _, ck := range raw.Cookies() {
			if ck.Name == "passbolt_mfa" {
				return *ck, nil
			}
		}
		return http.Cookie{}, errors.New("Passbolt did not return an MFA cookie")
	}

	if err := c.Login(ctx); err != nil {
		return nil, fmt.Errorf("Passbolt login: %w", err)
	}
	// Login itself does not always hit an MFA-protected endpoint; force the
	// challenge now so a wrong OTP fails here and not halfway through.
	if _, err := c.GetMe(ctx); err != nil {
		c.Logout(context.WithoutCancel(ctx)) //nolint:errcheck
		return nil, fmt.Errorf("Passbolt: %w", err)
	}
	// Without a challenge nobody checked the OTP: any well-formed code would
	// do. That is a configuration error, not a wrong OTP.
	if !used {
		c.Logout(context.WithoutCancel(ctx)) //nolint:errcheck
		return nil, errNoMFA
	}
	return c, nil
}

func wipeResources(m map[string]Resource) {
	for _, r := range m {
		Wipe(r.Value)
	}
}

// GateIdentityRecord is the reserved name of the store record that holds the
// gate's identity key for runners (0006 §7.2): an Ed25519 private key (its
// 32-byte seed) with its public half ("ed25519:…") and, in the description,
// a MAC that binds that public half to the store (gate package). Its kind is
// not a credential kind: the vault never loads it, it is never masked and
// never shown; the gate takes it out of an unlock's records first.
const GateIdentityRecord = string(KindGate) + ":identity"

// KindGate is the kind of GateIdentityRecord – not a credential kind.
const KindGate Kind = "gate"

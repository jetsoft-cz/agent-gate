package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/passbolt/go-passbolt/api"
	"github.com/passbolt/go-passbolt/helper"
)

// SealedKey is the content of the gate's sealed credential: the Passbolt
// account's armored private key and its passphrase. On the gate VM it exists
// only encrypted by systemd-creds (vTPM) and is decrypted by systemd into
// $CREDENTIALS_DIRECTORY when the service starts.
type SealedKey struct {
	PrivateKey string `json:"private_key"`
	Passphrase string `json:"passphrase"`
}

// KeyLoader loads the sealed Passbolt key.
type KeyLoader interface {
	Load(credential string) (*SealedKey, error)
}

// CredsDir loads sealed keys from a systemd credentials directory.
type CredsDir struct {
	Dir string // usually $CREDENTIALS_DIRECTORY
}

var reCredName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func (d CredsDir) Load(credential string) (*SealedKey, error) {
	if !reCredName.MatchString(credential) {
		return nil, fmt.Errorf("invalid credential name %q", credential)
	}
	b, err := os.ReadFile(filepath.Join(d.Dir, credential))
	if err != nil {
		return nil, fmt.Errorf("loading sealed Passbolt key: %w", err)
	}
	defer Wipe(b)
	var k SealedKey
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("sealed Passbolt key %q: %w", credential, err)
	}
	if k.PrivateKey == "" || k.Passphrase == "" {
		return nil, fmt.Errorf("sealed Passbolt key %q: private_key and passphrase are required", credential)
	}
	return &k, nil
}

// Passbolt is the Source backed by the gate's single Passbolt account.
type Passbolt struct {
	URL        string
	Credential string // systemd credential holding the sealed key
	FolderID   string // folder whose resources are loaded
	Keys       KeyLoader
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
// ErrOTPFormat; everything else is ErrUnavailable. In doubt between "rejected"
// and "unavailable" for a 4xx, rejected is chosen – counting a non-guess is
// harmless, not counting a guess is not.
func classify(err, verifyErr error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrOTPFormat) {
		return err
	}
	var ae *api.APIError
	if verifyErr != nil && errors.As(verifyErr, &ae) && ae.StatusCode >= 400 && ae.StatusCode < 500 && ae.StatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("%w (HTTP %d)", ErrOTP, ae.StatusCode)
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

// Fetch logs in to Passbolt with the sealed key and the OTP (a fresh login on
// every call, so the server verifies every OTP), reads all resources in the
// gate's folder and logs out.
func (p *Passbolt) Fetch(ctx context.Context, otp string) (map[string][]byte, error) {
	rs, err := p.FetchResources(ctx, otp)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(rs))
	for name, r := range rs {
		out[name] = r.Value
	}
	return out, nil
}

// FetchResources is Fetch with every resource's URI, username and
// description (MetaSource).
func (p *Passbolt) FetchResources(ctx context.Context, otp string) (map[string]Resource, error) {
	c, err := p.login(ctx, p.Credential, otp)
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
			return nil, fmt.Errorf("reading Passbolt resource %s: %w", r.ID, err)
		}
		if _, dup := out[name]; dup {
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

// Verify checks that a key, passphrase and OTP can log in, and returns the
// account's username. Used by `agent-gate enroll`.
func Verify(ctx context.Context, url string, key *SealedKey, otp string) (string, error) {
	p := &Passbolt{URL: url, Keys: staticKey{key}}
	c, err := p.login(ctx, "enroll", otp)
	if err != nil {
		return "", err
	}
	defer c.Logout(context.WithoutCancel(ctx)) //nolint:errcheck
	me, err := c.GetMe(ctx)
	if err != nil {
		return "", err
	}
	return me.Username, nil
}

type staticKey struct{ k *SealedKey }

func (s staticKey) Load(string) (*SealedKey, error) { return s.k, nil }

// login returns a logged-in client; its error is ErrOTPFormat, ErrOTP or
// ErrUnavailable (see classify).
func (p *Passbolt) login(ctx context.Context, credential, otp string) (*api.Client, error) {
	if err := CheckOTP(otp); err != nil {
		return nil, err
	}
	var verifyErr error
	c, err := p.dial(ctx, credential, otp, &verifyErr)
	return c, classify(err, verifyErr)
}

func (p *Passbolt) dial(ctx context.Context, credential, otp string, verifyErr *error) (*api.Client, error) {
	key, err := p.Keys.Load(credential)
	if err != nil {
		return nil, err
	}
	hc := p.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	c, err := api.NewClient(hc, "agent-gate", p.URL, key.PrivateKey, key.Passphrase)
	if err != nil {
		return nil, fmt.Errorf("creating Passbolt client: %w", err)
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

package entra

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Key refresh policy of the tenant's signing keys (JWKS), process-wide.
//
// go-oidc's RemoteKeySet downloads the JWKS again whenever a token fails
// verification against the cached keys – also for a known key ID with a
// forged signature – so every bad token would make the gate call Microsoft.
// keySet verifies against the cached keys first and downloads only when
// needed, at most once per keyRefetchInterval:
//
//   - The interval is measured from the end of the last COMPLETED download
//     attempt, successful or not. A failed attempt therefore still throttles,
//     but a caller that gives up cannot use the slot up: the download runs on
//     a context detached from the caller's cancellation (keyFetchTimeout) and
//     is shared by every verification waiting for it (single flight).
//   - Keys older than keyMaxAge are refreshed on the next verification, so a
//     key the issuer removed does not stay trusted for ever. If that refresh
//     fails, the cached keys keep working until they are keyMaxGrace old; then
//     verification fails closed until a download succeeds.
//
// A legitimate key rotation still works: Entra publishes a new key well
// before signing with it, so any download after publication caches it; at
// worst a token signed with a key published less than an interval ago is
// refused once and accepted on retry.
const (
	keyRefetchInterval = 30 * time.Second
	keyFetchTimeout    = 10 * time.Second
	keyMaxAge          = 24 * time.Hour
	keyMaxGrace        = 48 * time.Hour
)

// maxJWKSBytes bounds the key set document.
const maxJWKSBytes = 1 << 20

var (
	errKeyRefetchThrottled = errors.New("signing key not in the cached key set and keys were downloaded less than 30s ago")
	errKeysTooOld          = errors.New("cached signing keys are too old and could not be refreshed")
)

// keySet implements oidc.KeySet over the tenant's jwks_uri.
type keySet struct {
	url    string
	client *http.Client
	now    func() time.Time

	mu          sync.Mutex
	keys        []jose.JSONWebKey
	fetched     time.Time // when keys were downloaded; zero = never
	lastAttempt time.Time // end of the last completed download attempt; zero = never
	inflight    *keyFetch // the download in progress, if any
}

// keyFetch is one download shared by everybody waiting for it.
type keyFetch struct {
	done   chan struct{} // closed when the download has completed
	keys   []jose.JSONWebKey
	err    error
	joined int // callers that waited for a download started by another (tests)
}

func newKeySet(url string, client *http.Client) *keySet {
	if client == nil {
		client = &http.Client{Timeout: keyFetchTimeout}
	}
	return &keySet{url: url, client: client, now: time.Now}
}

// VerifySignature verifies raw (RS256 only) and returns its payload.
func (k *keySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	if err := checkJOSEHeader(raw); err != nil {
		return nil, fmt.Errorf("malformed jwt: %w", err)
	}
	jws, err := jose.ParseSigned(raw, signingJOSEAlgs)
	if err != nil {
		return nil, fmt.Errorf("malformed jwt: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New("expected exactly one signature")
	}
	kid := jws.Signatures[0].Header.KeyID
	k.mu.Lock()
	cached, fetched := k.keys, k.fetched
	k.mu.Unlock()
	fresh := !fetched.IsZero() && k.now().Sub(fetched) < keyMaxAge
	if fresh {
		if p, ok := verifyWith(cached, jws, kid); ok {
			return p, nil
		}
	}
	keys, err := k.refresh(ctx)
	if err == nil {
		if p, ok := verifyWith(keys, jws, kid); ok {
			return p, nil
		}
		return nil, errors.New("signature does not verify with any published key")
	}
	// The refresh failed or was throttled. An old cache still serves within
	// the grace; a fresh one has been tried already.
	if !fresh && !fetched.IsZero() && k.now().Sub(fetched) < keyMaxGrace {
		if p, ok := verifyWith(cached, jws, kid); ok {
			return p, nil
		}
	}
	if !fetched.IsZero() && k.now().Sub(fetched) >= keyMaxGrace {
		return nil, fmt.Errorf("%w: %v", errKeysTooOld, err)
	}
	return nil, err
}

var signingJOSEAlgs = []jose.SignatureAlgorithm{jose.RS256}

func verifyWith(keys []jose.JSONWebKey, jws *jose.JSONWebSignature, kid string) ([]byte, bool) {
	for i := range keys {
		if kid == "" || keys[i].KeyID == kid {
			if p, err := jws.Verify(&keys[i]); err == nil {
				return p, true
			}
		}
	}
	return nil, false
}

// refresh returns freshly downloaded keys: it joins the download in progress,
// or starts one unless the last completed attempt ended less than
// keyRefetchInterval ago. The download does not depend on ctx; ctx only
// bounds how long this caller waits for it.
func (k *keySet) refresh(ctx context.Context) ([]jose.JSONWebKey, error) {
	k.mu.Lock()
	f := k.inflight
	switch {
	case f != nil:
		f.joined++
	case !k.lastAttempt.IsZero() && k.now().Sub(k.lastAttempt) < keyRefetchInterval:
		k.mu.Unlock()
		return nil, errKeyRefetchThrottled
	default:
		f = &keyFetch{done: make(chan struct{})}
		k.inflight = f
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keyFetchTimeout)
		go func() {
			defer cancel()
			k.complete(dctx, f)
		}()
	}
	k.mu.Unlock()

	select {
	case <-f.done:
		return f.keys, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// complete runs one download and publishes its outcome. A panic in the
// download is recovered and treated as a failed attempt (it runs on its own
// goroutine, where an unrecovered panic would end the process); waiters get
// an error and are never stuck.
func (k *keySet) complete(ctx context.Context, f *keyFetch) {
	f.err = errors.New("fetching keys: download aborted")
	defer func() {
		if r := recover(); r != nil {
			f.keys, f.err = nil, fmt.Errorf("fetching keys: download panicked: %v", r)
		}
		k.mu.Lock()
		now := k.now()
		k.lastAttempt = now
		if f.err == nil {
			k.keys, k.fetched = f.keys, now
		}
		k.inflight = nil
		k.mu.Unlock()
		close(f.done)
	}()
	f.keys, f.err = k.download(ctx)
}

func (k *keySet) download(ctx context.Context) ([]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching keys: HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("fetching keys: %w", err)
	}
	var keys []jose.JSONWebKey
	for _, m := range doc.Keys {
		var jwk jose.JSONWebKey
		if json.Unmarshal(m, &jwk) != nil {
			continue // a key type or format we do not use
		}
		if _, ok := jwk.Key.(*rsa.PublicKey); !ok || (jwk.Use != "" && jwk.Use != "sig") {
			continue
		}
		keys = append(keys, jwk)
	}
	if len(keys) == 0 {
		return nil, errors.New("fetching keys: no RSA signing key published")
	}
	return keys, nil
}

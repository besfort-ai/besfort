package auth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Time asks where the discovery document of Microsoft is for the time. Everybody who signs in needs
// this address too.
func (c EntraConfig) Time(ctx context.Context) (time.Time, error) {
	if c.Authority == "" {
		c.Authority = EntraAuthority
	}
	return timeAt(ctx, c.Authority+"/organizations/v2.0")
}

// Time asks where the discovery document of Google is for the time.
func (c GoogleConfig) Time(ctx context.Context) (time.Time, error) {
	if c.Issuer == "" {
		c.Issuer = GoogleIssuer
	}
	return timeAt(ctx, c.Issuer)
}

// timeAt reads the time from the header of an answer, with an error of some seconds.
func timeAt(ctx context.Context, issuer string) (time.Time, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return time.Time{}, fmt.Errorf("auth: time: %w", err)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return time.Time{}, fmt.Errorf("auth: time: %w", err)
	}
	defer res.Body.Close()
	_, _ = io.CopyN(io.Discard, res.Body, 64<<10) // so the connection can be used again
	if res.StatusCode != http.StatusOK {          // maybe from something in between
		return time.Time{}, fmt.Errorf("auth: time: an answer with status %d", res.StatusCode)
	}
	at, err := http.ParseTime(res.Header.Get("Date"))
	if err != nil {
		return time.Time{}, fmt.Errorf("auth: time: no date in the answer: %w", err)
	}
	// An answer from a cache has the date of when it was made, and says how long ago that was.
	if age, err := strconv.Atoi(res.Header.Get("Age")); err == nil && age > 0 {
		at = at.Add(time.Duration(age) * time.Second)
	}
	return at, nil
}

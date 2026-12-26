// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/store"
)

// How a call from Besfort's own pages stands in the records. An AI client never has this id: every
// sign-in of one gets a random id.
const (
	pageID   = "besfort-page"
	pageName = "Besfort in the browser"
)

const (
	stoppedByLeaving stopped = "the page was closed before the answer came"
	stoppedBySignOut stopped = "this person is no longer signed in to Besfort: sign in and start the review again"
)

// FromPage runs a tool for a person who pressed a button in Besfort. It has the same checks, limits
// and record as a call from an AI client, and a pause holds for it too. signedIn says whether the
// person still is. The call ends with ctx, so when the page is closed. With objects, the relay says for
// each finding what it is about. No AI client can ask for that.
func (g *Gateway) FromPage(ctx context.Context, by store.User, signedIn func(context.Context) (bool, error), tool string, args json.RawMessage, objects bool) link.Result {
	who := Caller{TenantID: by.TenantID, PersonID: by.ID, Person: by.DisplayName, Role: by.Role, ConnectionID: pageID, Connection: pageName,
		objects: objects,
		connected: func(ctx context.Context, _ Caller) (Access, bool, error) {
			ok, err := signedIn(ctx)
			return Access{}, ok, err // a person sees every device of the organization
		}}
	ctx, end := g.start(ctx, who, "")
	defer end()
	answer, _ := g.call(ctx, who, tool, args)
	return answer
}

// Offers says whether the organization's relay is connected and has a tool.
func (g *Gateway) Offers(tenantID, tool string) bool {
	relay := g.relays.Open(tenantID)
	return relay != nil && find(relay.Tools, tool) != nil
}

func find(tools []link.Tool, name string) *link.Tool {
	for i := range tools {
		if tools[i].Name == name && tools[i].Access == link.ReadOnly {
			return &tools[i]
		}
	}
	return nil
}

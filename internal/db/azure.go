package db

import (
	"context"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// Scope for Azure Database for PostgreSQL Entra tokens.
const postgresScope = "https://ossrdbms-aad.database.windows.net/.default"

// AzureTokens returns Entra tokens for Postgres from the user-assigned managed identity
// with this client id. The SDK caches a token until shortly before it expires.
func AzureTokens(clientID string) (TokenSource, error) {
	cred, err := azidentity.NewManagedIdentityCredential(&azidentity.ManagedIdentityCredentialOptions{
		ID: azidentity.ClientID(clientID),
	})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (string, error) {
		tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{postgresScope}})
		return tok.Token, err
	}, nil
}

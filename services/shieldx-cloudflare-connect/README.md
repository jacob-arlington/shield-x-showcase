# SHIELD-X Cloudflare OAuth relay

This Worker bridges Cloudflare's single registered OAuth callback to an individual
customer WordPress installation. It stores a Cloudflare authorization code in KV
for at most two minutes. The WordPress plugin generated the PKCE verifier, redeems
the code with Cloudflare directly, and encrypts the resulting access and refresh
tokens locally. This Worker must never receive or persist Cloudflare access or
refresh tokens.

## Production configuration

1. Deploy this Worker as `https://connect.xerotact.com` and bind a dedicated KV
   namespace as `OAUTH_BROKER`.
2. Create a public Cloudflare OAuth client with:
   - authorization-code grant and `code` response type;
   - PKCE with token-endpoint authentication set to `none`;
   - redirect URI `https://connect.xerotact.com/cloudflare/callback`;
   - the least-privilege scopes used by SHIELD-X.
3. Set the Worker variables to the public client ID and exact redirect URI.
4. Verify the Xerotact publisher domain and promote the OAuth client to public.
5. Set the same public client ID in SHIELD-X before releasing the extension.

The Worker deliberately rejects arbitrary return paths: only an HTTPS WordPress
`admin-post.php?action=shieldx_cloudflare_oauth_callback` endpoint is accepted.

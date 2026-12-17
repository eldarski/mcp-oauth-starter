# mcp-oauth-starter

[![test](https://github.com/eldarski/mcp-oauth-starter/actions/workflows/test.yml/badge.svg)](https://github.com/eldarski/mcp-oauth-starter/actions/workflows/test.yml)

A remote [Model Context Protocol](https://modelcontextprotocol.io) server protected by OAuth 2.1, with the
authorization server and the MCP server kept apart, as in production. Small enough to read in one sitting,
with tests for the cases that go wrong in real deployments.

TypeScript, Express 5, `@modelcontextprotocol/sdk` 1.32, `jose`.

## What it shows

- **Separate authorization server and resource server.** The MCP server holds no secret. It verifies
  tokens with the issuer's public keys (JWKS).
- **Discovery that MCP clients follow on their own:** a `401` with `WWW-Authenticate: resource_metadata=…`
  ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)), then authorization server metadata
  ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)), then dynamic client registration
  ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)).
- **Authorization code with PKCE (S256)**, single-use codes, refresh token rotation.
- **Audience-bound tokens** ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)): each access token names the
  one MCP server it is for.
- **Scopes per tool** and **data per user**: the user comes from the token, never from tool arguments.

## How it works

```mermaid
sequenceDiagram
    participant C as MCP client
    participant R as MCP server (resource)
    participant A as Authorization server
    C->>R: POST /mcp (no token)
    R-->>C: 401, WWW-Authenticate: resource_metadata=…
    C->>R: GET /.well-known/oauth-protected-resource/mcp
    R-->>C: resource, authorization_servers
    C->>A: GET /.well-known/oauth-authorization-server
    C->>A: POST /register (dynamic client registration)
    C->>A: GET /authorize (PKCE challenge, resource=…/mcp)
    A-->>C: redirect with code
    C->>A: POST /token (code, PKCE verifier, resource)
    A-->>C: access token (aud = …/mcp) + refresh token
    C->>R: POST /mcp, Bearer token
    R->>R: verify signature (JWKS), issuer, audience, scope, expiry
    R-->>C: tool result
```

## The pitfalls it covers

| Pitfall | What goes wrong | What this repo does |
|---|---|---|
| Token audience not checked | A token issued for another server (or another tenant's server) is accepted, because the signature is valid | `aud` must equal this server's URL; a test signs a valid token for another resource and expects `401` |
| `resource` optional | Tokens are issued with no audience, so every server that trusts the issuer accepts them | `/authorize` refuses a request with no `resource`, or an unknown one (`invalid_target`) |
| Refresh moves a token | A refresh token is exchanged for a token for another resource, or with more scopes | Refresh keeps the original resource and cannot add scopes |
| Reused codes and refresh tokens | A stolen code or refresh token works again | Codes are single use; refresh tokens rotate |
| User taken from tool input | A tool trusts a `userId` argument | The user is the token `sub`; a test shows two users see only their own notes |
| Shared secret between servers | Every resource server can mint tokens | ES256 tokens; the resource server has only the public JWKS |

## Run it

```bash
pnpm install
pnpm dev     # authorization server on :9000, MCP server on http://localhost:3000/mcp
pnpm test    # 11 end-to-end tests: the SDK client's full OAuth flow and the cases above
```

Connect any MCP client that supports OAuth (for example the
[MCP Inspector](https://github.com/modelcontextprotocol/inspector)) to `http://localhost:3000/mcp`.

The tools: `whoami`, `list_notes` (scope `notes:read`) and `add_note` (scope `notes:write`).

## Before production

This is a starter, so some parts are deliberately simple:

- **Login:** `currentUser` signs everyone in as `demo-user`. Replace it with your login or identity provider,
  and add a consent screen.
- **Storage:** clients, codes and refresh tokens are in memory. Use a database, and store hashes of
  refresh tokens.
- **Keys:** the signing key is created at start-up. Load it from a key store and rotate it with `kid`.
- **HTTPS** everywhere except `localhost`, and rate limits on `/register` and `/token`.

## Project layout

```
src/auth-server.ts      authorization server: registration, PKCE, codes, refresh rotation, resource binding
src/resource-server.ts  MCP server: bearer auth, protected resource metadata, tools
src/tokens.ts           ES256 access tokens: signing (issuer) and verification (resource server)
test/flow.test.ts       end-to-end tests
```

## License

MIT

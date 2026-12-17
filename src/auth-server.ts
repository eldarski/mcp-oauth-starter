import { randomBytes } from 'node:crypto';
import express, { type Request, type Response } from 'express';
import { mcpAuthRouter } from '@modelcontextprotocol/sdk/server/auth/router.js';
import type { AuthorizationParams, OAuthServerProvider } from '@modelcontextprotocol/sdk/server/auth/provider.js';
import type { OAuthRegisteredClientsStore } from '@modelcontextprotocol/sdk/server/auth/clients.js';
import { AccessDeniedError, InvalidGrantError, InvalidScopeError, InvalidTargetError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import type { OAuthClientInformationFull, OAuthTokens } from '@modelcontextprotocol/sdk/shared/auth.js';
import { TokenSigner } from './tokens.js';

export type AuthServerOptions = {
  issuer: URL;
  /** Resources (RFC 8707) this server issues tokens for. A request for any other resource is refused. */
  resources: URL[];
  scopes: string[];
  defaultScopes: string[];
  /**
   * Who is signing in. Replace with your real login (session cookie, IdP redirect).
   * Return undefined to deny access.
   */
  currentUser: (req: Request) => string | undefined;
  accessTokenTtlSeconds?: number;
};

type Grant = { clientId: string; sub: string; scopes: string[]; resource: URL };
type PendingCode = Grant & { codeChallenge: string; redirectUri: string; expiresAt: number };

const CODE_TTL_MS = 60_000;
const randomToken = () => randomBytes(32).toString('base64url');
const sameUrl = (a: URL, b: URL) => a.href.replace(/\/$/, '') === b.href.replace(/\/$/, '');

class InMemoryClients implements OAuthRegisteredClientsStore {
  private readonly clients = new Map<string, OAuthClientInformationFull>();
  getClient(clientId: string) {
    return this.clients.get(clientId);
  }
  registerClient(client: OAuthClientInformationFull) {
    this.clients.set(client.client_id, client);
    return client;
  }
}

/**
 * A small OAuth 2.1 authorization server: dynamic client registration, authorization code + PKCE,
 * refresh token rotation, and tokens bound to one resource. State is in memory, for a demo.
 */
class DemoProvider implements OAuthServerProvider {
  readonly clientsStore = new InMemoryClients();
  private readonly codes = new Map<string, PendingCode>();
  private readonly refreshTokens = new Map<string, Grant>();

  constructor(
    private readonly options: AuthServerOptions,
    private readonly signer: TokenSigner,
  ) {}

  private resourceFor(requested: URL | undefined): URL {
    // MCP clients must send `resource`; without it the token audience would be ambiguous.
    if (!requested) throw new InvalidTargetError('The resource parameter is required');
    const known = this.options.resources.find(r => sameUrl(r, requested));
    if (!known) throw new InvalidTargetError(`Unknown resource: ${requested.href}`);
    return known;
  }

  private scopesFor(requested: string[] | undefined): string[] {
    const scopes = requested?.length ? requested : this.options.defaultScopes;
    const unknown = scopes.filter(s => !this.options.scopes.includes(s));
    if (unknown.length) throw new InvalidScopeError(`Unknown scope: ${unknown.join(' ')}`);
    return scopes;
  }

  async authorize(client: OAuthClientInformationFull, params: AuthorizationParams, res: Response): Promise<void> {
    const resource = this.resourceFor(params.resource);
    const scopes = this.scopesFor(params.scopes);
    const sub = this.options.currentUser(res.req);
    if (!sub) throw new AccessDeniedError('The user did not sign in');

    const code = randomToken();
    this.codes.set(code, {
      clientId: client.client_id,
      sub,
      scopes,
      resource,
      codeChallenge: params.codeChallenge,
      redirectUri: params.redirectUri,
      expiresAt: Date.now() + CODE_TTL_MS,
    });
    const target = new URL(params.redirectUri);
    target.searchParams.set('code', code);
    if (params.state !== undefined) target.searchParams.set('state', params.state);
    res.redirect(302, target.href);
  }

  private pendingCode(client: OAuthClientInformationFull, code: string): PendingCode {
    const pending = this.codes.get(code);
    if (!pending || pending.clientId !== client.client_id || pending.expiresAt < Date.now()) {
      throw new InvalidGrantError('Invalid or expired authorization code');
    }
    return pending;
  }

  async challengeForAuthorizationCode(client: OAuthClientInformationFull, code: string): Promise<string> {
    return this.pendingCode(client, code).codeChallenge;
  }

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    code: string,
    _codeVerifier?: string,
    redirectUri?: string,
    resource?: URL,
  ): Promise<OAuthTokens> {
    const pending = this.pendingCode(client, code);
    this.codes.delete(code); // single use, also when a check below fails
    if (redirectUri !== undefined && redirectUri !== pending.redirectUri) {
      throw new InvalidGrantError('redirect_uri does not match the authorization request');
    }
    if (resource && !sameUrl(resource, pending.resource)) {
      throw new InvalidTargetError('resource does not match the authorization request');
    }
    return this.issue(pending);
  }

  async exchangeRefreshToken(
    client: OAuthClientInformationFull,
    refreshToken: string,
    scopes?: string[],
    resource?: URL,
  ): Promise<OAuthTokens> {
    const grant = this.refreshTokens.get(refreshToken);
    if (!grant || grant.clientId !== client.client_id) throw new InvalidGrantError('Invalid refresh token');
    this.refreshTokens.delete(refreshToken); // rotation: each refresh token works once
    if (resource && !sameUrl(resource, grant.resource)) {
      throw new InvalidTargetError('A refresh token cannot be moved to another resource');
    }
    if (scopes?.some(s => !grant.scopes.includes(s))) {
      throw new InvalidScopeError('A refresh cannot add scopes');
    }
    return this.issue({ ...grant, scopes: scopes?.length ? scopes : grant.scopes });
  }

  async verifyAccessToken(): Promise<never> {
    // Tokens are verified by the resource server with the public JWKS, not here.
    throw new Error('Not used: the resource server verifies tokens');
  }

  private async issue(grant: Grant): Promise<OAuthTokens> {
    const { token, expiresIn } = await this.signer.sign(grant);
    const refreshToken = randomToken();
    this.refreshTokens.set(refreshToken, {
      clientId: grant.clientId,
      sub: grant.sub,
      scopes: grant.scopes,
      resource: grant.resource,
    });
    return {
      access_token: token,
      token_type: 'Bearer',
      expires_in: expiresIn,
      scope: grant.scopes.join(' '),
      refresh_token: refreshToken,
    };
  }
}

export async function createAuthServer(options: AuthServerOptions) {
  const signer = await TokenSigner.create(options.issuer, options.accessTokenTtlSeconds);
  const provider = new DemoProvider(options, signer);

  const app = express();
  app.get('/.well-known/jwks.json', (_req, res) => {
    res.json(signer.jwks);
  });
  app.use(mcpAuthRouter({ provider, issuerUrl: options.issuer, scopesSupported: options.scopes }));
  return { app, signer };
}

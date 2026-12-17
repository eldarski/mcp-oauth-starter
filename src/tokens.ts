import { SignJWT, createLocalJWKSet, createRemoteJWKSet, exportJWK, generateKeyPair, jwtVerify, type JWK, type JWTVerifyGetKey } from 'jose';
import { InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import type { OAuthTokenVerifier } from '@modelcontextprotocol/sdk/server/auth/provider.js';

const ALG = 'ES256';

export type AccessTokenClaims = {
  sub: string;
  clientId: string;
  scopes: string[];
  /** The resource (RFC 8707) the token is for. It becomes the `aud` claim. */
  resource: URL;
};

/** Signs access tokens for one issuer and publishes the public key as a JWKS. */
export class TokenSigner {
  private constructor(
    readonly issuer: string,
    private readonly privateKey: CryptoKey,
    readonly jwks: { keys: JWK[] },
    private readonly ttlSeconds: number,
  ) {}

  static async create(issuer: URL, ttlSeconds = 600): Promise<TokenSigner> {
    const { privateKey, publicKey } = await generateKeyPair(ALG);
    const jwk = { ...(await exportJWK(publicKey)), alg: ALG, use: 'sig', kid: 'key-1' };
    return new TokenSigner(issuer.href, privateKey, { keys: [jwk] }, ttlSeconds);
  }

  async sign(claims: AccessTokenClaims): Promise<{ token: string; expiresIn: number }> {
    const token = await new SignJWT({ scope: claims.scopes.join(' '), client_id: claims.clientId })
      .setProtectedHeader({ alg: ALG, kid: 'key-1', typ: 'at+jwt' })
      .setIssuer(this.issuer)
      .setSubject(claims.sub)
      .setAudience(claims.resource.href)
      .setIssuedAt()
      .setExpirationTime(`${this.ttlSeconds}s`)
      .sign(this.privateKey);
    return { token, expiresIn: this.ttlSeconds };
  }
}

/**
 * Verifies access tokens on the resource server with the issuer's public keys only.
 * The resource server holds no secret shared with the authorization server.
 *
 * `audience` is checked here, so a token issued for another resource is refused
 * even when its signature is valid.
 */
export function jwtVerifier(options: { issuer: URL; audience: URL; keys: URL | { keys: JWK[] } }): OAuthTokenVerifier {
  const getKey: JWTVerifyGetKey =
    options.keys instanceof URL ? createRemoteJWKSet(options.keys) : createLocalJWKSet(options.keys);

  return {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      let payload;
      try {
        ({ payload } = await jwtVerify(token, getKey, {
          issuer: options.issuer.href,
          audience: options.audience.href,
          typ: 'at+jwt',
          algorithms: [ALG],
        }));
      } catch (error) {
        throw new InvalidTokenError(error instanceof Error ? error.message : 'Invalid token');
      }
      return {
        token,
        clientId: String(payload.client_id),
        scopes: typeof payload.scope === 'string' && payload.scope ? payload.scope.split(' ') : [],
        expiresAt: payload.exp,
        resource: options.audience,
        extra: { sub: payload.sub },
      };
    },
  };
}

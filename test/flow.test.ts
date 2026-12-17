import { createHash, randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { UnauthorizedError, type OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js';
import type { OAuthClientInformationMixed, OAuthTokens } from '@modelcontextprotocol/sdk/shared/auth.js';
import { createAuthServer } from '../src/auth-server.js';
import { createResourceServer, SCOPES } from '../src/resource-server.js';
import { TokenSigner, jwtVerifier } from '../src/tokens.js';
import { listen } from '../src/listen.js';

const REDIRECT_URI = 'http://localhost:7777/callback';

async function freePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>(resolve => probe.listen(0, resolve));
  const { port } = probe.address() as AddressInfo;
  await new Promise(resolve => probe.close(resolve));
  return port;
}

let issuer: URL;
let resource: URL;
let signer: TokenSigner;
const servers: Server[] = [];

beforeAll(async () => {
  const [authPort, mcpPort] = [await freePort(), await freePort()];
  issuer = new URL(`http://localhost:${authPort}/`);
  resource = new URL(`http://localhost:${mcpPort}/mcp`);

  const auth = await createAuthServer({
    issuer,
    resources: [resource],
    scopes: Object.values(SCOPES),
    defaultScopes: [SCOPES.read],
    currentUser: req => (req.query.login_as as string | undefined) ?? 'alice',
  });
  signer = auth.signer;
  servers.push(await listen(auth.app, authPort));

  const mcp = await createResourceServer({
    resource,
    issuer,
    verifier: jwtVerifier({ issuer, audience: resource, keys: new URL('/.well-known/jwks.json', issuer) }),
  });
  servers.push(await listen(mcp.app, mcpPort));
});

afterAll(() => servers.forEach(s => s.close()));

// ---- helpers for a hand-driven OAuth flow ----

const pkce = () => {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
};

async function register(): Promise<string> {
  const res = await fetch(new URL('/register', issuer), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: 'none', client_name: 'test' }),
  });
  expect(res.status).toBe(201);
  return (await res.json()).client_id;
}

async function authorize(clientId: string, opts: { scope?: string; resource?: string; user?: string }) {
  const { verifier, challenge } = pkce();
  const url = new URL('/authorize', issuer);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: 'xyz',
    ...(opts.scope && { scope: opts.scope }),
    ...(opts.resource && { resource: opts.resource }),
    ...(opts.user && { login_as: opts.user }),
  }).toString();
  const res = await fetch(url, { redirect: 'manual' });
  expect(res.status).toBe(302);
  const location = new URL(res.headers.get('location')!);
  return { location, verifier };
}

async function token(params: Record<string, string>) {
  const res = await fetch(new URL('/token', issuer), {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params),
  });
  return { status: res.status, body: await res.json() };
}

async function signIn(opts: { scope?: string; user?: string } = {}) {
  const clientId = await register();
  const { location, verifier } = await authorize(clientId, { ...opts, resource: resource.href });
  const code = location.searchParams.get('code')!;
  const { body } = await token({
    grant_type: 'authorization_code',
    client_id: clientId,
    code,
    code_verifier: verifier,
    redirect_uri: REDIRECT_URI,
    resource: resource.href,
  });
  return { clientId, code, verifier, tokens: body as OAuthTokens };
}

async function connect(accessToken: string) {
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(
    new StreamableHTTPClientTransport(resource, { requestInit: { headers: { authorization: `Bearer ${accessToken}` } } }),
  );
  return client;
}

const text = (result: unknown) => (result as { content: { text: string }[] }).content[0].text;

// ---- tests ----

describe('discovery', () => {
  it('answers 401 with a pointer to the protected resource metadata', async () => {
    const res = await fetch(resource, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toContain('resource_metadata="');

    const meta = await (await fetch(new URL('/.well-known/oauth-protected-resource/mcp', resource))).json();
    expect(meta.resource).toBe(resource.href);
    expect(meta.authorization_servers).toEqual([issuer.href]);
  });
});

describe('the SDK client, end to end', () => {
  it('discovers, registers, signs in with PKCE and calls a tool', async () => {
    let clientInfo: OAuthClientInformationMixed | undefined;
    let tokens: OAuthTokens | undefined;
    let codeVerifier = '';
    let code = '';

    const provider: OAuthClientProvider = {
      redirectUrl: REDIRECT_URI,
      clientMetadata: { redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: 'none', client_name: 'sdk-client' },
      clientInformation: () => clientInfo,
      saveClientInformation: info => void (clientInfo = info),
      tokens: () => tokens,
      saveTokens: t => void (tokens = t),
      saveCodeVerifier: v => void (codeVerifier = v),
      codeVerifier: () => codeVerifier,
      // A browser would open this URL. Here we follow it and read the code from the redirect.
      redirectToAuthorization: async url => {
        const res = await fetch(url, { redirect: 'manual' });
        code = new URL(res.headers.get('location')!).searchParams.get('code')!;
      },
    };

    const first = new StreamableHTTPClientTransport(resource, { authProvider: provider });
    await expect(new Client({ name: 'c', version: '1' }).connect(first)).rejects.toThrow(UnauthorizedError);
    await first.finishAuth(code);

    const client = new Client({ name: 'c', version: '1' });
    await client.connect(new StreamableHTTPClientTransport(resource, { authProvider: provider }));
    const who = JSON.parse(text(await client.callTool({ name: 'whoami', arguments: {} })));
    expect(who.user).toBe('alice');
    expect(who.scopes).toContain(SCOPES.read);
    await client.close();
  });
});

describe('scopes', () => {
  it('refuses a write with a read-only token', async () => {
    const { tokens } = await signIn({ scope: SCOPES.read, user: 'bob' });
    const client = await connect(tokens.access_token);
    const result = await client.callTool({ name: 'add_note', arguments: { text: 'hi' } });
    expect(result.isError).toBe(true);
    await client.close();
  });

  it('keeps each user to their own notes', async () => {
    const carol = await connect((await signIn({ scope: `${SCOPES.read} ${SCOPES.write}`, user: 'carol' })).tokens.access_token);
    const dave = await connect((await signIn({ scope: SCOPES.read, user: 'dave' })).tokens.access_token);
    await carol.callTool({ name: 'add_note', arguments: { text: 'carol only' } });
    expect(JSON.parse(text(await carol.callTool({ name: 'list_notes', arguments: {} })))).toEqual(['carol only']);
    expect(JSON.parse(text(await dave.callTool({ name: 'list_notes', arguments: {} })))).toEqual([]);
    await Promise.all([carol.close(), dave.close()]);
  });
});

describe('token audience (RFC 8707)', () => {
  it('refuses a validly signed token issued for another resource', async () => {
    const { token: other } = await signer.sign({
      sub: 'alice',
      clientId: 'x',
      scopes: [SCOPES.read],
      resource: new URL('https://other.example.com/mcp'),
    });
    const res = await fetch(resource, {
      method: 'POST',
      headers: { authorization: `Bearer ${other}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    expect(res.status).toBe(401);
  });

  it('refuses to authorize an unknown resource', async () => {
    const { location } = await authorize(await register(), { resource: 'https://other.example.com/mcp' });
    expect(location.searchParams.get('error')).toBe('invalid_target');
  });

  it('refuses to authorize without a resource', async () => {
    const { location } = await authorize(await register(), {});
    expect(location.searchParams.get('error')).toBe('invalid_target');
  });
});

describe('codes and refresh tokens', () => {
  it('accepts an authorization code once', async () => {
    const { clientId, code, verifier } = await signIn();
    const again = await token({
      grant_type: 'authorization_code',
      client_id: clientId,
      code,
      code_verifier: verifier,
      redirect_uri: REDIRECT_URI,
    });
    expect(again.status).toBe(400);
    expect(again.body.error).toBe('invalid_grant');
  });

  it('rotates refresh tokens: the old one stops working', async () => {
    const { clientId, tokens } = await signIn();
    const first = await token({ grant_type: 'refresh_token', client_id: clientId, refresh_token: tokens.refresh_token! });
    expect(first.status).toBe(200);
    const reuse = await token({ grant_type: 'refresh_token', client_id: clientId, refresh_token: tokens.refresh_token! });
    expect(reuse.body.error).toBe('invalid_grant');
  });

  it('does not move a refresh token to another resource', async () => {
    const { clientId, tokens } = await signIn();
    const moved = await token({
      grant_type: 'refresh_token',
      client_id: clientId,
      refresh_token: tokens.refresh_token!,
      resource: 'https://other.example.com/mcp',
    });
    expect(moved.body.error).toBe('invalid_target');
  });

  it('does not add scopes on refresh', async () => {
    const { clientId, tokens } = await signIn({ scope: SCOPES.read });
    const wider = await token({
      grant_type: 'refresh_token',
      client_id: clientId,
      refresh_token: tokens.refresh_token!,
      scope: `${SCOPES.read} ${SCOPES.write}`,
    });
    expect(wider.body.error).toBe('invalid_scope');
  });
});

import { createAuthServer } from './auth-server.js';
import { createResourceServer, SCOPES } from './resource-server.js';
import { jwtVerifier } from './tokens.js';
import { listen } from './listen.js';

const AUTH_PORT = Number(process.env.AUTH_PORT ?? 9000);
const MCP_PORT = Number(process.env.MCP_PORT ?? 3000);

const issuer = new URL(process.env.ISSUER ?? `http://localhost:${AUTH_PORT}/`);
const resource = new URL(process.env.RESOURCE ?? `http://localhost:${MCP_PORT}/mcp`);

const authServer = await createAuthServer({
  issuer,
  resources: [resource],
  scopes: Object.values(SCOPES),
  defaultScopes: [SCOPES.read],
  // Demo only: everyone who reaches /authorize is "demo-user". Put your real login here.
  currentUser: () => 'demo-user',
});
await listen(authServer.app, AUTH_PORT);
console.log(`Authorization server: ${issuer.href}`);

const resourceServer = await createResourceServer({
  resource,
  issuer,
  verifier: jwtVerifier({ issuer, audience: resource, keys: new URL('/.well-known/jwks.json', issuer) }),
});
await listen(resourceServer.app, MCP_PORT);
console.log(`MCP server:           ${resource.href}`);

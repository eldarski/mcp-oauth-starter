import express from 'express';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { getOAuthProtectedResourceMetadataUrl, mcpAuthMetadataRouter } from '@modelcontextprotocol/sdk/server/auth/router.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import type { OAuthTokenVerifier } from '@modelcontextprotocol/sdk/server/auth/provider.js';
import { OAuthMetadataSchema } from '@modelcontextprotocol/sdk/shared/auth.js';

export const SCOPES = { read: 'notes:read', write: 'notes:write' } as const;

export type ResourceServerOptions = {
  /** The MCP endpoint URL. It is the resource identifier and the token audience. */
  resource: URL;
  issuer: URL;
  verifier: OAuthTokenVerifier;
};

/** Notes per user. The user comes from the token `sub`, never from tool arguments. */
const notesByUser = new Map<string, string[]>();

function userOf(auth: AuthInfo | undefined): string {
  const sub = auth?.extra?.sub;
  if (typeof sub !== 'string') throw new Error('No user on the request');
  return sub;
}

function denied(scope: string) {
  return { isError: true, content: [{ type: 'text' as const, text: `This tool needs the ${scope} scope.` }] };
}

function buildMcpServer(): McpServer {
  const server = new McpServer({ name: 'notes', version: '0.1.0' });

  server.registerTool(
    'whoami',
    { description: 'Show the signed-in user, the client and the granted scopes.', inputSchema: {} },
    async (_args, { authInfo }) => ({
      content: [{ type: 'text', text: JSON.stringify({ user: userOf(authInfo), client: authInfo?.clientId, scopes: authInfo?.scopes }) }],
    }),
  );

  server.registerTool(
    'list_notes',
    { description: "List the signed-in user's notes.", inputSchema: {} },
    async (_args, { authInfo }) => ({
      content: [{ type: 'text', text: JSON.stringify(notesByUser.get(userOf(authInfo)) ?? []) }],
    }),
  );

  server.registerTool(
    'add_note',
    { description: 'Add a note for the signed-in user. Needs the notes:write scope.', inputSchema: { text: z.string().min(1).max(500) } },
    async ({ text }, { authInfo }) => {
      if (!authInfo?.scopes.includes(SCOPES.write)) return denied(SCOPES.write);
      const user = userOf(authInfo);
      notesByUser.set(user, [...(notesByUser.get(user) ?? []), text]);
      return { content: [{ type: 'text', text: 'Saved.' }] };
    },
  );

  return server;
}

export async function createResourceServer(options: ResourceServerOptions) {
  // Read the authorization server's metadata once, so clients can discover it from this server.
  const metadataUrl = new URL('/.well-known/oauth-authorization-server', options.issuer);
  const response = await fetch(metadataUrl);
  if (!response.ok) throw new Error(`Cannot read ${metadataUrl.href}: HTTP ${response.status}`);
  const oauthMetadata = OAuthMetadataSchema.parse(await response.json());

  const app = express();
  app.use(express.json());

  // RFC 9728: /.well-known/oauth-protected-resource/mcp names the authorization server.
  app.use(mcpAuthMetadataRouter({ oauthMetadata, resourceServerUrl: options.resource, scopesSupported: Object.values(SCOPES) }));

  const auth = requireBearerAuth({
    verifier: options.verifier,
    requiredScopes: [SCOPES.read],
    expectedResource: options.resource,
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(options.resource),
  });

  // Stateless Streamable HTTP: one server and transport per request.
  app.post(options.resource.pathname, auth, async (req, res) => {
    const server = buildMcpServer();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => {
      void transport.close();
      void server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });

  const methodNotAllowed = (_req: express.Request, res: express.Response) => {
    res.status(405).set('Allow', 'POST').json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed' }, id: null });
  };
  app.get(options.resource.pathname, methodNotAllowed);
  app.delete(options.resource.pathname, methodNotAllowed);

  return { app };
}

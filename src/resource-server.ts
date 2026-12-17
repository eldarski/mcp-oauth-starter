import express, { type RequestHandler } from 'express';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { getOAuthProtectedResourceMetadataUrl, mcpAuthMetadataRouter } from '@modelcontextprotocol/sdk/server/auth/router.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import type { OAuthTokenVerifier } from '@modelcontextprotocol/sdk/server/auth/provider.js';
import { OAuthMetadataSchema } from '@modelcontextprotocol/sdk/shared/auth.js';

export const SCOPES = { read: 'notes:read', write: 'notes:write' } as const;

/** Scopes a tool needs beyond `notes:read`, which every request needs. The one place this is decided. */
const TOOL_SCOPES: Record<string, string[]> = {
  add_note: [SCOPES.write],
};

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
      const user = userOf(authInfo);
      notesByUser.set(user, [...(notesByUser.get(user) ?? []), text]);
      return { content: [{ type: 'text', text: 'Saved.' }] };
    },
  );

  return server;
}

/**
 * Step-up authorization (MCP spec, 2025-11-25): a tool call that needs a scope the token lacks is
 * answered with HTTP 403 `insufficient_scope`, naming every scope the client should ask for. The client
 * then asks the user for the wider grant. A tool-level error could not do this: it never reaches OAuth.
 */
function requireToolScopes(resourceMetadataUrl: string): RequestHandler {
  return (req, res, next) => {
    const granted = req.auth?.scopes ?? [];
    const messages: unknown[] = Array.isArray(req.body) ? req.body : [req.body];
    const missing = new Set<string>();
    for (const message of messages) {
      const m = message as { method?: unknown; params?: { name?: unknown } } | null;
      if (m?.method !== 'tools/call' || typeof m.params?.name !== 'string') continue;
      for (const scope of TOOL_SCOPES[m.params.name] ?? []) if (!granted.includes(scope)) missing.add(scope);
    }
    if (missing.size === 0) return next();

    const scope = [...new Set([...granted, ...missing])].join(' ');
    const description = `This call needs the scope ${[...missing].join(' ')}`;
    res
      .status(403)
      .set('WWW-Authenticate', `Bearer error="insufficient_scope", scope="${scope}", resource_metadata="${resourceMetadataUrl}", error_description="${description}"`)
      .json({ error: 'insufficient_scope', error_description: description });
  };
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

  const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(options.resource);
  const auth = requireBearerAuth({
    verifier: options.verifier,
    requiredScopes: [SCOPES.read],
    expectedResource: options.resource,
    resourceMetadataUrl,
  });

  // Stateless Streamable HTTP: one server and transport per request.
  app.post(options.resource.pathname, auth, requireToolScopes(resourceMetadataUrl), async (req, res) => {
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

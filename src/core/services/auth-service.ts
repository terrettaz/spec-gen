/**
 * Auth Service
 *
 * Provides OAuth 2.0 PKCE browser-based login and bearer token support
 * for Anthropic API authentication. Supports multiple auth methods with
 * a priority chain: API key > env bearer token > stored OAuth token > Claude Code token.
 */

import { randomBytes, createHash } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { readFile, writeFile, unlink, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { exec, execSync } from 'node:child_process';
import logger from '../../utils/logger.js';

// ============================================================================
// CONSTANTS
// ============================================================================

/** OAuth 2.0 endpoints — matches Claude Code's actual implementation */
const OAUTH_AUTHORIZE_URL = 'https://claude.ai/oauth/authorize';
const OAUTH_TOKEN_URL = 'https://platform.claude.com/v1/oauth/token';
const OAUTH_CLIENT_ID = '9d1c250a-e61b-44d9-88ed-5944d1962f5e';
const OAUTH_SCOPES = ['user:profile', 'user:inference', 'user:sessions:claude_code', 'user:mcp_servers'];

/**
 * Beta header required for OAuth bearer token authentication with the Anthropic API.
 * Without this header, the API rejects OAuth tokens with "not supported".
 */
export const OAUTH_BETA_HEADER = 'oauth-2025-04-20';

/** Token storage path */
const AUTH_DIR = join(homedir(), '.spec-gen');
const AUTH_FILE = join(AUTH_DIR, 'auth.json');

// ============================================================================
// TYPES
// ============================================================================

export type AuthMethod = 'api-key' | 'bearer-token' | 'oauth' | 'none';

export interface AuthResult {
  method: AuthMethod;
  apiKey?: string;
  bearerToken?: string;
}

export interface AuthStatus {
  method: AuthMethod;
  authenticated: boolean;
  expiresAt?: string;
  source?: string;
}

interface StoredTokens {
  access_token: string;
  refresh_token?: string;
  expires_at?: string;
  token_type: string;
}

// ============================================================================
// TOKEN STORAGE
// ============================================================================

/**
 * Read stored OAuth tokens from disk
 */
export async function readStoredTokens(): Promise<StoredTokens | null> {
  try {
    const content = await readFile(AUTH_FILE, 'utf-8');
    return JSON.parse(content) as StoredTokens;
  } catch {
    return null;
  }
}

/**
 * Write OAuth tokens to disk with restrictive permissions
 */
export async function writeStoredTokens(tokens: StoredTokens): Promise<void> {
  await mkdir(AUTH_DIR, { recursive: true });
  await writeFile(AUTH_FILE, JSON.stringify(tokens, null, 2), {
    mode: 0o600,
  });
}

/**
 * Delete stored OAuth tokens
 */
export async function deleteStoredTokens(): Promise<void> {
  try {
    await unlink(AUTH_FILE);
  } catch {
    // File may not exist — that's fine
  }
}

// ============================================================================
// AUTH RESOLUTION
// ============================================================================

/**
 * Resolve authentication following the priority chain:
 * 1. ANTHROPIC_API_KEY env var → x-api-key header
 * 2. ANTHROPIC_AUTH_TOKEN env var → Bearer token
 * 3. Stored OAuth token (~/.spec-gen/auth.json) → Bearer token
 *    (with automatic refresh if expired)
 * 4. Claude Code's stored OAuth token (macOS Keychain) → Bearer token
 * 5. None found → method: 'none'
 */
export async function resolveAuth(): Promise<AuthResult> {
  // 1. Check for API key
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (apiKey) {
    return { method: 'api-key', apiKey };
  }

  // 2. Check for bearer token env var
  const bearerToken = process.env.ANTHROPIC_AUTH_TOKEN;
  if (bearerToken) {
    return { method: 'bearer-token', bearerToken };
  }

  // 3. Check for stored OAuth credentials
  const stored = await readStoredTokens();
  if (stored?.access_token) {
    let currentToken = stored.access_token;

    // Check if token is expired and refresh if needed
    if (stored.expires_at) {
      const expiresAt = new Date(stored.expires_at);
      const now = new Date();
      // Refresh if expired or within 5 minutes of expiry
      if (expiresAt.getTime() - now.getTime() < 5 * 60 * 1000) {
        if (stored.refresh_token) {
          try {
            const refreshed = await refreshAccessToken(stored.refresh_token);
            currentToken = refreshed.access_token;
          } catch (err) {
            logger.debug(`Token refresh failed: ${(err as Error).message}`);
          }
        }
      }
    }

    return { method: 'oauth', bearerToken: currentToken };
  }

  // 4. Try reading Claude Code's stored credentials from macOS Keychain
  const claudeCodeToken = readClaudeCodeCredentials();
  if (claudeCodeToken) {
    return { method: 'oauth', bearerToken: claudeCodeToken };
  }

  // 5. No auth found
  return { method: 'none' };
}

// ============================================================================
// CLAUDE CODE CREDENTIAL READING
// ============================================================================

/**
 * Read Claude Code's stored OAuth token from the macOS Keychain.
 * Returns the access token if found, null otherwise.
 */
function readClaudeCodeCredentials(): string | null {
  if (process.platform !== 'darwin') {
    return null;
  }

  try {
    const raw = execSync(
      'security find-generic-password -s "Claude Code-credentials" -w 2>/dev/null',
      { encoding: 'utf-8', timeout: 5000 }
    ).trim();

    const data = JSON.parse(raw) as {
      claudeAiOauth?: {
        accessToken?: string;
        expiresAt?: number;
      };
    };

    const token = data.claudeAiOauth?.accessToken;
    if (!token) return null;

    // Check if expired
    const expiresAt = data.claudeAiOauth?.expiresAt;
    if (expiresAt && expiresAt < Date.now()) {
      logger.debug('Claude Code OAuth token is expired');
      return null;
    }

    logger.debug('Using Claude Code OAuth token from macOS Keychain');
    return token;
  } catch {
    return null;
  }
}

// ============================================================================
// OAUTH 2.0 PKCE FLOW
// ============================================================================

/**
 * Generate PKCE code verifier and challenge
 */
function generatePKCE(): { codeVerifier: string; codeChallenge: string } {
  const codeVerifier = randomBytes(32)
    .toString('base64url')
    .slice(0, 128);
  const codeChallenge = createHash('sha256')
    .update(codeVerifier)
    .digest('base64url');
  return { codeVerifier, codeChallenge };
}

/**
 * Open a URL in the default browser
 */
function openBrowser(url: string): void {
  const command = process.platform === 'darwin'
    ? `open "${url}"`
    : process.platform === 'win32'
      ? `start "" "${url}"`
      : `xdg-open "${url}"`;

  exec(command, (err) => {
    if (err) {
      logger.debug(`Failed to open browser: ${err.message}`);
    }
  });
}

/**
 * Start OAuth 2.0 PKCE login flow.
 *
 * 1. Generate PKCE code_verifier + code_challenge
 * 2. Start local HTTP callback server on random port
 * 3. Open browser to authorization URL
 * 4. Receive callback with auth code
 * 5. Exchange code for tokens
 * 6. Store tokens to disk
 */
export async function startOAuthLogin(): Promise<StoredTokens> {
  const { codeVerifier, codeChallenge } = generatePKCE();
  const state = randomBytes(16).toString('hex');

  return new Promise<StoredTokens>((resolve, reject) => {
    let server: Server;
    const timeout = setTimeout(() => {
      server?.close();
      reject(new Error('OAuth login timed out after 5 minutes'));
    }, 5 * 60 * 1000);

    server = createServer(async (req, res) => {
      try {
        const url = new URL(req.url ?? '/', `http://localhost`);

        if (url.pathname !== '/callback') {
          res.writeHead(404);
          res.end('Not found');
          return;
        }

        const code = url.searchParams.get('code');
        const returnedState = url.searchParams.get('state');
        const error = url.searchParams.get('error');

        if (error) {
          res.writeHead(200, { 'Content-Type': 'text/html' });
          res.end('<html><body><h2>Authentication failed</h2><p>You can close this tab.</p></body></html>');
          clearTimeout(timeout);
          server.close();
          reject(new Error(`OAuth error: ${error}`));
          return;
        }

        if (!code || returnedState !== state) {
          res.writeHead(400, { 'Content-Type': 'text/html' });
          res.end('<html><body><h2>Invalid callback</h2><p>Missing code or state mismatch.</p></body></html>');
          return;
        }

        // Exchange code for tokens (matches Claude Code's exact request format)
        const tokenResponse = await fetch(OAUTH_TOKEN_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            grant_type: 'authorization_code',
            code,
            redirect_uri: `http://localhost:${(server.address() as { port: number }).port}/callback`,
            client_id: OAUTH_CLIENT_ID,
            code_verifier: codeVerifier,
            state: returnedState,
          }),
        });

        if (!tokenResponse.ok) {
          const errorText = await tokenResponse.text();
          res.writeHead(200, { 'Content-Type': 'text/html' });
          res.end('<html><body><h2>Token exchange failed</h2><p>You can close this tab.</p></body></html>');
          clearTimeout(timeout);
          server.close();
          reject(new Error(`Token exchange failed: ${errorText}`));
          return;
        }

        const tokenData = await tokenResponse.json() as {
          access_token: string;
          refresh_token?: string;
          expires_in?: number;
          token_type: string;
        };

        const tokens: StoredTokens = {
          access_token: tokenData.access_token,
          refresh_token: tokenData.refresh_token,
          token_type: tokenData.token_type ?? 'Bearer',
          expires_at: tokenData.expires_in
            ? new Date(Date.now() + tokenData.expires_in * 1000).toISOString()
            : undefined,
        };

        // Store tokens
        await writeStoredTokens(tokens);

        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(
          '<html><body>' +
          '<h2>Authentication successful!</h2>' +
          '<p>You can close this tab and return to the terminal.</p>' +
          '</body></html>'
        );

        clearTimeout(timeout);
        server.close();
        resolve(tokens);
      } catch (err) {
        clearTimeout(timeout);
        server.close();
        reject(err);
      }
    });

    server.listen(0, '127.0.0.1', () => {
      const address = server.address() as { port: number };
      const redirectUri = `http://localhost:${address.port}/callback`;

      const authorizeUrl = new URL(OAUTH_AUTHORIZE_URL);
      authorizeUrl.searchParams.append('code', 'true');
      authorizeUrl.searchParams.append('client_id', OAUTH_CLIENT_ID);
      authorizeUrl.searchParams.append('response_type', 'code');
      authorizeUrl.searchParams.append('redirect_uri', redirectUri);
      authorizeUrl.searchParams.append('scope', OAUTH_SCOPES.join(' '));
      authorizeUrl.searchParams.append('code_challenge', codeChallenge);
      authorizeUrl.searchParams.append('code_challenge_method', 'S256');
      authorizeUrl.searchParams.append('state', state);

      logger.info('Auth', 'Opening browser for authentication...');
      logger.discovery(`If the browser doesn't open, visit: ${authorizeUrl.toString()}`);

      openBrowser(authorizeUrl.toString());
    });

    server.on('error', (err) => {
      clearTimeout(timeout);
      reject(new Error(`Failed to start callback server: ${err.message}`));
    });
  });
}

// ============================================================================
// TOKEN REFRESH
// ============================================================================

/**
 * Refresh an expired access token using the refresh token
 */
export async function refreshAccessToken(refreshToken: string): Promise<StoredTokens> {
  const response = await fetch(OAUTH_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: OAUTH_CLIENT_ID,
      scope: OAUTH_SCOPES.join(' '),
    }),
  });

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(`Token refresh failed: ${errorText}`);
  }

  const tokenData = await response.json() as {
    access_token: string;
    refresh_token?: string;
    expires_in?: number;
    token_type: string;
  };

  const tokens: StoredTokens = {
    access_token: tokenData.access_token,
    refresh_token: tokenData.refresh_token ?? refreshToken,
    token_type: tokenData.token_type ?? 'Bearer',
    expires_at: tokenData.expires_in
      ? new Date(Date.now() + tokenData.expires_in * 1000).toISOString()
      : undefined,
  };

  await writeStoredTokens(tokens);
  return tokens;
}

// ============================================================================
// STATUS
// ============================================================================

/**
 * Get current authentication status
 */
export async function getAuthStatus(): Promise<AuthStatus> {
  // Check API key
  if (process.env.ANTHROPIC_API_KEY) {
    return {
      method: 'api-key',
      authenticated: true,
      source: 'ANTHROPIC_API_KEY environment variable',
    };
  }

  // Check bearer token env var
  if (process.env.ANTHROPIC_AUTH_TOKEN) {
    return {
      method: 'bearer-token',
      authenticated: true,
      source: 'ANTHROPIC_AUTH_TOKEN environment variable',
    };
  }

  // Check stored tokens
  const stored = await readStoredTokens();
  if (stored?.access_token) {
    return {
      method: 'oauth',
      authenticated: true,
      expiresAt: stored.expires_at,
      source: AUTH_FILE,
    };
  }

  // Check Claude Code Keychain
  const claudeCodeToken = readClaudeCodeCredentials();
  if (claudeCodeToken) {
    return {
      method: 'oauth',
      authenticated: true,
      source: 'Claude Code (macOS Keychain)',
    };
  }

  return {
    method: 'none',
    authenticated: false,
  };
}

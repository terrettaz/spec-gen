/**
 * spec-gen auth command
 *
 * Manage authentication for Anthropic API access.
 * Supports OAuth 2.0 PKCE browser-based login, status check, and logout.
 */

import { Command } from 'commander';
import { logger } from '../../utils/logger.js';
import {
  startOAuthLogin,
  deleteStoredTokens,
  getAuthStatus,
} from '../../core/services/auth-service.js';

// ============================================================================
// SUBCOMMANDS
// ============================================================================

const loginCommand = new Command('login')
  .description('Authenticate with Anthropic via browser-based OAuth')
  .action(async () => {
    try {
      logger.section('Anthropic Authentication');
      logger.discovery('Starting OAuth login flow...');
      logger.discovery('A browser window will open for you to sign in.');
      logger.blank();

      await startOAuthLogin();

      logger.blank();
      logger.success('Authentication successful! Token stored.');
      logger.discovery('You can now use spec-gen commands without ANTHROPIC_API_KEY.');
    } catch (error) {
      logger.error(`Authentication failed: ${(error as Error).message}`);
      process.exitCode = 1;
    }
  });

const logoutCommand = new Command('logout')
  .description('Remove stored authentication tokens')
  .action(async () => {
    try {
      await deleteStoredTokens();
      logger.success('Stored tokens removed.');
    } catch (error) {
      logger.error(`Logout failed: ${(error as Error).message}`);
      process.exitCode = 1;
    }
  });

const statusCommand = new Command('status')
  .description('Show current authentication status')
  .action(async () => {
    try {
      const status = await getAuthStatus();

      if (!status.authenticated) {
        logger.info('Status', 'Not authenticated');
        logger.blank();
        logger.discovery('To authenticate, use one of:');
        logger.discovery('  1. Set ANTHROPIC_API_KEY environment variable');
        logger.discovery('  2. Set ANTHROPIC_AUTH_TOKEN environment variable');
        logger.discovery('  3. Run: spec-gen auth login');
        return;
      }

      logger.info('Status', 'Authenticated');
      logger.info('Method', status.method);

      if (status.source) {
        logger.info('Source', status.source);
      }

      if (status.expiresAt) {
        const expiresAt = new Date(status.expiresAt);
        const now = new Date();
        const diffMs = expiresAt.getTime() - now.getTime();

        if (diffMs <= 0) {
          logger.warning('Token expired — will attempt refresh on next use');
        } else {
          const hours = Math.floor(diffMs / (1000 * 60 * 60));
          const minutes = Math.floor((diffMs % (1000 * 60 * 60)) / (1000 * 60));
          logger.info('Expires in', `${hours}h ${minutes}m`);
        }
      }
    } catch (error) {
      logger.error(`Status check failed: ${(error as Error).message}`);
      process.exitCode = 1;
    }
  });

// ============================================================================
// MAIN COMMAND
// ============================================================================

export const authCommand = new Command('auth')
  .description('Manage Anthropic API authentication')
  .addCommand(loginCommand)
  .addCommand(logoutCommand)
  .addCommand(statusCommand)
  .addHelpText(
    'after',
    `
Examples:
  $ spec-gen auth login     Authenticate via browser (OAuth 2.0 PKCE)
  $ spec-gen auth logout    Remove stored tokens
  $ spec-gen auth status    Show current auth method and token expiry

Authentication priority (for Anthropic provider):
  1. ANTHROPIC_API_KEY env var       → x-api-key header
  2. ANTHROPIC_AUTH_TOKEN env var    → Authorization: Bearer header
  3. Stored OAuth token (~/.spec-gen/auth.json) → Authorization: Bearer header
  4. None found                      → error with instructions
`
  );

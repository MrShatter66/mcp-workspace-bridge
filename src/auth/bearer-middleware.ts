import { NextFunction, Request, Response } from 'express';
import { ConfigManager } from '../config/config-manager.js';
import { AuthContext } from '../types.js';
import { AuthStore } from './auth-store.js';
import { resolvePublicBaseUrl } from './oauth-router.js';
import { authContextStorage } from './request-context.js';

export interface AuthenticatedRequest extends Request {
  authContext?: AuthContext;
}

export function createBearerAuthMiddleware(deps: {
  configManager: ConfigManager;
  authStore: AuthStore;
}) {
  const { configManager, authStore } = deps;

  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    const config = configManager.getConfig();
    const baseUrl = resolvePublicBaseUrl(req, config);
    const resourceMetadataUrl = `${baseUrl}/.well-known/oauth-protected-resource`;

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.setHeader(
        'WWW-Authenticate',
        `Bearer realm="mcp-workspace-bridge", resource_metadata="${resourceMetadataUrl}"`,
      );
      res.status(401).json({
        error: 'unauthorized',
        error_description: 'Missing Bearer token. Complete OAuth authorization or supply a Personal Access Token.',
      });
      return;
    }

    const token = authHeader.slice(7).trim();
    const authContext = authStore.verifyBearerToken(token);
    if (!authContext) {
      res.setHeader(
        'WWW-Authenticate',
        `Bearer realm="mcp-workspace-bridge", error="invalid_token", resource_metadata="${resourceMetadataUrl}"`,
      );
      res.status(401).json({
        error: 'invalid_token',
        error_description: 'Access token is invalid or expired.',
      });
      return;
    }

    req.authContext = authContext;
    authContextStorage.run(authContext, () => {
      next();
    });
  };
}

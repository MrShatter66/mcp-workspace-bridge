import { AsyncLocalStorage } from 'node:async_hooks';
import { AuthContext } from '../types.js';

export const authContextStorage = new AsyncLocalStorage<AuthContext>();

export function getRequiredAuthContext(fallback?: AuthContext): AuthContext {
  const ctx = authContextStorage.getStore() ?? fallback;
  if (!ctx) {
    throw new Error('Missing authentication context for MCP request.');
  }
  return ctx;
}

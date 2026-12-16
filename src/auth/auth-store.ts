import fs from 'node:fs';
import path from 'node:path';
import { ensureSecureDir, writeFileAtomicSecure } from '../config/paths.js';
import {
  generatePasscode,
  generateRandomToken,
  hashSecretScrypt,
  sha256Hex,
  verifySecretScrypt,
} from '../security/crypto-utils.js';
import { AuthContext, TokenModeGrant } from '../types.js';

export type TokenEndpointAuthMethod = 'none' | 'client_secret_post' | 'client_secret_basic';

export interface StoredOAuthClient {
  clientId: string;
  clientName: string;
  clientSecretHash?: string;
  redirectUris: string[];
  tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  isDynamic: boolean;
  createdAt: string;
}

export interface StoredAuthCode {
  codeHash: string;
  clientId: string;
  redirectUri: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
  maxMode: TokenModeGrant;
  scopes: string[];
  resource?: string;
  expiresAt: string;
  used: boolean;
}

export interface StoredAccessToken {
  tokenId: string;
  tokenHash: string;
  clientId: string;
  maxMode: TokenModeGrant;
  scopes: string[];
  resource?: string;
  createdAt: string;
  expiresAt: string;
}

export interface StoredRefreshToken {
  tokenId: string;
  refreshHash: string;
  clientId: string;
  maxMode: TokenModeGrant;
  scopes: string[];
  resource?: string;
  createdAt: string;
  expiresAt: string;
}

export interface StoredPat {
  id: string;
  name: string;
  tokenPrefix: string;
  tokenHash: string;
  maxMode: TokenModeGrant;
  createdAt: string;
  lastUsedAt?: string;
}

interface AuthStoreFile {
  version: 1;
  hmacSecret: string;
  adminPasscodeHash: string;
  clients: StoredOAuthClient[];
  authCodes: StoredAuthCode[];
  accessTokens: StoredAccessToken[];
  refreshTokens: StoredRefreshToken[];
  pats: StoredPat[];
}

export interface BootstrapCredentials {
  adminPasscode: string;
  staticClientId: string;
  staticClientSecret: string;
  initialPat: string;
  credentialsFilePath: string;
}

export const DEFAULT_STATIC_CLIENT_ID = 'mcp-local-client';

export const DEFAULT_REDIRECT_URIS: string[] = [
  'https://chatgpt.com/connector_platform_oauth_redirect',
  'https://platform.openai.com/apps-manage/oauth',
  'https://vertexaisearch.cloud.google.com/oauth-redirect',
  'http://127.0.0.1/oauth/callback',
  'http://localhost/oauth/callback',
];

export function isAllowedRedirectUri(uri: string): boolean {
  try {
    const parsed = new URL(uri);
    if (parsed.protocol === 'https:') {
      return Boolean(parsed.hostname);
    }
    if (
      parsed.protocol === 'http:' &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export class AuthStore {
  readonly dataDir: string;
  readonly storePath: string;
  readonly credentialsFilePath: string;
  private state: AuthStoreFile;
  private lastMtimeMs = 0;
  readonly bootstrapCredentials?: BootstrapCredentials;

  constructor(dataDir: string) {
    this.dataDir = path.resolve(dataDir);
    this.storePath = path.join(this.dataDir, 'auth-store.json');
    this.credentialsFilePath = path.join(this.dataDir, 'bootstrap-credentials.txt');
    ensureSecureDir(this.dataDir);

    if (fs.existsSync(this.storePath)) {
      this.state = this.loadFromDisk();
    } else {
      const adminPasscode = generatePasscode(24);
      const staticClientSecret = generateRandomToken('mcp_cs', 24);
      const initialPat = generateRandomToken('pat', 28);
      const hmacSecret = generateRandomToken('hmac', 32);

      this.state = {
        version: 1,
        hmacSecret,
        adminPasscodeHash: hashSecretScrypt(adminPasscode),
        clients: [
          {
            clientId: DEFAULT_STATIC_CLIENT_ID,
            clientName: 'ChatGPT / Gemini Built-in OAuth Client',
            clientSecretHash: hashSecretScrypt(staticClientSecret),
            redirectUris: [...DEFAULT_REDIRECT_URIS],
            tokenEndpointAuthMethod: 'client_secret_post',
            isDynamic: false,
            createdAt: new Date().toISOString(),
          },
        ],
        authCodes: [],
        accessTokens: [],
        refreshTokens: [],
        pats: [
          {
            id: generateRandomToken('patid', 6),
            name: 'default-bootstrap-token',
            tokenPrefix: initialPat.slice(0, 12),
            tokenHash: sha256Hex(initialPat),
            maxMode: 'follow_server',
            createdAt: new Date().toISOString(),
          },
        ],
      };

      this.saveToDisk();

      const summary = [
        '=== MCP Workspace Bridge - Initial Bootstrap Credentials ===',
        `Created At: ${new Date().toISOString()}`,
        '',
        `Admin Passcode (for /admin & /oauth/authorize): ${adminPasscode}`,
        `OAuth Static Client ID: ${DEFAULT_STATIC_CLIENT_ID}`,
        `OAuth Static Client Secret: ${staticClientSecret}`,
        `Initial Personal Access Token (Bearer): ${initialPat}`,
        '',
        'Keep this file private! You can delete it after saving these secrets in a password manager.',
        '',
      ].join('\n');
      writeFileAtomicSecure(this.credentialsFilePath, summary);

      this.bootstrapCredentials = {
        adminPasscode,
        staticClientId: DEFAULT_STATIC_CLIENT_ID,
        staticClientSecret,
        initialPat,
        credentialsFilePath: this.credentialsFilePath,
      };
    }
  }

  private loadFromDisk(): AuthStoreFile {
    const stat = fs.statSync(this.storePath);
    const rawText = fs.readFileSync(this.storePath, 'utf8').replace(/^\uFEFF/, '');
    const parsed = JSON.parse(rawText) as AuthStoreFile;
    this.lastMtimeMs = stat.mtimeMs;
    return {
      version: 1,
      hmacSecret: parsed.hmacSecret || generateRandomToken('hmac', 32),
      adminPasscodeHash: parsed.adminPasscodeHash,
      clients: Array.isArray(parsed.clients) ? parsed.clients : [],
      authCodes: Array.isArray(parsed.authCodes) ? parsed.authCodes : [],
      accessTokens: Array.isArray(parsed.accessTokens) ? parsed.accessTokens : [],
      refreshTokens: Array.isArray(parsed.refreshTokens) ? parsed.refreshTokens : [],
      pats: Array.isArray(parsed.pats) ? parsed.pats : [],
    };
  }

  private reloadIfChangedOnDisk(): void {
    try {
      const stat = fs.statSync(this.storePath);
      if (stat.mtimeMs > this.lastMtimeMs) {
        this.state = this.loadFromDisk();
      }
    } catch {
      // Keep current state
    }
  }

  private saveToDisk(): void {
    this.pruneExpired();
    writeFileAtomicSecure(this.storePath, JSON.stringify(this.state, null, 2) + '\n');
    try {
      this.lastMtimeMs = fs.statSync(this.storePath).mtimeMs;
    } catch {
      // Ignore
    }
  }

  private pruneExpired(): void {
    const now = Date.now();
    this.state.authCodes = this.state.authCodes.filter(
      (c) => !c.used && Date.parse(c.expiresAt) > now,
    );
    this.state.accessTokens = this.state.accessTokens.filter(
      (t) => Date.parse(t.expiresAt) > now,
    );
    this.state.refreshTokens = this.state.refreshTokens.filter(
      (t) => Date.parse(t.expiresAt) > now,
    );
  }

  getHmacSecret(): string {
    this.reloadIfChangedOnDisk();
    return this.state.hmacSecret;
  }

  verifyAdminPasscode(passcode: string): boolean {
    this.reloadIfChangedOnDisk();
    if (!passcode) return false;
    return verifySecretScrypt(passcode, this.state.adminPasscodeHash);
  }

  resetAdminPasscode(customPasscode?: string): string {
    this.reloadIfChangedOnDisk();
    const next = customPasscode && customPasscode.length >= 8 ? customPasscode : generatePasscode(24);
    this.state.adminPasscodeHash = hashSecretScrypt(next);
    this.saveToDisk();
    return next;
  }

  listClients(): Omit<StoredOAuthClient, 'clientSecretHash'>[] {
    this.reloadIfChangedOnDisk();
    return this.state.clients.map(({ clientSecretHash: _secret, ...rest }) => ({
      ...rest,
      redirectUris: [...rest.redirectUris],
    }));
  }

  getClient(clientId: string): StoredOAuthClient | undefined {
    this.reloadIfChangedOnDisk();
    return this.state.clients.find((c) => c.clientId === clientId);
  }

  addRedirectUri(clientId: string, redirectUri: string): StoredOAuthClient {
    this.reloadIfChangedOnDisk();
    if (!isAllowedRedirectUri(redirectUri)) {
      throw new Error(`Invalid redirect URI (must be https:// or localhost http://): ${redirectUri}`);
    }
    const client = this.state.clients.find((c) => c.clientId === clientId);
    if (!client) {
      throw new Error(`OAuth client not found: ${clientId}`);
    }
    if (!client.redirectUris.includes(redirectUri)) {
      client.redirectUris.push(redirectUri);
      this.saveToDisk();
    }
    return { ...client, redirectUris: [...client.redirectUris] };
  }

  removeRedirectUri(clientId: string, redirectUri: string): StoredOAuthClient {
    this.reloadIfChangedOnDisk();
    const client = this.state.clients.find((c) => c.clientId === clientId);
    if (!client) {
      throw new Error(`OAuth client not found: ${clientId}`);
    }
    client.redirectUris = client.redirectUris.filter((u) => u !== redirectUri);
    this.saveToDisk();
    return { ...client, redirectUris: [...client.redirectUris] };
  }

  rotateClientSecret(clientId = DEFAULT_STATIC_CLIENT_ID): string {
    this.reloadIfChangedOnDisk();
    const client = this.state.clients.find((c) => c.clientId === clientId);
    if (!client) {
      throw new Error(`OAuth client not found: ${clientId}`);
    }
    const newSecret = generateRandomToken('mcp_cs', 24);
    client.clientSecretHash = hashSecretScrypt(newSecret);
    if (client.tokenEndpointAuthMethod === 'none') {
      client.tokenEndpointAuthMethod = 'client_secret_post';
    }
    this.saveToDisk();
    return newSecret;
  }

  registerDynamicClient(input: {
    clientName?: string;
    redirectUris: string[];
    tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
  }): { client: StoredOAuthClient; clientSecret?: string } {
    this.reloadIfChangedOnDisk();

    if (!Array.isArray(input.redirectUris) || input.redirectUris.length === 0) {
      throw new Error('redirect_uris must be a non-empty array.');
    }
    const uniqueUris = Array.from(new Set(input.redirectUris.map((u) => u.trim())));
    for (const uri of uniqueUris) {
      if (!isAllowedRedirectUri(uri)) {
        throw new Error(`Invalid redirect_uri: ${uri}`);
      }
    }

    const authMethod: TokenEndpointAuthMethod =
      input.tokenEndpointAuthMethod === 'client_secret_post' ||
      input.tokenEndpointAuthMethod === 'client_secret_basic'
        ? input.tokenEndpointAuthMethod
        : 'none';

    const clientId = generateRandomToken('dcr', 16);
    const clientSecret = authMethod === 'none' ? undefined : generateRandomToken('mcp_cs', 24);

    const client: StoredOAuthClient = {
      clientId,
      clientName: (input.clientName || 'Dynamic MCP Client').slice(0, 120),
      clientSecretHash: clientSecret ? hashSecretScrypt(clientSecret) : undefined,
      redirectUris: uniqueUris,
      tokenEndpointAuthMethod: authMethod,
      isDynamic: true,
      createdAt: new Date().toISOString(),
    };

    // Keep dynamic client store bounded (evict oldest dynamic clients if > 200)
    const dynamicClients = this.state.clients.filter((c) => c.isDynamic);
    if (dynamicClients.length >= 200) {
      const oldest = dynamicClients[0];
      this.state.clients = this.state.clients.filter((c) => c.clientId !== oldest.clientId);
    }

    this.state.clients.push(client);
    this.saveToDisk();
    return { client, clientSecret };
  }

  verifyClientSecret(client: StoredOAuthClient, secret?: string): boolean {
    if (!client.clientSecretHash) {
      return true;
    }
    if (!secret) {
      return false;
    }
    return verifySecretScrypt(secret, client.clientSecretHash);
  }

  createAuthCode(params: {
    clientId: string;
    redirectUri: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
    maxMode: TokenModeGrant;
    scopes: string[];
    resource?: string;
    ttlSeconds?: number;
  }): string {
    this.reloadIfChangedOnDisk();
    const code = generateRandomToken('mcp_code', 24);
    const ttlMs = (params.ttlSeconds ?? 600) * 1000;
    this.state.authCodes.push({
      codeHash: sha256Hex(code),
      clientId: params.clientId,
      redirectUri: params.redirectUri,
      codeChallenge: params.codeChallenge,
      codeChallengeMethod: params.codeChallengeMethod,
      maxMode: params.maxMode,
      scopes: params.scopes,
      resource: params.resource,
      expiresAt: new Date(Date.now() + ttlMs).toISOString(),
      used: false,
    });
    this.saveToDisk();
    return code;
  }

  consumeAuthCode(code: string): StoredAuthCode | undefined {
    this.reloadIfChangedOnDisk();
    const hash = sha256Hex(code);
    const record = this.state.authCodes.find((c) => c.codeHash === hash);
    if (!record || record.used || Date.parse(record.expiresAt) <= Date.now()) {
      return undefined;
    }
    record.used = true;
    this.saveToDisk();
    return { ...record };
  }

  issueTokenPair(params: {
    clientId: string;
    maxMode: TokenModeGrant;
    scopes: string[];
    resource?: string;
    accessTtlSeconds?: number;
    refreshTtlSeconds?: number;
  }): { accessToken: string; refreshToken: string; expiresIn: number; tokenId: string } {
    this.reloadIfChangedOnDisk();
    const accessTtl = params.accessTtlSeconds ?? 7200;
    const refreshTtl = params.refreshTtlSeconds ?? 30 * 24 * 3600;
    const tokenId = generateRandomToken('tok', 8);
    const accessToken = generateRandomToken('mcp_at', 32);
    const refreshToken = generateRandomToken('mcp_rt', 32);
    const now = Date.now();

    this.state.accessTokens.push({
      tokenId,
      tokenHash: sha256Hex(accessToken),
      clientId: params.clientId,
      maxMode: params.maxMode,
      scopes: params.scopes,
      resource: params.resource,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + accessTtl * 1000).toISOString(),
    });

    this.state.refreshTokens.push({
      tokenId,
      refreshHash: sha256Hex(refreshToken),
      clientId: params.clientId,
      maxMode: params.maxMode,
      scopes: params.scopes,
      resource: params.resource,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + refreshTtl * 1000).toISOString(),
    });

    this.saveToDisk();
    return { accessToken, refreshToken, expiresIn: accessTtl, tokenId };
  }

  rotateRefreshToken(
    refreshToken: string,
    clientId?: string,
  ): { accessToken: string; refreshToken: string; expiresIn: number; scopes: string[]; tokenId: string } | undefined {
    this.reloadIfChangedOnDisk();
    const hash = sha256Hex(refreshToken);
    const idx = this.state.refreshTokens.findIndex((t) => t.refreshHash === hash);
    if (idx === -1) return undefined;
    const existing = this.state.refreshTokens[idx];
    if (Date.parse(existing.expiresAt) <= Date.now()) {
      this.state.refreshTokens.splice(idx, 1);
      this.saveToDisk();
      return undefined;
    }
    if (clientId && existing.clientId !== clientId) {
      return undefined;
    }

    // Revoke old refresh token (rotation)
    this.state.refreshTokens.splice(idx, 1);
    this.saveToDisk();

    const pair = this.issueTokenPair({
      clientId: existing.clientId,
      maxMode: existing.maxMode,
      scopes: existing.scopes,
      resource: existing.resource,
    });
    return { ...pair, scopes: existing.scopes };
  }

  revokeToken(token: string): void {
    this.reloadIfChangedOnDisk();
    const hash = sha256Hex(token);
    const beforeA = this.state.accessTokens.length;
    const beforeR = this.state.refreshTokens.length;
    this.state.accessTokens = this.state.accessTokens.filter((t) => t.tokenHash !== hash);
    this.state.refreshTokens = this.state.refreshTokens.filter((t) => t.refreshHash !== hash);
    if (this.state.accessTokens.length !== beforeA || this.state.refreshTokens.length !== beforeR) {
      this.saveToDisk();
    }
  }

  revokeOAuthSessionById(tokenId: string): boolean {
    this.reloadIfChangedOnDisk();
    const beforeA = this.state.accessTokens.length;
    const beforeR = this.state.refreshTokens.length;
    this.state.accessTokens = this.state.accessTokens.filter((t) => t.tokenId !== tokenId);
    this.state.refreshTokens = this.state.refreshTokens.filter((t) => t.tokenId !== tokenId);
    const changed =
      this.state.accessTokens.length !== beforeA || this.state.refreshTokens.length !== beforeR;
    if (changed) {
      this.saveToDisk();
    }
    return changed;
  }

  listOAuthSessions(): Array<{
    tokenId: string;
    clientId: string;
    maxMode: TokenModeGrant;
    scopes: string[];
    createdAt: string;
    expiresAt: string;
    hasRefresh: boolean;
  }> {
    this.reloadIfChangedOnDisk();
    const now = Date.now();
    const byId = new Map<
      string,
      {
        tokenId: string;
        clientId: string;
        maxMode: TokenModeGrant;
        scopes: string[];
        createdAt: string;
        expiresAt: string;
        hasRefresh: boolean;
      }
    >();

    for (const at of this.state.accessTokens) {
      if (Date.parse(at.expiresAt) > now) {
        byId.set(at.tokenId, {
          tokenId: at.tokenId,
          clientId: at.clientId,
          maxMode: at.maxMode,
          scopes: [...at.scopes],
          createdAt: at.createdAt,
          expiresAt: at.expiresAt,
          hasRefresh: false,
        });
      }
    }
    for (const rt of this.state.refreshTokens) {
      if (Date.parse(rt.expiresAt) > now) {
        const existing = byId.get(rt.tokenId);
        if (existing) {
          existing.hasRefresh = true;
        } else {
          byId.set(rt.tokenId, {
            tokenId: rt.tokenId,
            clientId: rt.clientId,
            maxMode: rt.maxMode,
            scopes: [...rt.scopes],
            createdAt: rt.createdAt,
            expiresAt: rt.expiresAt,
            hasRefresh: true,
          });
        }
      }
    }
    return Array.from(byId.values());
  }

  createPat(name: string, maxMode: TokenModeGrant = 'follow_server'): { pat: StoredPat; rawToken: string } {
    this.reloadIfChangedOnDisk();
    const rawToken = generateRandomToken('pat', 28);
    const pat: StoredPat = {
      id: generateRandomToken('patid', 6),
      name: name.trim() || 'unnamed-token',
      tokenPrefix: rawToken.slice(0, 12),
      tokenHash: sha256Hex(rawToken),
      maxMode,
      createdAt: new Date().toISOString(),
    };
    this.state.pats.push(pat);
    this.saveToDisk();
    return { pat: { ...pat }, rawToken };
  }

  listPats(): Omit<StoredPat, 'tokenHash'>[] {
    this.reloadIfChangedOnDisk();
    return this.state.pats.map(({ tokenHash: _hash, ...rest }) => ({ ...rest }));
  }

  revokePat(id: string): boolean {
    this.reloadIfChangedOnDisk();
    const before = this.state.pats.length;
    this.state.pats = this.state.pats.filter((p) => p.id !== id);
    if (this.state.pats.length !== before) {
      this.saveToDisk();
      return true;
    }
    return false;
  }

  verifyBearerToken(rawToken: string): AuthContext | undefined {
    this.reloadIfChangedOnDisk();
    if (!rawToken) return undefined;
    const hash = sha256Hex(rawToken);
    const now = Date.now();

    const access = this.state.accessTokens.find((t) => t.tokenHash === hash);
    if (access && Date.parse(access.expiresAt) > now) {
      return {
        subject: `oauth:${access.clientId}`,
        clientId: access.clientId,
        tokenId: access.tokenId,
        authType: 'oauth',
        maxMode: access.maxMode,
        scopes: [...access.scopes],
      };
    }

    const pat = this.state.pats.find((p) => p.tokenHash === hash);
    if (pat) {
      pat.lastUsedAt = new Date().toISOString();
      return {
        subject: `pat:${pat.name}`,
        clientId: `pat:${pat.id}`,
        tokenId: pat.id,
        authType: 'pat',
        maxMode: pat.maxMode,
        scopes: ['mcp:read', 'mcp:write', 'mcp:exec', 'mcp:full'],
      };
    }

    return undefined;
  }
}

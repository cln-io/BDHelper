/**
 * What route modules (src/server/routes/*) get from the server: shared singletons
 * (one client, one resolver, one orchestrator, both queues) and the session helpers.
 */
import type express from 'express';
import type { EDRClient } from '../client/edr-client.js';
import type { RemoteSessionOrchestrator } from '../orchestrator/remote-session-orchestrator.js';
import type { FileRetrievalQueue } from '../queue/file-retrieval-queue.js';
import type { FileUploadQueue } from '../queue/file-upload-queue.js';
import type { ResolvedDevice } from '../types/index.js';
import type { DeviceResolver } from './device-resolver.js';
import type { RemoteShellGate } from './remote-shell-readiness.js';

export interface ServerConfig {
  port: number;
  edrBaseUrl: string;
  edrCredentials: {
    username: string;
    password: string;
  };
  allowExec: boolean;
  /** DOWNLOAD_ARCHIVE_PASSWORD (default "infected"; "" = no password) */
  downloadArchivePassword: string;
}

export interface ServerContext {
  readonly app: express.Application;
  readonly edrClient: EDRClient;
  readonly deviceResolver: DeviceResolver;
  readonly sessionOrchestrator: RemoteSessionOrchestrator;
  readonly fileQueue: FileRetrievalQueue;
  readonly uploadQueue: FileUploadQueue;
  /** Remote-shell readiness (websocket connect + authenticate probe); gates new file/upload jobs. */
  readonly remoteShell: RemoteShellGate;
  readonly config: ServerConfig;
  /** Mirrors the client session (the client owns it) */
  readonly isAuthenticated: boolean;
  /** Last login failure message, shown by /api/health and /api/auth/status */
  lastAuthError: string | undefined;
  /** Shared single-flight login (EDRClient.ensureSession); throws "EDR Authentication failed: …" */
  ensureAuthenticated(): Promise<void>;
  /** Any device reference → resolver row. Throws HttpError 404/409 (see DeviceResolver.resolve). */
  resolveDevice(ref: string, options?: { exactOnly?: boolean }): Promise<ResolvedDevice>;
  /** Exact-only resolution for state-changing routes → endpoint id */
  resolveDeviceRefToEndpointId(ref: string): Promise<string>;
}

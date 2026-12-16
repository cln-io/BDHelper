/**
 * Compatibility entry point: the server lives in ./app.ts (middleware, wiring, start/stop)
 * and the routes in ./routes/*.ts.
 */
export { EDRAPIServer } from './app.js';
export type { ServerConfig, ServerContext } from './context.js';

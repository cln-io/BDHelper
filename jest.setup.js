// Set NODE_ENV to 'test' for Jest compatibility
process.env.NODE_ENV = 'test';
// The macOS ephemeral-port flake (request(app) listening on the IPv6 wildcard and the request
// reaching another process's 127.0.0.1 listener) is fixed in supertest itself since 7.3: it binds
// the test server to 127.0.0.1 and waits for 'listening'. The shim that patched
// Test.prototype.serverAddress/end here is gone; it broke supertest >= 7.3 (Invalid URL).

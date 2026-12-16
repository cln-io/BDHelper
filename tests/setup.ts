/**
 * Test setup and configuration
 */

// Mock crypto module for testing
jest.mock('crypto', () => ({
  createHmac: jest.fn(() => ({
    update: jest.fn(),
    digest: jest.fn(() => Buffer.from('mock-digest'))
  })),
  randomBytes: jest.fn(() => Buffer.from('mock-random-bytes'))
}));

// Mock fetch for HTTP requests
global.fetch = jest.fn();

// Test timeout
jest.setTimeout(10000);
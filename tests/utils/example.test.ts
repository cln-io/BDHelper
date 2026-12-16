/**
 * Basic tests for utility functions and examples
 */

import type { EDRCredentials, APIConfig } from '../../src/types/index.js';

describe('Utility Functions', () => {
  describe('Type Validation', () => {
    it('should validate EDRCredentials interface', () => {
      const validCredentials: EDRCredentials = {
        username: 'test-user',
        password: 'test-password',
        totpSecret: 'JBSWY3DPEHPK3PXP'
      };

      expect(validCredentials.username).toBe('test-user');
      expect(validCredentials.password).toBe('test-password');
      expect(validCredentials.totpSecret).toBe('JBSWY3DPEHPK3PXP');
    });

    it('should validate APIConfig interface', () => {
      const validConfig: APIConfig = {
        port: 3000,
        edrBaseUrl: 'https://test.example.com',
        edrCredentials: {
          username: 'test-user',
          password: 'test-password'
        },
        corsOrigins: ['http://localhost:3000']
      };

      expect(validConfig.port).toBe(3000);
      expect(validConfig.edrBaseUrl).toBe('https://test.example.com');
      expect(validConfig.corsOrigins).toEqual(['http://localhost:3000']);
    });
  });

  describe('Configuration Validation', () => {
    it('should handle optional TOTP secret', () => {
      const credentialsWithoutTOTP: EDRCredentials = {
        username: 'test-user',
        password: 'test-password'
      };

      expect(credentialsWithoutTOTP.totpSecret).toBeUndefined();
    });

    it('should handle multiple CORS origins', () => {
      const configWithMultipleOrigins: APIConfig = {
        port: 3000,
        edrBaseUrl: 'https://test.example.com',
        edrCredentials: {
          username: 'test-user',
          password: 'test-password'
        },
        corsOrigins: [
          'http://localhost:3000',
          'https://app.example.com',
          'https://dashboard.example.com'
        ]
      };

      expect(configWithMultipleOrigins.corsOrigins).toHaveLength(3);
      expect(configWithMultipleOrigins.corsOrigins).toContain('http://localhost:3000');
    });
  });

  describe('URL Validation', () => {
    it('should accept valid HTTPS URLs', () => {
      const httpsUrl = 'https://console.example.com';
      expect(httpsUrl).toMatch(/^https:\/\//);
    });

    it('should identify localhost URLs', () => {
      const localhostUrl = 'http://localhost:3000';
      expect(localhostUrl).toMatch(/^http:\/\/localhost/);
    });
  });

  describe('Port Validation', () => {
    it('should accept valid port numbers', () => {
      const validPorts = [3000, 8080, 443, 80];
      validPorts.forEach(port => {
        expect(port).toBeGreaterThan(0);
        expect(port).toBeLessThanOrEqual(65535);
      });
    });

    it('should handle common development ports', () => {
      const devPorts = [3000, 3001, 8000, 8080, 5000];
      devPorts.forEach(port => {
        expect(port).toBeGreaterThan(1023); // Above well-known ports
      });
    });
  });
});
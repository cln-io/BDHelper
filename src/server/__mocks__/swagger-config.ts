// Mock for swagger-config to fix Jest ESM issues
const spec = {
  openapi: '3.0.0',
  info: {
    title: 'Test API',
    version: '1.0.0',
    description: 'Test API Description'
  },
  servers: [],
  paths: {},
  components: {}
};

export const OPENAPI_FILE = 'openapi.json';
export const swaggerApis = (): string[] => [];
export const generatedSpecPath = (): string => 'dist/openapi.json';
export const loadSwaggerSpec = (): typeof spec => spec;

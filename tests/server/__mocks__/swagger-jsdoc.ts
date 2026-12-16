// Mock for swagger-jsdoc to fix Jest ESM issues
export default function swaggerJsdoc(options: any) {
  return {
    openapi: '3.0.0',
    info: {
      title: 'Test API',
      version: '1.0.0',
      description: 'Test API Description'
    },
    servers: options?.definition?.servers || [],
    paths: {},
    components: options?.definition?.components || {}
  };
}
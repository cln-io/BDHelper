import { EDRAPIServer } from './api-server.js';
import { loadSecretFiles } from './secret-env.js';
import { installProcessHandlers } from './process-handlers.js';
import { errorLog } from '../errorlog/recorder.js';
import { logDataPaths } from './data-dir.js';

// Docker secrets: /run/secrets/<NAME> fills an empty NAME (must run before the server reads its config)
const secretVars = loadSecretFiles();
if (secretVars.length > 0) console.log(`🔐 Loaded ${secretVars.length} setting(s) from /run/secrets: ${secretVars.join(', ')}`);
// Where every database lives (DATA_DIR + overrides), with a warning when one is not on the data volume
logDataPaths();

const server = new EDRAPIServer();

const gracefulShutdown = async (signal: string) => {
  console.log(`\nReceived ${signal}. Starting graceful shutdown...`);
  try {
    await server.stop();
    if (shouldLog('info')) {
      console.log('Server stopped gracefully');
    }
    process.exit(0);
  } catch (error) {
    console.error('Error during shutdown:', error);
    process.exit(1);
  }
};

// Uncaught exceptions exit (after recording them in the error log), unhandled rejections are logged
// and the service keeps running: src/server/process-handlers.ts
installProcessHandlers(process, { shouldLog: (level) => shouldLog(level) });

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

const logLevel = process.env.LOG_LEVEL || 'info';
const shouldLog = (level: string) => {
  const levels = ['none', 'error', 'info', 'debug', 'trace'];
  const currentLevel = levels.indexOf(logLevel);
  const messageLevel = levels.indexOf(level);
  return currentLevel >= messageLevel && currentLevel > 0;
};

// The startup lines (version, configuration, "ready on port …") come from server.start() (src/server/app.ts)
server.start().catch((error) => {
  // One error log record (with the stack); the block below is console only. Flushed before the exit.
  errorLog.record({ source: 'process', severity: 'error', kind: 'startup', message: `Server startup failed: ${error?.message ?? String(error)}`, stack: error?.stack ?? null, context: { type: error?.constructor?.name ?? typeof error, ...(error?.code ? { code: String(error.code) } : {}) } });
  errorLog.quiet(() => {
  console.error('\n============ SERVER STARTUP FAILED ============');
  console.error('ERROR:', error.message);
  console.error('TYPE:', error.constructor.name);
  
  if (error.stack && shouldLog('debug')) {
    console.error('\nSTACK TRACE:');
    console.error(error.stack);
  }
  
  if (error.code) {
    console.error('\nERROR CODE:', error.code);
  }
  
  if (shouldLog('debug')) {
    console.error('\nENVIRONMENT VARIABLES:');
    console.error('- PORT:', process.env.PORT || '(not set, using 3000)');
    console.error('- BITDEFENDER_BASE_URL:', process.env.BITDEFENDER_BASE_URL ? 'set' : 'not set');
    console.error('- BITDEFENDER_USERNAME:', process.env.BITDEFENDER_USERNAME ? 'set' : 'not set'); 
    console.error('- BITDEFENDER_PASSWORD:', process.env.BITDEFENDER_PASSWORD ? 'set' : 'not set');
    console.error('- BITDEFENDER_MFA_SEED:', process.env.BITDEFENDER_MFA_SEED ? 'set' : 'not set');
    console.error('- ALLOW_EXEC:', process.env.ALLOW_EXEC || '(not set, defaults to false)');
    console.error('- LOG_LEVEL:', process.env.LOG_LEVEL || '(not set, using info)');
    console.error('- NODE_ENV:', process.env.NODE_ENV || '(not set)');
    
    console.error('\nCONFIGURATION:');
    console.error('- Port:', parseInt(process.env.PORT || '3000'));
    console.error('- Base URL:', process.env.BITDEFENDER_BASE_URL || 'https://your-bitdefender-console.example.com');
    console.error('- Username:', process.env.BITDEFENDER_USERNAME || 'your-username');
    console.error('- Allow exec:', process.env.ALLOW_EXEC === 'true');
  }
  
  console.error('\nCOMMON FIXES:');
  console.error('1. Check environment variables are properly set');
  console.error('2. Verify Bitdefender server is accessible');
  console.error('3. Ensure MFA seed is valid');
  console.error('4. Check port is not already in use');
  
  if (shouldLog('debug')) {
    console.error('\nTo enable more debug output:');
    console.error('   LOG_LEVEL=debug');
    console.error('   Available levels: none|error|info|debug|trace');
  }
  
  console.error('\n===============================================\n');
  });

  // Exit with error code for Docker to detect failure (after the error log is written, at most 2 s)
  const exit = () => process.exit(1);
  setTimeout(exit, 2000).unref();
  errorLog.flush().then(exit, exit);
});
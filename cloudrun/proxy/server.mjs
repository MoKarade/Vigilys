// cloudrun/proxy/server.mjs — Cloud Run HTTP entrypoint for Vigilys proxy & MCP 2025-11-25.
import { startMcpHttpServer } from './mcp-core/index.mjs';
import { createVigilysProxyHandler } from './relais.mjs';

const handler = createVigilysProxyHandler();
const port = Number(process.env.PORT) || 8080;

startMcpHttpServer(handler, {
  port,
  host: '0.0.0.0',
  onListen: () => {
    console.log(`Vigilys proxy listening on http://0.0.0.0:${port}`);
  },
});

import { loadConfig } from "./server/config.mjs";
import { createApp } from "./server/app.mjs";

const config = loadConfig();
const { server } = createApp({ config });
const displayHost = config.host === "0.0.0.0" || config.host === "::" ? "localhost" : config.host;

server.on("error", (error) => {
  if (error.code === "EADDRINUSE") {
    console.error(`Port ${config.port} is already in use. Set PORT to a different value.`);
  } else {
    console.error(error);
  }
  process.exitCode = 1;
});

server.listen(config.port, config.host, () => {
  console.log(`Alien Sign-In Lab running at http://${displayHost}:${config.port}`);
  console.log(`SSO base URL: ${config.ssoBaseUrl}`);
  console.log(`Demo provider: ${config.demoProviderAddress}`);
  if (config.allowedProviderAddresses.length > 0) {
    console.log(`Provider allowlist: ${config.allowedProviderAddresses.join(", ")}`);
  }
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 3000).unref();
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

import { createAnalyticsServer } from "./server.mjs";

const port = Number.parseInt(process.env.QUANT_ANALYTICS_PORT || "4343", 10);
const host = process.env.QUANT_ANALYTICS_BIND || "127.0.0.1";

const { server } = createAnalyticsServer();
server.listen(port, host, () => {
  console.log(`[quant-analytics] analytics-ingest listening on http://${host}:${port}`);
});

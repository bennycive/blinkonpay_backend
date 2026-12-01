import { createApp } from './app.js';
import { every, loadConfig } from './core.js';
import { migrate } from './migrate.js';
import { createPayWorker } from './worker.js';

const config = loadConfig();
// where payers reach the Pay website, used to build checkout links
config.payUrl = (process.env.PAY_PUBLIC_URL || 'http://127.0.0.1:5180').replace(/\/+$/, '');
await migrate(config);
const { app, services } = await createApp(config);

const server = app.listen(config.port, config.host, (error) => {
  if (error) throw error;
  console.log(`BlinqOn Pay API on http://${config.host}:${config.port}${config.dev ? ' [dev profile]' : ''} (simulator only)`);
});

const stops = config.workerEnabled
  ? [every(config.workerPollMs, 'Payment simulator', createPayWorker(services)),
    every(config.workerPollMs, 'Webhook dispatcher', services.delivery.dispatch)]
  : [];

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => {
    stops.forEach((stop) => stop());
    server.close(async () => {
      await services.db.close();
      process.exit(0);
    });
    server.closeAllConnections();
  });
}

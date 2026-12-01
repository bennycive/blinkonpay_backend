// Wires BlinqOn Pay together: the shared BlinqOn routes plus Pay's own.
import express from 'express';
import {
  adminRoutes, apiKeyAuth, authRoutes, createCrypto, createDb, createDelivery, createIdempotency, createRateLimiter,
  createWebhookSender, errorHandler, notificationRoutes, sendError, sessionAuth, tenantRoutes, webhookRoutes,
} from './core.js';
import { payAdminRoutes } from './admin.js';
import { checkoutRoutes, payApiRoutes, payRoutes } from './routes.js';

export async function createApp(config) {
  const db = createDb(config);
  const crypto = createCrypto(config);
  const services = { config, db, crypto, limiter: createRateLimiter() };
  services.idempotency = createIdempotency(services);
  services.webhookSender = createWebhookSender(config);
  services.delivery = createDelivery(services, { pay: true });

  const app = express();
  app.disable('x-powered-by');
  app.use((_req, res, next) => {
    res.set({ 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY' });
    next();
  });
  // a body is read only after the caller has been identified
  const json = express.json({ limit: '64kb' });

  app.use('/v1', apiKeyAuth(services), json, payApiRoutes(services));
  app.use('/dashboard-api/v1', sessionAuth(services), json,
    await authRoutes(services), tenantRoutes(services), webhookRoutes(services),
    notificationRoutes(services, { pay: true }), adminRoutes(services),
    payRoutes(services), payAdminRoutes(services));
  app.use('/public/v1', json, checkoutRoutes(services));

  app.use((_req, res) => sendError(res, 404, 'NOT_FOUND', 'Not found.'));
  app.use(errorHandler);
  return { app, services };
}

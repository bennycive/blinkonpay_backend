// Brings the shared BlinqOn tables up to date (Gate's migrations), then applies Pay's own.
import { readFile } from 'node:fs/promises';
import pg from 'pg';
import { migrateCore } from './core.js';

const MIGRATIONS = [['pay-1', '../../database/V1__blinqon_pay.sql']];
const sqlFile = (relative) => readFile(new URL(relative, import.meta.url), 'utf8');

export async function migrate(config) {
  await migrateCore(config);
  const client = new pg.Client(config.db.owner);
  await client.connect();
  try {
    await client.query('SELECT pg_advisory_lock(727274)');
    const applied = new Set((await client.query('SELECT version FROM node_migrations')).rows.map((r) => r.version));
    const pending = MIGRATIONS.filter(([version]) => !applied.has(version));
    for (const [version, file] of pending) {
      await client.query('BEGIN');
      await client.query(await sqlFile(file));
      await client.query('INSERT INTO node_migrations (version) VALUES ($1)', [version]);
      await client.query('COMMIT');
      console.log(`Applied ${version}`);
    }
    if (config.dev) await client.query(await sqlFile('./dev-grants.sql'));
  } finally {
    // closing the connection also rolls back a failed migration and frees the lock
    await client.end();
  }
}

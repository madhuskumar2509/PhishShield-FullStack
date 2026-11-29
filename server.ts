import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { createExpressApp } from './server/app.ts';
import { env } from './server/config/env.ts';
import { initDatabase } from './server/db/repository.ts';
import { mlEngine } from './server/ml/engine.ts';

async function bootstrap() {
  const dbStatus = await initDatabase();
  console.log(`[PhishShield DB] ${dbStatus.detail}`);

  await mlEngine.initialize();
  const metrics = await mlEngine.getMetrics();
  console.log(
    `[PhishShield ML] Initialized ${metrics.modelVersion} (${metrics.runtimeEngine}) — RF Accuracy: ${metrics.models.randomForest.accuracy}, Overlap: ${metrics.dataset.domainOverlapCount}`
  );

  const app = createExpressApp();

  if (env.nodeEnv === 'production') {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distPath, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build artifacts not found.');
      }
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(env.port, '0.0.0.0', () => {
    console.log(`[PhishShield] Server listening on http://0.0.0.0:${env.port}`);
  });
}

bootstrap().catch((err) => {
  console.error('[PhishShield Fatal Boot Error]', err);
  process.exit(1);
});

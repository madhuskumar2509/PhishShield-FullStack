import cors from 'cors';
import express, { NextFunction, Request, Response } from 'express';
import helmet from 'helmet';
import { env } from './config/env.ts';
import { verifyCsrfOrigin } from './middleware/auth.ts';
import apiRouter from './routes/api.ts';

export function createExpressApp() {
  const app = express();
  app.set('trust proxy', 1);

  app.use(
    helmet({
      contentSecurityPolicy: false, // Vite dev & inline Tailwind/Recharts compatibility
      crossOriginEmbedderPolicy: false,
      frameguard: false, // Allow AI Studio iframe preview
    })
  );

  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin) return callback(null, true);
        if (
          origin.startsWith('http://localhost') ||
          origin.startsWith('http://127.0.0.1') ||
          origin === env.appUrl ||
          (env.publicAppUrl && origin === env.publicAppUrl) ||
          (env.explicitPublicAppUrl && origin === env.explicitPublicAppUrl) ||
          origin.endsWith('.run.app')
        ) {
          return callback(null, true);
        }
        return callback(new Error('Origin not permitted by CORS policy'));
      },
      credentials: true,
    })
  );

  app.use(express.json({ limit: '1mb' }));
  app.use('/api', verifyCsrfOrigin, apiRouter);

  // Centralized sanitized error handler
  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[PhishShield API Error]', err.message);
    if (err.message === 'Origin not permitted by CORS policy') {
      res.status(403).json({ error: 'Origin not permitted by CORS policy.' });
      return;
    }
    res.status(500).json({ error: 'An unexpected server error occurred.' });
  });

  return app;
}

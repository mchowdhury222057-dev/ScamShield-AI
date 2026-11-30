import { Router } from 'express';
import { asyncHandler } from '../lib/asyncHandler';
import * as ai from '../lib/aiClient';

export const healthRouter = Router();

healthRouter.get(
  '/',
  asyncHandler(async (_req, res) => {
    const aiUp = await ai.health();
    res.json({ status: 'ok', aiService: aiUp ? 'up' : 'down', time: new Date().toISOString() });
  }),
);

import type { Request, Response } from 'express'
import rateLimit from 'express-rate-limit'
import { problem } from './problem'

const perMinute = (limit: number) =>
  rateLimit({
    windowMs: 60_000,
    limit,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (_req: Request, res: Response) =>
      problem(res, 429, 'rate-limit', 'Too Many Requests', 'You are sending requests too quickly. Please slow down.'),
  })

export const reportLimiter = perMinute(10)
export const urlScanLimiter = perMinute(30)
export const fileScanLimiter = perMinute(20)
export const domainLimiter = perMinute(60)
export const feedLimiter = perMinute(60)

import type { NextFunction, Request, Response } from 'express'
import { config } from '../config'
import { problem } from './problem'

export function notFound(_req: Request, res: Response) {
  problem(res, 404, 'not-found', 'Not Found')
}

export function errorHandler(err: Error & { status?: number }, _req: Request, res: Response, _next: NextFunction) {
  // Malformed JSON and oversized bodies are the caller's fault, not a server error.
  if (err.status && err.status >= 400 && err.status < 500) {
    problem(res, err.status, 'bad-request', 'Bad Request', err.message)
    return
  }
  console.error('[Error]', err.stack || err.message)
  if (err.name === 'PrismaClientKnownRequestError') {
    problem(res, 409, 'conflict', 'Database Conflict', 'A database constraint was violated.')
    return
  }
  problem(
    res,
    500,
    'internal',
    'Internal Server Error',
    config.NODE_ENV === 'development' ? err.message : 'An unexpected error occurred. Please try again.',
  )
}

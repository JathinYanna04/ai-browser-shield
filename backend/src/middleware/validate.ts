import type { NextFunction, Request, Response } from 'express'
import type { ZodType } from 'zod'
import { problem } from './problem'

export function validate(schema: ZodType) {
  return (req: Request, res: Response, next: NextFunction) => {
    const result = schema.safeParse(req.body)
    if (!result.success) {
      const errors = result.error.issues.map((e) => ({ field: e.path.join('.'), message: e.message, code: e.code }))
      problem(res, 422, 'validation', 'Validation Error', `${errors.length} validation error(s) found`, { errors })
      return
    }
    req.body = result.data
    next()
  }
}

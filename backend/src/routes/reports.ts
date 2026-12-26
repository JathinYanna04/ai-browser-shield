import { Router } from 'express'
import { feedLimiter, reportLimiter } from '../middleware/rateLimiter'
import { validate } from '../middleware/validate'
import { ReportSchema } from '../schemas'
import { createReport, getRecentFeed } from '../services/report.service'

const router = Router()

router.post('/', reportLimiter, validate(ReportSchema), async (req, res, next) => {
  try {
    const report = await createReport(req.body, req.ip ?? 'unknown', req.get('user-agent'))
    res.status(201).json({ id: report.id, status: 'accepted', domain: report.domain, createdAt: report.createdAt })
  } catch (err) {
    next(err)
  }
})

router.get('/recent', feedLimiter, async (req, res, next) => {
  try {
    const requested = Number.parseInt(String(req.query.limit), 10)
    const limit = Number.isNaN(requested) ? 20 : Math.min(100, Math.max(1, requested))
    res.json(await getRecentFeed(limit))
  } catch (err) {
    next(err)
  }
})

export default router

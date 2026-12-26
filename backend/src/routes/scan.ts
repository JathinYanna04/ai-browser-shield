import { Router } from 'express'
import { problem } from '../middleware/problem'
import { domainLimiter, fileScanLimiter, urlScanLimiter } from '../middleware/rateLimiter'
import { validate } from '../middleware/validate'
import { FileScanSchema, UrlScanSchema } from '../schemas'
import { getDomainScore, scanFile, scanUrl } from '../services/scan.service'

const router = Router()

router.post('/url', urlScanLimiter, validate(UrlScanSchema), async (req, res, next) => {
  try {
    res.json(await scanUrl(req.body))
  } catch (err) {
    next(err)
  }
})

router.post('/file', fileScanLimiter, validate(FileScanSchema), async (req, res, next) => {
  try {
    res.json(await scanFile(req.body))
  } catch (err) {
    next(err)
  }
})

router.get('/domain/:domain/score', domainLimiter, async (req, res, next) => {
  try {
    const score = await getDomainScore(req.params.domain.toLowerCase())
    if (!score) return problem(res, 404, 'not-found', 'Domain not found')
    res.json(score)
  } catch (err) {
    next(err)
  }
})

export default router

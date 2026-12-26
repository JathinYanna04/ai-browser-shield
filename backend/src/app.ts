import express from 'express'
import helmet from 'helmet'
import cors from 'cors'
import { config } from './config'
import { errorHandler, notFound } from './middleware/errorHandler'
import reportsRouter from './routes/reports'
import scanRouter from './routes/scan'
import healthRouter from './routes/health'

const app = express()

app.set('trust proxy', 1)
app.use(helmet())
app.use(
  cors({
    // Requests with no Origin header (curl, health checks) are not subject to CORS.
    origin: (origin, cb) =>
      cb(null, !origin || config.NODE_ENV === 'development' || config.allowedOrigins.includes(origin)),
  }),
)
app.use(express.json({ limit: '100kb' }))

app.use('/api/v1/reports', reportsRouter)
app.use('/api/v1/scan', scanRouter)
app.use('/api/v1/health', healthRouter)

app.use(notFound)
app.use(errorHandler)

export default app

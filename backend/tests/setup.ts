process.env.NODE_ENV = 'test'
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL ?? 'postgresql://unused:unused@localhost:1/unused'
if (process.env.TEST_REDIS_URL) process.env.REDIS_URL = process.env.TEST_REDIS_URL
process.env.ALLOWED_ORIGINS = 'chrome-extension://allowed'
process.env.GEMINI_API_KEY = 'test-key'

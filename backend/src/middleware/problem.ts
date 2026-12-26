import type { Response } from 'express'

/** Every error leaves the API in the same RFC 7807 shape. */
export function problem(
  res: Response,
  status: number,
  type: string,
  title: string,
  detail?: string,
  extra: Record<string, unknown> = {},
) {
  res.status(status).json({ type: `https://aibrowsershield.dev/errors/${type}`, title, status, detail, ...extra })
}

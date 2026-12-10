import type { Request, Response, NextFunction } from 'express';

// body-parser rejects before any route handler runs, and both rejection shapes
// are the client's mistake: they must not surface as 500s (nor as "Unhandled
// error" log noise). An oversized body is 413, malformed JSON is 400; both
// carry a `type` on the error (`entity.too.large` / `entity.parse.failed`).
// Everything else is a server error, exactly as before.
export function errorHandler(err: Error, _req: Request, res: Response, _next: NextFunction): void {
  const type = (err as { type?: unknown }).type;
  if (type === 'entity.too.large') {
    res.status(413).json({
      code: 'PAYLOAD_TOO_LARGE',
      message: 'Request body exceeds the allowed size',
    });
    return;
  }
  if (type === 'entity.parse.failed') {
    res.status(400).json({
      code: 'INVALID_JSON',
      message: 'Request body must be valid JSON',
    });
    return;
  }
  console.error('Unhandled error:', err);
  res.status(500).json({
    code: 'INTERNAL_ERROR',
    message: 'An unexpected error occurred',
  });
}

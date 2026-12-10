import type { Request, Response } from 'express';
import { errorHandler } from '../middleware/error-handler';

function response() {
  const res: any = {
    statusCode: 200,
    body: undefined,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(payload: unknown) {
      this.body = payload;
      return this;
    },
  };
  return res;
}

const request = {} as Request;
const next = jest.fn();

describe('errorHandler', () => {
  let consoleError: jest.SpyInstance;
  beforeEach(() => {
    consoleError = jest.spyOn(console, 'error').mockImplementation(() => {});
  });
  afterEach(() => {
    consoleError.mockRestore();
  });

  it('maps an oversized body to 413 without logging it as unhandled', () => {
    const res = response();

    errorHandler(
      Object.assign(new Error('request entity too large'), {
        type: 'entity.too.large',
        status: 413,
      }),
      request,
      res as Response,
      next
    );

    expect(res.statusCode).toBe(413);
    expect(res.body).toEqual({
      code: 'PAYLOAD_TOO_LARGE',
      message: 'Request body exceeds the allowed size',
    });
    expect(consoleError).not.toHaveBeenCalled();
  });

  it('maps malformed JSON to 400 without logging it as unhandled', () => {
    const res = response();

    errorHandler(
      Object.assign(new SyntaxError('Unexpected token'), {
        type: 'entity.parse.failed',
        status: 400,
      }),
      request,
      res as Response,
      next
    );

    expect(res.statusCode).toBe(400);
    expect(res.body).toEqual({
      code: 'INVALID_JSON',
      message: 'Request body must be valid JSON',
    });
    expect(consoleError).not.toHaveBeenCalled();
  });

  it('keeps genuine failures as logged 500s', () => {
    const res = response();
    const error = new Error('boom');

    errorHandler(error, request, res as Response, next);

    expect(res.statusCode).toBe(500);
    expect(res.body).toEqual({
      code: 'INTERNAL_ERROR',
      message: 'An unexpected error occurred',
    });
    expect(consoleError).toHaveBeenCalledWith('Unhandled error:', error);
  });

  it('does not treat a status alone as a parser rejection', () => {
    const res = response();

    errorHandler(
      Object.assign(new Error('mystery'), { status: 413 }),
      request,
      res as Response,
      next
    );

    expect(res.statusCode).toBe(500);
    expect(consoleError).toHaveBeenCalled();
  });
});

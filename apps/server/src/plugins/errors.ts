import { ERROR_CODES, type ErrorCode } from '@hassp/protocol';

export class AppError extends Error {
  public readonly statusCode: number;
  public readonly code: ErrorCode;
  public readonly retryAfterSeconds?: number;
  public readonly internalReason?: string;
  public readonly persistTx: boolean;

  constructor(opts: {
    statusCode: number;
    code: ErrorCode;
    message: string;
    retryAfterSeconds?: number;
    internalReason?: string;
    persistTx?: boolean;
  }) {
    super(opts.message);
    this.name = 'AppError';
    this.statusCode = opts.statusCode;
    this.code = opts.code;
    this.retryAfterSeconds = opts.retryAfterSeconds;
    this.internalReason = opts.internalReason;
    this.persistTx = opts.persistTx ?? false;
  }
}

export function badRequest(message = 'Invalid request', code: ErrorCode = ERROR_CODES.INVALID_REQUEST): AppError {
  return new AppError({ statusCode: 400, code, message });
}

export function unauthorized(
  message = 'Authentication required',
  code: ErrorCode = ERROR_CODES.INVALID_CREDENTIAL,
  internalReason?: string,
): AppError {
  return new AppError({ statusCode: 401, code, message, internalReason });
}

export function forbidden(
  message = 'Access denied',
  code: ErrorCode = ERROR_CODES.FORBIDDEN,
  internalReason?: string,
): AppError {
  return new AppError({ statusCode: 403, code, message, internalReason });
}

export function conflict(
  message = 'Operation conflict',
  code: ErrorCode = ERROR_CODES.OPERATION_CONFLICT,
  internalReason?: string,
): AppError {
  return new AppError({ statusCode: 409, code, message, internalReason });
}

export function gone(
  message = 'Resource expired or terminated',
  code: ErrorCode = ERROR_CODES.SESSION_TERMINATED,
  internalReason?: string,
): AppError {
  return new AppError({ statusCode: 410, code, message, internalReason });
}

import { AppError, ErrorCode } from '../errors/app-error.js';
import type { AppLogger } from '../logger/logger.js';
import type { MailMessage, MailProvider } from './mail-provider.js';

export type FetchLike = typeof globalThis.fetch;

export interface HttpMailApiProviderOptions {
  apiUrl: string;
  apiKey?: string;
  from: string;
  logger: AppLogger;
  fetchImpl?: FetchLike;
}

/**
 * Skeleton HTTP Mail API adapter for internal corporate mail gateways.
 * Customize headers and request payload mapping below to match your internal Mail API contract.
 */
export class HttpMailApiProvider implements MailProvider {
  private readonly apiUrl: string;
  private readonly apiKey?: string;
  private readonly from: string;
  private readonly logger: AppLogger;
  private readonly fetchImpl: FetchLike;

  constructor(options: HttpMailApiProviderOptions) {
    this.apiUrl = options.apiUrl;
    this.apiKey = options.apiKey;
    this.from = options.from;
    this.logger = options.logger.child('mail');
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  async send(message: MailMessage): Promise<void> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };

    // Customize authentication header if your internal Mail API uses a different header name or scheme.
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }

    // Internal Mail API payload mapping point:
    // Adjust field names (e.g., sender/recipient/title/body) to match your internal Mail API specification.
    const payload = {
      from: this.from,
      to: message.to,
      subject: message.subject,
      html: message.html,
    };

    let response: Response;
    try {
      response = await this.fetchImpl(this.apiUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
      });
    } catch (error) {
      this.logger.error('Failed to connect to internal Mail API', {
        apiUrl: this.apiUrl,
        error,
      });
      throw new AppError(
        502,
        ErrorCode.MAIL_DELIVERY_FAILED,
        'Failed to deliver email via internal Mail API',
      );
    }

    if (!response.ok) {
      const responseText = await response.text().catch(() => '');
      this.logger.error('Internal Mail API returned non-2xx status', {
        apiUrl: this.apiUrl,
        status: response.status,
        statusText: response.statusText,
        responseText,
      });
      throw new AppError(
        502,
        ErrorCode.MAIL_DELIVERY_FAILED,
        `Internal Mail API responded with status ${response.status}`,
      );
    }

    this.logger.info('Email dispatched via HttpMailApiProvider', {
      to: message.to,
      subject: message.subject,
      status: response.status,
    });
  }
}

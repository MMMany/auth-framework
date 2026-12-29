import type { AppEnv } from '../../config/env.js';
import type { AppLogger } from '../logger/logger.js';
import { ConsoleMailProvider } from './console-mail-provider.js';
import { HttpMailApiProvider } from './http-mail-api-provider.js';

export interface MailMessage {
  to: string;
  subject: string;
  html: string;
}

export interface MailProvider {
  send(message: MailMessage): Promise<void>;
}

export function createMailProvider(env: AppEnv, logger: AppLogger): MailProvider {
  if (env.MAIL_PROVIDER === 'http-api') {
    if (!env.MAIL_API_URL) {
      if (!env.ENABLE_EMAIL_PASSWORD_RESET) {
        return new ConsoleMailProvider(logger);
      }
      throw new Error(
        'MAIL_API_URL is required when MAIL_PROVIDER=http-api and ENABLE_EMAIL_PASSWORD_RESET=true',
      );
    }

    return new HttpMailApiProvider({
      apiUrl: env.MAIL_API_URL,
      apiKey: env.MAIL_API_KEY,
      from: env.MAIL_FROM,
      logger,
    });
  }

  return new ConsoleMailProvider(logger);
}

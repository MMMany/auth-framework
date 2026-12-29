import type { AppLogger } from '../logger/logger.js';
import type { MailMessage, MailProvider } from './mail-provider.js';

export class ConsoleMailProvider implements MailProvider {
  private readonly logger: AppLogger;

  constructor(logger: AppLogger) {
    this.logger = logger.child('mail');
  }

  async send(message: MailMessage): Promise<void> {
    this.logger.info('Email dispatched via ConsoleMailProvider', {
      to: message.to,
      subject: message.subject,
      html: message.html,
    });
  }
}

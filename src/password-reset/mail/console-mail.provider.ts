import { noopLogger, type AuthLogger } from "../../core/logger/logger.js";
import type { MailMessage, MailProvider } from "../port.js";

export class ConsoleMailProvider implements MailProvider {
    private readonly logger: AuthLogger;

    constructor(logger: AuthLogger = noopLogger) {
        this.logger = logger.child("mail");
    }

    async send(message: MailMessage): Promise<void> {
        this.logger.info("Email dispatched via ConsoleMailProvider", {
            to: message.to,
            subject: message.subject,
            html: message.html,
        });
    }
}

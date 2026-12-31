import type { JwtConfig } from "../core/config/types.js";
import { noopLogger } from "../core/logger/logger.js";
import { createInMemoryRepositories, type InMemoryRepositories } from "../core/memory/index.js";
import type { CoreUser } from "../core/ports/user.repository.js";
import { signAccessToken } from "../core/security/jwt.js";
import type { MailMessage, MailProvider } from "../password-reset/port.js";

export { createInMemoryRepositories, noopLogger, type InMemoryRepositories };

export class MockMailProvider implements MailProvider {
    public readonly sentMessages: MailMessage[] = [];

    async send(message: MailMessage): Promise<void> {
        this.sentMessages.push({
            to: message.to,
            subject: message.subject,
            html: message.html,
        });
    }

    clear(): void {
        this.sentMessages.length = 0;
    }
}

export function createTestAccessToken(
    user: Pick<CoreUser, "id" | "userId" | "tokenVersion">,
    jwtConfig: JwtConfig,
): string {
    return signAccessToken(
        {
            sub: user.id,
            userId: user.userId,
            tv: user.tokenVersion,
        },
        jwtConfig,
    );
}

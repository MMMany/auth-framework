import { AppError, ErrorCode } from "../../../../src/core/index.js";
import { ConsoleMailProvider, HttpMailApiProvider, type MailProvider } from "../../../../src/password-reset/index.js";
import type { AppEnv } from "../config/env.js";
import type { AppLogger } from "../logger/winston-logger.js";

export function createMailProvider(env: AppEnv, logger: AppLogger): MailProvider {
    if (env.MAIL_PROVIDER === "http-api") {
        if (!env.MAIL_API_URL) {
            throw new AppError(
                500,
                ErrorCode.INTERNAL_SERVER_ERROR,
                "MAIL_API_URL is required when MAIL_PROVIDER=http-api",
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

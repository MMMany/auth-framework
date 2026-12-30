import { AppError, ErrorCode } from "../../core/errors/app-error.js";
import { noopLogger, type AuthLogger } from "../../core/logger/logger.js";
import type { MailMessage, MailProvider } from "../port.js";

export type FetchLike = typeof globalThis.fetch;

export interface HttpMailApiProviderOptions {
    apiUrl: string;
    apiKey?: string;
    from: string;
    timeoutMs?: number;
    headers?: Record<string, string>;
    buildPayload?: (message: MailMessage, from: string) => unknown;
    logger?: AuthLogger;
    fetchImpl?: FetchLike;
}

function defaultBuildPayload(message: MailMessage, from: string): Record<string, string> {
    return {
        from,
        to: message.to,
        subject: message.subject,
        html: message.html,
    };
}

/**
 * Configurable HTTP Mail API adapter for internal corporate mail gateways.
 */
export class HttpMailApiProvider implements MailProvider {
    private readonly apiUrl: string;
    private readonly apiKey?: string;
    private readonly from: string;
    private readonly timeoutMs?: number;
    private readonly customHeaders?: Record<string, string>;
    private readonly buildPayload: (message: MailMessage, from: string) => unknown;
    private readonly logger: AuthLogger;
    private readonly fetchImpl: FetchLike;

    constructor(options: HttpMailApiProviderOptions) {
        const trimmedUrl = options.apiUrl.trim();
        try {
            new URL(trimmedUrl);
        } catch {
            throw new AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, "HttpMailApiProvider requires a valid apiUrl");
        }

        this.apiUrl = trimmedUrl;
        this.apiKey = options.apiKey;
        this.from = options.from;
        this.timeoutMs = options.timeoutMs;
        this.customHeaders = options.headers;
        this.buildPayload = options.buildPayload ?? defaultBuildPayload;
        this.logger = (options.logger ?? noopLogger).child("mail");
        this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    }

    async send(message: MailMessage): Promise<void> {
        const headers: Record<string, string> = {
            "Content-Type": "application/json",
            ...(this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {}),
            ...(this.customHeaders ?? {}),
        };

        const payload = this.buildPayload(message, this.from);

        let abortController: AbortController | undefined;
        let timeoutHandle: ReturnType<typeof setTimeout> | undefined;

        if (this.timeoutMs !== undefined && this.timeoutMs > 0) {
            abortController = new AbortController();
            timeoutHandle = setTimeout(() => {
                abortController?.abort();
            }, this.timeoutMs);
        }

        let response: Response;
        try {
            response = await this.fetchImpl(this.apiUrl, {
                method: "POST",
                headers,
                body: JSON.stringify(payload),
                ...(abortController ? { signal: abortController.signal } : {}),
            });
        } catch (error) {
            this.logger.error("Failed to connect to internal Mail API", {
                apiUrl: this.apiUrl,
                error,
            });
            throw new AppError(502, ErrorCode.MAIL_DELIVERY_FAILED, "Failed to deliver email via internal Mail API");
        } finally {
            if (timeoutHandle !== undefined) {
                clearTimeout(timeoutHandle);
            }
        }

        if (!response.ok) {
            const responseText = await response.text().catch(() => "");
            this.logger.error("Internal Mail API returned non-2xx status", {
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

        this.logger.info("Email dispatched via HttpMailApiProvider", {
            to: message.to,
            subject: message.subject,
            status: response.status,
        });
    }
}

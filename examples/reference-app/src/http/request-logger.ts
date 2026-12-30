import type { RequestHandler } from "express";
import { getAuthContext, getRequestId } from "../../../../src/express/index.js";
import type { AppLogger } from "../logger/winston-logger.js";

export function createRequestLoggerMiddleware(logger: AppLogger): RequestHandler {
    const httpLogger = logger.child("http");

    return (req, res, next) => {
        if (req.path === "/health") {
            next();
            return;
        }

        const startNs = process.hrtime.bigint();

        res.on("finish", () => {
            const durationMs = Math.max(0, Math.round(Number(process.hrtime.bigint() - startNs) / 1_000_000));
            const path = req.originalUrl || req.url;
            const summary = `${req.method} ${path} ${res.statusCode} ${durationMs}ms`;
            const meta: Record<string, unknown> = {
                requestId: getRequestId(req, res),
            };
            const auth = getAuthContext(req);
            if (auth?.userId) {
                meta.userId = auth.userId;
            }

            if (res.statusCode >= 500) {
                httpLogger.error(summary, meta);
            } else if (res.statusCode >= 400) {
                httpLogger.warn(summary, meta);
            } else {
                httpLogger.info(summary, meta);
            }
        });

        next();
    };
}

import type { CookieOptions, Request, Response } from "express";
import type { RefreshCookieConfig, RefreshTokenConfig } from "../core/config/types.js";
import { AppError, ErrorCode } from "../core/errors/app-error.js";

const MS_PER_DAY = 24 * 60 * 60 * 1000;

export function resolveRefreshCookieConfig(config: RefreshTokenConfig): RefreshCookieConfig {
    if (!config.cookie) {
        throw new AppError(
            500,
            ErrorCode.INTERNAL_SERVER_ERROR,
            'refreshToken.cookie configuration is required when refreshToken.transport is "cookie"',
        );
    }
    if (!config.cookie.name || config.cookie.name.trim().length === 0) {
        throw new AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, "refreshToken.cookie.name must be a non-empty string");
    }
    if (!config.cookie.path || config.cookie.path.trim().length === 0) {
        throw new AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, "refreshToken.cookie.path must be a non-empty string");
    }
    return config.cookie;
}

export function getBaseRefreshCookieOptions(cookieConfig: RefreshCookieConfig): CookieOptions {
    const options: CookieOptions = {
        httpOnly: true,
        secure: cookieConfig.secure,
        sameSite: cookieConfig.sameSite,
        path: cookieConfig.path,
    };

    if (cookieConfig.domain !== undefined) {
        options.domain = cookieConfig.domain;
    }

    return options;
}

export function setRefreshTokenCookie(res: Response, token: string, config: RefreshTokenConfig): void {
    if (config.transport !== "cookie") {
        return;
    }
    const cookieConfig = resolveRefreshCookieConfig(config);
    res.cookie(cookieConfig.name, token, {
        ...getBaseRefreshCookieOptions(cookieConfig),
        maxAge: config.ttlDays * MS_PER_DAY,
    });
}

export function clearRefreshTokenCookie(res: Response, config: RefreshTokenConfig): void {
    if (config.transport !== "cookie") {
        return;
    }
    const cookieConfig = resolveRefreshCookieConfig(config);
    res.clearCookie(cookieConfig.name, getBaseRefreshCookieOptions(cookieConfig));
}

export function readRefreshTokenFromRequest(req: Request, config: RefreshTokenConfig): string | undefined {
    if (config.transport === "cookie") {
        const cookieConfig = resolveRefreshCookieConfig(config);
        const cookies = req.cookies as Record<string, unknown> | undefined;
        const raw = cookies?.[cookieConfig.name];
        return typeof raw === "string" && raw.length > 0 ? raw : undefined;
    }

    const body = req.body as { refreshToken?: unknown } | undefined;
    const raw = body?.refreshToken;
    return typeof raw === "string" && raw.length > 0 ? raw : undefined;
}

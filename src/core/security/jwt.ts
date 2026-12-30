import jwt, { type SignOptions } from "jsonwebtoken";
import type { JwtConfig } from "../config/types.js";
import { AppError, ErrorCode } from "../errors/app-error.js";

export interface AccessTokenPayload {
    sub: string;
    userId: string;
    tv: number;
}

export interface VerifiedAccessToken extends AccessTokenPayload {
    type: "access";
}

function assertNonEmptySecret(config: JwtConfig): void {
    if (!config || typeof config.accessSecret !== "string" || config.accessSecret.trim().length === 0) {
        throw new AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, "JwtConfig.accessSecret must be a non-empty string");
    }
}

function assertNonEmptyExpiresIn(config: JwtConfig): void {
    if (typeof config.accessExpiresIn !== "string" || config.accessExpiresIn.trim().length === 0) {
        throw new AppError(
            500,
            ErrorCode.INTERNAL_SERVER_ERROR,
            "JwtConfig.accessExpiresIn must be a non-empty string",
        );
    }
}

function isTokenExpiredError(error: unknown): boolean {
    return error instanceof jwt.TokenExpiredError || (error instanceof Error && error.name === "TokenExpiredError");
}

function isValidAccessTokenPayload(decoded: unknown): decoded is VerifiedAccessToken {
    if (typeof decoded !== "object" || decoded === null) {
        return false;
    }

    const candidate = decoded as Record<string, unknown>;
    return (
        candidate.type === "access" &&
        typeof candidate.sub === "string" &&
        candidate.sub.length > 0 &&
        typeof candidate.userId === "string" &&
        candidate.userId.length > 0 &&
        typeof candidate.tv === "number" &&
        Number.isInteger(candidate.tv) &&
        candidate.tv >= 0
    );
}

export function signAccessToken(payload: AccessTokenPayload, config: JwtConfig): string {
    assertNonEmptySecret(config);
    assertNonEmptyExpiresIn(config);

    const tokenPayload: VerifiedAccessToken = {
        sub: payload.sub,
        userId: payload.userId,
        tv: payload.tv,
        type: "access",
    };

    return jwt.sign(tokenPayload, config.accessSecret, {
        algorithm: "HS256",
        expiresIn: config.accessExpiresIn as SignOptions["expiresIn"],
    });
}

export function verifyAccessToken(token: string, config: JwtConfig): VerifiedAccessToken {
    assertNonEmptySecret(config);

    let decoded: string | jwt.JwtPayload;
    try {
        decoded = jwt.verify(token, config.accessSecret, {
            algorithms: ["HS256"],
        });
    } catch (error) {
        if (isTokenExpiredError(error)) {
            throw new AppError(401, ErrorCode.AUTH_TOKEN_EXPIRED, "Access token has expired");
        }
        throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, "Invalid access token");
    }

    if (!isValidAccessTokenPayload(decoded)) {
        throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, "Invalid access token payload");
    }

    return {
        sub: decoded.sub,
        userId: decoded.userId,
        tv: decoded.tv,
        type: "access",
    };
}

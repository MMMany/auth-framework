import jwt, { type SignOptions, type VerifyOptions } from "jsonwebtoken";
import type { AsymmetricJwtConfig, Hs256JwtConfig, JwtConfig } from "../config/types.js";
import { AppError, ErrorCode } from "../errors/app-error.js";

export interface AccessTokenPayload {
    sub: string;
    userId: string;
    tv: number;
}

export interface VerifiedAccessToken extends AccessTokenPayload {
    type: "access";
}

type SupportedJwtAlgorithm = "HS256" | "RS256" | "ES256";

const INVALID_ACCESS_TOKEN_MESSAGE = "Invalid access token";

interface DecodedJwtHeader {
    alg?: unknown;
    kid?: unknown;
}

function isAsymmetricJwtConfig(config: JwtConfig): config is AsymmetricJwtConfig {
    return config.algorithm === "RS256" || config.algorithm === "ES256";
}

function getExpectedAlgorithm(config: JwtConfig): SupportedJwtAlgorithm {
    if (isAsymmetricJwtConfig(config)) {
        return config.algorithm;
    }
    if (config.algorithm !== undefined && config.algorithm !== "HS256") {
        throw new AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, "Unsupported JwtConfig.algorithm");
    }
    return "HS256";
}

function assertNonEmptyString(value: unknown, fieldName: string): string {
    if (typeof value !== "string" || value.trim().length === 0) {
        throw new AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, `${fieldName} must be a non-empty string`);
    }
    return value;
}

function assertSignConfig(config: JwtConfig): { algorithm: SupportedJwtAlgorithm; signingKey: string } {
    if (!config) {
        throw new AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, "JwtConfig must be provided");
    }
    const algorithm = getExpectedAlgorithm(config);
    assertNonEmptyString(config.accessExpiresIn, "JwtConfig.accessExpiresIn");

    const signingKey = isAsymmetricJwtConfig(config)
        ? assertNonEmptyString(config.privateKey, "JwtConfig.privateKey")
        : assertNonEmptyString(config.accessSecret, "JwtConfig.accessSecret");

    return { algorithm, signingKey };
}

function assertVerifyConfig(config: JwtConfig): SupportedJwtAlgorithm {
    if (!config) {
        throw new AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, "JwtConfig must be provided");
    }
    const algorithm = getExpectedAlgorithm(config);

    if (isAsymmetricJwtConfig(config)) {
        assertNonEmptyString(config.publicKey, "JwtConfig.publicKey");
    } else {
        assertNonEmptyString(config.accessSecret, "JwtConfig.accessSecret");
    }
    return algorithm;
}

function parseJwtHeader(token: string): { alg: string; kid?: string } | null {
    if (typeof token !== "string") {
        return null;
    }
    const parts = token.split(".");
    if (parts.length !== 3 || parts[0].length === 0 || parts[1].length === 0) {
        return null;
    }

    try {
        const raw = Buffer.from(parts[0], "base64url").toString("utf8");
        const parsed = JSON.parse(raw) as DecodedJwtHeader;
        if (typeof parsed !== "object" || parsed === null || typeof parsed.alg !== "string") {
            return null;
        }
        const kid = typeof parsed.kid === "string" && parsed.kid.length > 0 ? parsed.kid : undefined;
        return { alg: parsed.alg, kid };
    } catch {
        return null;
    }
}

function deduplicateNonEmptyKeys(keys: readonly string[]): string[] {
    const result: string[] = [];
    const seen = new Set<string>();
    for (const key of keys) {
        if (typeof key === "string" && key.trim().length > 0 && !seen.has(key)) {
            seen.add(key);
            result.push(key);
        }
    }
    return result;
}

function resolveKeyFromMap(
    primaryKey: string,
    primaryKid: string | undefined,
    keyMap: Readonly<Record<string, string>>,
    headerKid: string | undefined,
): string[] {
    if (headerKid !== undefined) {
        if (Object.hasOwn(keyMap, headerKid)) {
            return deduplicateNonEmptyKeys([keyMap[headerKid]]);
        }
        if (primaryKid === headerKid) {
            return [primaryKey];
        }
        return [];
    }

    return deduplicateNonEmptyKeys([primaryKey, ...Object.values(keyMap)]);
}

function resolveAsymmetricVerificationKeys(config: AsymmetricJwtConfig, headerKid: string | undefined): string[] {
    if (config.verificationKeys) {
        return resolveKeyFromMap(config.publicKey, config.kid, config.verificationKeys, headerKid);
    }
    if (headerKid !== undefined && config.kid !== undefined && headerKid !== config.kid) {
        return [];
    }
    return [config.publicKey];
}

function resolveHs256VerificationKeys(config: Hs256JwtConfig, headerKid: string | undefined): string[] {
    const extra = config.verificationSecrets;
    if (!extra) {
        if (headerKid !== undefined && config.kid !== undefined && headerKid !== config.kid) {
            return [];
        }
        return [config.accessSecret];
    }

    if (Array.isArray(extra)) {
        return deduplicateNonEmptyKeys([config.accessSecret, ...extra]);
    }

    return resolveKeyFromMap(config.accessSecret, config.kid, extra as Readonly<Record<string, string>>, headerKid);
}

function resolveVerificationKeys(config: JwtConfig, headerKid: string | undefined): string[] {
    if (isAsymmetricJwtConfig(config)) {
        return resolveAsymmetricVerificationKeys(config, headerKid);
    }
    return resolveHs256VerificationKeys(config, headerKid);
}

function buildSignOptions(config: JwtConfig, algorithm: SupportedJwtAlgorithm): SignOptions {
    const options: SignOptions = {
        algorithm,
        expiresIn: config.accessExpiresIn as SignOptions["expiresIn"],
    };

    if (typeof config.kid === "string" && config.kid.trim().length > 0) {
        options.keyid = config.kid;
    }
    if (typeof config.issuer === "string" && config.issuer.trim().length > 0) {
        options.issuer = config.issuer;
    }
    if (typeof config.audience === "string" && config.audience.trim().length > 0) {
        options.audience = config.audience;
    } else if (Array.isArray(config.audience) && config.audience.length > 0) {
        options.audience = [...config.audience];
    }

    return options;
}

function buildVerifyOptions(config: JwtConfig, algorithm: SupportedJwtAlgorithm): VerifyOptions {
    const options: VerifyOptions = {
        algorithms: [algorithm],
    };

    if (typeof config.issuer === "string" && config.issuer.trim().length > 0) {
        options.issuer = config.issuer;
    }
    if (typeof config.audience === "string" && config.audience.trim().length > 0) {
        options.audience = config.audience;
    } else if (Array.isArray(config.audience) && config.audience.length > 0) {
        options.audience = [config.audience[0], ...config.audience.slice(1)];
    }

    return options;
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
    const { algorithm, signingKey } = assertSignConfig(config);

    const tokenPayload: VerifiedAccessToken = {
        sub: payload.sub,
        userId: payload.userId,
        tv: payload.tv,
        type: "access",
    };

    return jwt.sign(tokenPayload, signingKey, buildSignOptions(config, algorithm));
}

export function verifyAccessToken(token: string, config: JwtConfig): VerifiedAccessToken {
    const expectedAlgorithm = assertVerifyConfig(config);

    const header = parseJwtHeader(token);
    if (!header || header.alg !== expectedAlgorithm) {
        throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, INVALID_ACCESS_TOKEN_MESSAGE);
    }

    const candidateKeys = resolveVerificationKeys(config, header.kid);
    if (candidateKeys.length === 0) {
        throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, INVALID_ACCESS_TOKEN_MESSAGE);
    }

    const verifyOptions = buildVerifyOptions(config, expectedAlgorithm);
    let decoded: string | jwt.JwtPayload | undefined;

    for (const key of candidateKeys) {
        try {
            decoded = jwt.verify(token, key, verifyOptions);
            break;
        } catch (error) {
            if (isTokenExpiredError(error)) {
                throw new AppError(401, ErrorCode.AUTH_TOKEN_EXPIRED, "Access token has expired");
            }
        }
    }

    if (decoded === undefined) {
        throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, INVALID_ACCESS_TOKEN_MESSAGE);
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

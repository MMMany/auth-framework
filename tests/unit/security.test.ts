import { generateKeyPairSync } from "node:crypto";
import jwt from "jsonwebtoken";
import { describe, it, expect } from "vitest";
import {
    AppError,
    ErrorCode,
    generateRandomToken,
    hashPassword,
    sha256Hex,
    signAccessToken,
    verifyAccessToken,
    verifyPassword,
    type JwtConfig,
} from "../../src/core/index.js";

describe("password & hash utilities", () => {
    it("hashes with scrypt and verifies matching password while rejecting wrong or malformed hashes", async () => {
        const hashed = await hashPassword("P@ssword123!");
        expect(hashed).toMatch(/^scrypt\$16384\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
        expect(await verifyPassword("P@ssword123!", hashed)).toBe(true);
        expect(await verifyPassword("wrong", hashed)).toBe(false);
        expect(await verifyPassword("P@ssword123!", "not-a-valid-hash")).toBe(false);
    });

    it("produces unique salt per hash, deterministic sha256Hex, and random URL-safe tokens", async () => {
        const h1 = await hashPassword("SamePass123");
        const h2 = await hashPassword("SamePass123");
        expect(h1).not.toBe(h2);

        const digest = sha256Hex("abc");
        expect(digest).toBe(sha256Hex("abc"));
        expect(digest).toMatch(/^[0-9a-f]{64}$/);
        expect(digest).not.toBe(sha256Hex("abcd"));

        const token1 = generateRandomToken(32);
        const token2 = generateRandomToken(32);
        expect(token1.length).toBeGreaterThanOrEqual(40);
        expect(token1).not.toBe(token2);
        expect(token1).toMatch(/^[A-Za-z0-9_-]+$/);
    });
});

describe("JWT multi-key rotation, asymmetric algorithms, and claim enforcement", () => {
    const samplePayload = { sub: "user-1", userId: "alice", tv: 1 };

    it("supports HS256 key rotation via verificationSecrets array and kid record", () => {
        const oldSecret = "old-hs256-secret-at-least-32-bytes-long";
        const newSecret = "new-hs256-secret-at-least-32-bytes-long";

        // Array-based rotation (no kid)
        const oldToken = signAccessToken(samplePayload, {
            accessSecret: oldSecret,
            accessExpiresIn: "15m",
        });
        const rotatedArrayConfig: JwtConfig = {
            accessSecret: newSecret,
            accessExpiresIn: "15m",
            verificationSecrets: [oldSecret],
        };
        expect(verifyAccessToken(oldToken, rotatedArrayConfig)).toEqual({
            ...samplePayload,
            type: "access",
        });

        // kid-keyed map rotation
        const oldKidToken = signAccessToken(samplePayload, {
            accessSecret: oldSecret,
            accessExpiresIn: "15m",
            kid: "k1",
        });
        const newKidToken = signAccessToken(samplePayload, {
            accessSecret: newSecret,
            accessExpiresIn: "15m",
            kid: "k2",
        });
        const rotatedMapConfig: JwtConfig = {
            accessSecret: newSecret,
            accessExpiresIn: "15m",
            kid: "k2",
            verificationSecrets: {
                k1: oldSecret,
                k2: newSecret,
            },
        };
        expect(verifyAccessToken(oldKidToken, rotatedMapConfig)).toEqual({
            ...samplePayload,
            type: "access",
        });
        expect(verifyAccessToken(newKidToken, rotatedMapConfig)).toEqual({
            ...samplePayload,
            type: "access",
        });

        // Unknown kid fails with AUTH_TOKEN_INVALID
        const unknownKidToken = signAccessToken(samplePayload, {
            accessSecret: newSecret,
            accessExpiresIn: "15m",
            kid: "k-unknown",
        });
        expect(() => verifyAccessToken(unknownKidToken, rotatedMapConfig)).toThrowError(AppError);
        try {
            verifyAccessToken(unknownKidToken, rotatedMapConfig);
        } catch (err) {
            expect((err as AppError).statusCode).toBe(401);
            expect((err as AppError).code).toBe(ErrorCode.AUTH_TOKEN_INVALID);
        }
    });

    it("supports RS256 and ES256 asymmetric signing/verification with key rotation", () => {
        const rsa1 = generateKeyPairSync("rsa", {
            modulusLength: 2048,
            publicKeyEncoding: { type: "spki", format: "pem" },
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });
        const rsa2 = generateKeyPairSync("rsa", {
            modulusLength: 2048,
            publicKeyEncoding: { type: "spki", format: "pem" },
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });

        const rsaOldToken = signAccessToken(samplePayload, {
            algorithm: "RS256",
            privateKey: rsa1.privateKey,
            publicKey: rsa1.publicKey,
            accessExpiresIn: "15m",
            kid: "rsa-1",
        });
        const rsaRotatedConfig: JwtConfig = {
            algorithm: "RS256",
            privateKey: rsa2.privateKey,
            publicKey: rsa2.publicKey,
            accessExpiresIn: "15m",
            kid: "rsa-2",
            verificationKeys: {
                "rsa-1": rsa1.publicKey,
                "rsa-2": rsa2.publicKey,
            },
        };
        expect(verifyAccessToken(rsaOldToken, rsaRotatedConfig)).toEqual({
            ...samplePayload,
            type: "access",
        });

        const rsaNewToken = signAccessToken(samplePayload, rsaRotatedConfig);
        expect(verifyAccessToken(rsaNewToken, rsaRotatedConfig)).toEqual({
            ...samplePayload,
            type: "access",
        });

        // ES256
        const ec = generateKeyPairSync("ec", {
            namedCurve: "P-256",
            publicKeyEncoding: { type: "spki", format: "pem" },
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });
        const esConfig: JwtConfig = {
            algorithm: "ES256",
            privateKey: ec.privateKey,
            publicKey: ec.publicKey,
            accessExpiresIn: "15m",
            kid: "ec-1",
        };
        const esToken = signAccessToken(samplePayload, esConfig);
        expect(verifyAccessToken(esToken, esConfig)).toEqual({
            ...samplePayload,
            type: "access",
        });
    });

    it("prevents algorithm confusion (HS256 token against RS256 verifier and alg:none)", () => {
        const rsa = generateKeyPairSync("rsa", {
            modulusLength: 2048,
            publicKeyEncoding: { type: "spki", format: "pem" },
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });

        const rsaConfig: JwtConfig = {
            algorithm: "RS256",
            privateKey: rsa.privateKey,
            publicKey: rsa.publicKey,
            accessExpiresIn: "15m",
        };

        // Classic algorithm confusion attack: sign HS256 using the RSA public key as HMAC secret
        const confusedToken = jwt.sign({ ...samplePayload, type: "access" }, rsa.publicKey, {
            algorithm: "HS256",
            expiresIn: "15m",
        });

        expect(() => verifyAccessToken(confusedToken, rsaConfig)).toThrowError(
            expect.objectContaining({ statusCode: 401, code: ErrorCode.AUTH_TOKEN_INVALID }),
        );

        // Unsigned alg:none token
        const noneHeader = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
        const nonePayload = Buffer.from(
            JSON.stringify({ ...samplePayload, type: "access", exp: Math.floor(Date.now() / 1000) + 600 }),
        ).toString("base64url");
        const noneToken = `${noneHeader}.${nonePayload}.`;

        expect(() => verifyAccessToken(noneToken, rsaConfig)).toThrowError(
            expect.objectContaining({ statusCode: 401, code: ErrorCode.AUTH_TOKEN_INVALID }),
        );
        expect(() =>
            verifyAccessToken(noneToken, {
                accessSecret: "hs256-secret-at-least-32-characters-long",
                accessExpiresIn: "15m",
            }),
        ).toThrowError(expect.objectContaining({ statusCode: 401, code: ErrorCode.AUTH_TOKEN_INVALID }));
    });

    it("enforces optional issuer and audience claims on verification", () => {
        const secret = "claims-hs256-secret-at-least-32-chars";
        const baseConfig: JwtConfig = {
            accessSecret: secret,
            accessExpiresIn: "15m",
            issuer: "auth-service",
            audience: ["web-portal", "admin-console"],
        };

        const token = signAccessToken(samplePayload, baseConfig);
        expect(verifyAccessToken(token, baseConfig)).toEqual({
            ...samplePayload,
            type: "access",
        });

        // Single audience match against array aud in token
        expect(
            verifyAccessToken(token, {
                accessSecret: secret,
                accessExpiresIn: "15m",
                issuer: "auth-service",
                audience: "web-portal",
            }),
        ).toEqual({ ...samplePayload, type: "access" });

        // Mismatched issuer -> 401 AUTH_TOKEN_INVALID
        expect(() =>
            verifyAccessToken(token, {
                accessSecret: secret,
                accessExpiresIn: "15m",
                issuer: "other-service",
                audience: "web-portal",
            }),
        ).toThrowError(expect.objectContaining({ statusCode: 401, code: ErrorCode.AUTH_TOKEN_INVALID }));

        // Mismatched audience -> 401 AUTH_TOKEN_INVALID
        expect(() =>
            verifyAccessToken(token, {
                accessSecret: secret,
                accessExpiresIn: "15m",
                issuer: "auth-service",
                audience: "mobile-app",
            }),
        ).toThrowError(expect.objectContaining({ statusCode: 401, code: ErrorCode.AUTH_TOKEN_INVALID }));
    });
});

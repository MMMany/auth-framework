import { Writable } from "node:stream";
import express from "express";
import jwt from "jsonwebtoken";
import mongoose from "mongoose";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { createApp } from "../../examples/reference-app/src/app.js";
import { loadEnv, type AppEnv } from "../../examples/reference-app/src/config/env.js";
import { createRequestLoggerMiddleware } from "../../examples/reference-app/src/http/request-logger.js";
import { createLogger } from "../../examples/reference-app/src/logger/winston-logger.js";
import { AppError, ErrorCode } from "../../src/core/index.js";
import {
    createErrorHandler,
    getValidated,
    notFoundHandler,
    requestIdMiddleware,
    sendSerializedSuccess,
    validateRequest,
} from "../../src/express/index.js";
import { createMongooseErrorMapper } from "../../src/mongoose/index.js";

function createMemoryStream() {
    const chunks: string[] = [];
    const stream = new Writable({
        write(chunk, _encoding, callback) {
            chunks.push(chunk.toString("utf8"));
            callback();
        },
    });
    return {
        stream,
        getOutput: () => chunks.join(""),
        getLines: () =>
            chunks
                .join("")
                .split("\n")
                .filter((line) => line.length > 0),
    };
}

function makeTestEnv(overrides: Record<string, string | undefined> = {}): AppEnv {
    return loadEnv({
        NODE_ENV: "test",
        PORT: "3000",
        MONGODB_URI: "mongodb://localhost:27017/auth_test",
        JWT_ACCESS_SECRET: "a".repeat(32),
        MAIL_FIXED_DOMAIN: "corp.internal",
        ENABLE_SWAGGER: "true",
        ...overrides,
    });
}

describe("App core middleware, HTTP request logger & OpenAPI", () => {
    it("returns standard envelope and security headers on GET /health and skips HTTP request log for /health", async () => {
        const capture = createMemoryStream();
        const env = makeTestEnv();
        const logger = createLogger({
            nodeEnv: "production",
            logLevel: "debug",
            stream: capture.stream,
        });
        const app = createApp({ env, logger });

        const res = await request(app).get("/health");

        expect(res.status).toBe(200);
        expect(res.headers["x-request-id"]).toBeDefined();
        expect(res.headers["x-content-type-options"]).toBe("nosniff");
        expect(res.body).toMatchObject({
            success: true,
            data: {
                status: "ok",
            },
            meta: {
                requestId: res.headers["x-request-id"],
            },
        });
        expect(capture.getLines()).toHaveLength(0);
    });

    it("preserves valid incoming x-request-id header and replaces invalid ones", async () => {
        const env = makeTestEnv();
        const app = createApp({ env });

        const customId = "req-trace-abc-123";
        const res1 = await request(app).get("/health").set("x-request-id", customId);
        expect(res1.headers["x-request-id"]).toBe(customId);
        expect(res1.body.meta.requestId).toBe(customId);

        const tooLongId = "x".repeat(200);
        const res2 = await request(app).get("/health").set("x-request-id", tooLongId);
        expect(res2.headers["x-request-id"]).toBeDefined();
        expect(res2.headers["x-request-id"]).not.toBe(tooLongId);
    });

    it("serves /api-docs.json with valid OpenAPI 3.x when ENABLE_SWAGGER=true and returns 404 when false", async () => {
        const appWithSwagger = createApp({ env: makeTestEnv({ ENABLE_SWAGGER: "true" }) });
        const enabledRes = await request(appWithSwagger).get("/api-docs.json");

        expect(enabledRes.status).toBe(200);
        expect(enabledRes.body.openapi).toMatch(/^3\./);
        expect(enabledRes.body.paths?.["/health"]).toBeDefined();
        expect(enabledRes.body.components?.securitySchemes?.BearerAuth).toMatchObject({
            type: "http",
            scheme: "bearer",
        });

        const appWithoutSwagger = createApp({ env: makeTestEnv({ ENABLE_SWAGGER: "false" }) });
        const disabledRes = await request(appWithoutSwagger).get("/api-docs.json");

        expect(disabledRes.status).toBe(404);
        expect(disabledRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.NOT_FOUND },
        });
    });

    it("returns standard error envelope and emits [W][http] log line for unknown routes", async () => {
        const capture = createMemoryStream();
        const env = makeTestEnv();
        const logger = createLogger({
            nodeEnv: "production",
            logLevel: "debug",
            stream: capture.stream,
        });
        const app = createApp({ env, logger });

        const res = await request(app).get("/api/v1/does-not-exist");

        expect(res.status).toBe(404);
        expect(res.headers["x-request-id"]).toBeDefined();
        expect(res.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.NOT_FOUND,
            },
            meta: {
                requestId: res.headers["x-request-id"],
            },
        });

        const lines = capture.getLines();
        const httpLine = lines.find((line) => line.includes("[W][http]"));
        expect(httpLine).toBeDefined();
        expect(httpLine).toContain("GET /api/v1/does-not-exist 404");
        expect(httpLine).toContain(res.headers["x-request-id"]);
    });

    it("attaches x-request-id, meta.requestId, and emits [W][http] log when malformed JSON is sent to createApp()", async () => {
        const capture = createMemoryStream();
        const env = makeTestEnv();
        const logger = createLogger({
            nodeEnv: "production",
            logLevel: "debug",
            stream: capture.stream,
        });
        const app = createApp({ env, logger });

        const res = await request(app).post("/api/v1/any").set("Content-Type", "application/json").send('{"broken":');

        expect(res.status).toBe(400);
        expect(res.headers["x-request-id"]).toBeDefined();
        expect(res.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.VALIDATION_ERROR,
            },
            meta: {
                requestId: res.headers["x-request-id"],
            },
        });

        const httpLine = capture.getLines().find((line) => line.includes("[W][http]"));
        expect(httpLine).toBeDefined();
        expect(httpLine).toContain("POST /api/v1/any 400");
        expect(httpLine).toContain(res.headers["x-request-id"]);
    });

    it("returns 413 VALIDATION_ERROR with requestId and [W][http] log when JSON payload exceeds 1mb limit on createApp()", async () => {
        const capture = createMemoryStream();
        const env = makeTestEnv();
        const logger = createLogger({
            nodeEnv: "production",
            logLevel: "debug",
            stream: capture.stream,
        });
        const app = createApp({ env, logger });
        const oversizedPayload = JSON.stringify({ data: "a".repeat(1_100_000) });

        const res = await request(app)
            .post("/api/v1/any")
            .set("Content-Type", "application/json")
            .send(oversizedPayload);

        expect(res.status).toBe(413);
        expect(res.headers["x-request-id"]).toBeDefined();
        expect(res.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.VALIDATION_ERROR,
                message: "Request payload too large",
            },
            meta: {
                requestId: res.headers["x-request-id"],
            },
        });

        const httpLine = capture.getLines().find((line) => line.includes("[W][http]"));
        expect(httpLine).toBeDefined();
        expect(httpLine).toContain("POST /api/v1/any 413");
        expect(httpLine).toContain(res.headers["x-request-id"]);
    });
});

describe("validateRequest middleware", () => {
    function createValidationTestApp() {
        const logger = createLogger({ nodeEnv: "test" });
        const app = express();
        app.use(express.json());
        app.use(requestIdMiddleware);

        const bodySchema = z.object({
            name: z.string().trim().min(2),
            count: z.coerce.number().int().positive(),
        });
        const querySchema = z.object({
            page: z.coerce.number().int().min(1).default(1),
            tag: z.string().min(1).optional(),
        });
        const paramsSchema = z.object({
            id: z.string().regex(/^\d+$/),
        });

        app.post(
            "/items/:id",
            validateRequest({ body: bodySchema, query: querySchema, params: paramsSchema }),
            (req, res) => {
                sendSerializedSuccess(res, {
                    validated: getValidated(req),
                    body: req.body,
                });
            },
        );

        app.use(notFoundHandler);
        app.use(createErrorHandler(logger));
        return app;
    }

    it("attaches parsed body, query, and params onto req.validated without reassigning Express 5 req.query", async () => {
        const app = createValidationTestApp();

        const res = await request(app).post("/items/42?page=3&tag=core").send({ name: "  Widget  ", count: "7" });

        expect(res.status).toBe(200);
        expect(res.body).toMatchObject({
            success: true,
            data: {
                validated: {
                    params: { id: "42" },
                    query: { page: 3, tag: "core" },
                    body: { name: "Widget", count: 7 },
                },
                body: { name: "Widget", count: 7 },
            },
        });
    });

    it("returns 400 VALIDATION_ERROR with details on invalid body or query", async () => {
        const app = createValidationTestApp();

        const badBodyRes = await request(app).post("/items/42").send({ name: "a", count: -1 });
        expect(badBodyRes.status).toBe(400);
        expect(badBodyRes.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.VALIDATION_ERROR,
            },
        });
        expect(Array.isArray(badBodyRes.body.error.details)).toBe(true);
        expect(badBodyRes.body.error.details.length).toBeGreaterThanOrEqual(2);

        const badQueryRes = await request(app).post("/items/42?page=0").send({ name: "Widget", count: 1 });
        expect(badQueryRes.status).toBe(400);
        expect(badQueryRes.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.VALIDATION_ERROR,
            },
        });
        expect(Array.isArray(badQueryRes.body.error.details)).toBe(true);
        expect(badQueryRes.body.error.details.length).toBeGreaterThanOrEqual(1);
    });
});

describe("errorHandler middleware", () => {
    function createErrorTestApp(_nodeEnv: AppEnv["NODE_ENV"] = "production") {
        const capture = createMemoryStream();
        const logger = createLogger({
            nodeEnv: "production",
            logLevel: "debug",
            stream: capture.stream,
        });
        const app = express();
        app.use(express.json());
        app.use(requestIdMiddleware);
        app.use(createRequestLoggerMiddleware(logger));

        app.get("/err/app", () => {
            throw new AppError(403, ErrorCode.AUTH_FORBIDDEN, "Permission denied", {
                required: "users:read",
            });
        });

        app.get("/err/zod", () => {
            z.object({ userId: z.string().min(3) }).parse({ userId: "a" });
        });

        app.get("/err/duplicate", () => {
            const dupErr = Object.assign(new Error("E11000 duplicate key error"), {
                code: 11000,
                keyPattern: { userId: 1 },
            });
            throw dupErr;
        });

        app.get("/err/cast", () => {
            throw new mongoose.Error.CastError("ObjectId", "invalid-id", "_id");
        });

        app.post("/err/json", (req, res) => {
            sendSerializedSuccess(res, { body: req.body });
        });

        app.get("/err/unexpected", () => {
            throw new Error("Sensitive DB connection string leak");
        });

        app.get("/err/jwt-expired", () => {
            throw new jwt.TokenExpiredError("jwt expired", new Date());
        });

        app.get("/err/jwt-invalid", () => {
            throw new jwt.JsonWebTokenError("invalid signature");
        });

        app.get("/err/jwt-nbf", () => {
            throw new jwt.NotBeforeError("jwt not active", new Date());
        });

        app.use(notFoundHandler);
        app.use(createErrorHandler({ logger, errorMappers: [createMongooseErrorMapper()] }));
        return { app, capture };
    }

    it('formats AppError cleanly and logs via logger.child("error")', async () => {
        const { app, capture } = createErrorTestApp("production");

        const res = await request(app).get("/err/app");

        expect(res.status).toBe(403);
        expect(res.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.AUTH_FORBIDDEN,
                message: "Permission denied",
                details: { required: "users:read" },
            },
            meta: {
                requestId: res.headers["x-request-id"],
            },
        });
        expect(capture.getOutput()).toContain("[W][error]");
    });

    it("formats ZodError as 400 VALIDATION_ERROR with details", async () => {
        const { app, capture } = createErrorTestApp("production");

        const res = await request(app).get("/err/zod");

        expect(res.status).toBe(400);
        expect(res.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.VALIDATION_ERROR,
            },
        });
        expect(Array.isArray(res.body.error.details)).toBe(true);
        expect(capture.getOutput()).toContain("[W][error]");
    });

    it("formats Mongoose duplicate key (11000) as 409 CONFLICT", async () => {
        const { app, capture } = createErrorTestApp("production");

        const res = await request(app).get("/err/duplicate");

        expect(res.status).toBe(409);
        expect(res.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.CONFLICT,
            },
        });
        expect(capture.getOutput()).toContain("[W][error]");
    });

    it("formats Mongoose CastError as 400 INVALID_ID", async () => {
        const { app, capture } = createErrorTestApp("production");

        const res = await request(app).get("/err/cast");

        expect(res.status).toBe(400);
        expect(res.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.INVALID_ID,
            },
        });
        expect(capture.getOutput()).toContain("[W][error]");
    });

    it("formats malformed JSON body SyntaxError as 400 VALIDATION_ERROR", async () => {
        const { app } = createErrorTestApp("production");

        const res = await request(app).post("/err/json").set("Content-Type", "application/json").send('{"broken":');

        expect(res.status).toBe(400);
        expect(res.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.VALIDATION_ERROR,
            },
        });
    });

    it("formats unexpected Error as 500 INTERNAL_SERVER_ERROR without leaking internal message or stack in production and logs [E][error] & [E][http]", async () => {
        const { app, capture } = createErrorTestApp("production");

        const res = await request(app).get("/err/unexpected");

        expect(res.status).toBe(500);
        expect(res.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.INTERNAL_SERVER_ERROR,
                message: "Internal server error",
            },
            meta: {
                requestId: res.headers["x-request-id"],
            },
        });
        expect(JSON.stringify(res.body)).not.toContain("Sensitive DB connection string leak");
        expect(res.body.error.stack).toBeUndefined();
        expect(capture.getOutput()).toContain("[E][error]");
        expect(capture.getOutput()).toContain("[E][http]");
    });

    it("formats JWT TokenExpiredError as 401 AUTH_TOKEN_EXPIRED and JsonWebTokenError/NotBeforeError as 401 AUTH_TOKEN_INVALID", async () => {
        const { app } = createErrorTestApp("production");

        const expiredRes = await request(app).get("/err/jwt-expired");
        expect(expiredRes.status).toBe(401);
        expect(expiredRes.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.AUTH_TOKEN_EXPIRED,
            },
        });

        const invalidRes = await request(app).get("/err/jwt-invalid");
        expect(invalidRes.status).toBe(401);
        expect(invalidRes.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.AUTH_TOKEN_INVALID,
            },
        });

        const nbfRes = await request(app).get("/err/jwt-nbf");
        expect(nbfRes.status).toBe(401);
        expect(nbfRes.body).toMatchObject({
            success: false,
            error: {
                code: ErrorCode.AUTH_TOKEN_INVALID,
            },
        });
    });
});

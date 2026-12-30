import { Writable } from "node:stream";
import { describe, it, expect } from "vitest";
import { createLogger } from "../../examples/reference-app/src/logger/winston-logger.js";
import { redactSensitiveData } from "../../src/core/index.js";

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

// eslint-disable-next-line no-control-regex -- Strip ANSI escape sequences in logger output tests
const ANSI_ESCAPE_RE = /\x1b\[/;

describe("redactSensitiveData", () => {
    it("redacts sensitive keys recursively case-insensitively and preserves Date, RegExp, Error, and circular safety", () => {
        const created = new Date("2026-12-30T00:00:00.000Z");
        const pattern = /^auth-/i;
        const err = new Error("boom");
        const payload: Record<string, unknown> = {
            userId: "jdoe",
            password: "plain-password",
            NewPassword: "new-password",
            currentPassword: "cur-password",
            passwordHash: "scrypt$hash",
            refreshToken: "rt-val",
            accessToken: "at-val",
            TOKEN: "tok-val",
            Authorization: "Bearer xyz",
            cookie: "refresh_token=abc",
            clientSecret: "keep-unless-exact",
            secret: "top-secret",
            apiKey: "key-123",
            created,
            pattern,
            err,
            nested: {
                RefreshToken: "nested-rt",
                safe: "ok",
            },
        };
        payload.self = payload;

        const redacted = redactSensitiveData(payload) as Record<string, unknown>;
        expect(redacted.userId).toBe("jdoe");
        expect(redacted.password).toBe("[REDACTED]");
        expect(redacted.NewPassword).toBe("[REDACTED]");
        expect(redacted.currentPassword).toBe("[REDACTED]");
        expect(redacted.passwordHash).toBe("[REDACTED]");
        expect(redacted.refreshToken).toBe("[REDACTED]");
        expect(redacted.accessToken).toBe("[REDACTED]");
        expect(redacted.TOKEN).toBe("[REDACTED]");
        expect(redacted.Authorization).toBe("[REDACTED]");
        expect(redacted.cookie).toBe("[REDACTED]");
        expect(redacted.secret).toBe("[REDACTED]");
        expect(redacted.apiKey).toBe("[REDACTED]");
        expect(redacted.created).toBe(created);
        expect(redacted.pattern).toBe(pattern);
        expect(redacted.err).toBe(err);
        expect((redacted.nested as Record<string, unknown>).RefreshToken).toBe("[REDACTED]");
        expect((redacted.nested as Record<string, unknown>).safe).toBe("ok");
        expect(redacted.self).toBe("[Circular]");
    });
});

describe("Winston Console AppLogger", () => {
    it("formats prefix as [YYYY-MM-DD HH:mm:ss.SSS][I|D|W|E][module] with default app module and child(module)", () => {
        const capture = createMemoryStream();
        const root = createLogger({
            nodeEnv: "production",
            logLevel: "debug",
            stream: capture.stream,
        });

        root.info("ready");
        root.debug("trace");
        root.child("auth").warn("denied", { userId: "jdoe" });
        root.child("error").error("failed");

        const lines = capture.getLines();
        expect(lines).toHaveLength(4);
        expect(lines[0]).toMatch(/^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\]\[I\]\[app\] ready$/);
        expect(lines[1]).toMatch(/^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\]\[D\]\[app\] trace$/);
        expect(lines[2]).toMatch(
            /^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\]\[W\]\[auth\] denied \{ userId: 'jdoe' \}$/,
        );
        expect(lines[3]).toMatch(/^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\]\[E\]\[error\] failed$/);
        expect(root.raw).toBeDefined();
    });

    it("enables ANSI colorize in development and test (when logLevel overridden), and strips ANSI + uses compact single-line in stage and production", () => {
        const devCapture = createMemoryStream();
        const devLogger = createLogger({ nodeEnv: "development", stream: devCapture.stream });
        devLogger.info("dev check", { a: 1, b: { c: 2, d: "hello" } });
        expect(devCapture.getOutput()).toMatch(ANSI_ESCAPE_RE);

        const testCapture = createMemoryStream();
        const testLogger = createLogger({ nodeEnv: "test", logLevel: "debug", stream: testCapture.stream });
        testLogger.debug("test check", { count: 42 });
        expect(testCapture.getOutput()).toMatch(ANSI_ESCAPE_RE);

        for (const env of ["stage", "production"] as const) {
            const capture = createMemoryStream();
            const logger = createLogger({ nodeEnv: env, stream: capture.stream });
            logger.debug("should be filtered at default info level");
            logger.info("payload", {
                userId: "jdoe",
                nested: {
                    first: "alpha",
                    second: "beta",
                    third: "gamma",
                    fourth: "delta",
                    fifth: "epsilon",
                },
            });

            const output = capture.getOutput();
            expect(output).not.toMatch(ANSI_ESCAPE_RE);
            expect(output).not.toContain("should be filtered");
            const lines = capture.getLines();
            expect(lines).toHaveLength(1);
            expect(lines[0]).toContain("userId: 'jdoe'");
            expect(lines[0]).toContain("fifth: 'epsilon'");
        }
    });

    it("supports console.log-style variadic args, standalone object, Error stack, circular reference safety, and recursive [REDACTED] masking", () => {
        const capture = createMemoryStream();
        const logger = createLogger({ nodeEnv: "production", stream: capture.stream });

        const obj: Record<string, unknown> = {
            userId: "jdoe",
            password: "secret-password",
            nested: { refreshToken: "secret-rt", apiKey: "secret-key" },
        };
        obj.self = obj;

        logger.info(obj);
        const err = new Error("something went wrong");
        logger.error("unhandled error", err, { authorization: "Bearer abc" });

        const output = capture.getOutput();
        expect(output).toContain("userId: 'jdoe'");
        expect(output).toContain("password: '[REDACTED]'");
        expect(output).toContain("refreshToken: '[REDACTED]'");
        expect(output).toContain("apiKey: '[REDACTED]'");
        expect(output).toContain("authorization: '[REDACTED]'");
        expect(output).not.toContain("secret-password");
        expect(output).not.toContain("secret-rt");
        expect(output).not.toContain("secret-key");
        expect(output).not.toContain("Bearer abc");
        expect(output).toContain("[Circular]");
        expect(output).toContain("something went wrong");
        expect(output).toContain("Error: something went wrong");
    });

    it("defaults to silent in test environment unless LOG_LEVEL is explicitly set", () => {
        const silentCapture = createMemoryStream();
        const silentLogger = createLogger({ nodeEnv: "test", stream: silentCapture.stream });
        silentLogger.error("should not emit");
        silentLogger.info("should not emit");
        expect(silentCapture.getOutput()).toBe("");

        const activeCapture = createMemoryStream();
        const activeLogger = createLogger({
            nodeEnv: "test",
            logLevel: "debug",
            stream: activeCapture.stream,
        });
        activeLogger.debug("visible now");
        expect(activeCapture.getOutput()).toContain("visible now");
    });
});

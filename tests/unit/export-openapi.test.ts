import os from "node:os";
import path from "node:path";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
    DEFAULT_OPENAPI_OUTPUT_PATH,
    exportOpenApiDocument,
    parseExportOpenApiCliArgs,
} from "../../examples/reference-app/src/scripts/export-openapi.js";

describe("export-openapi script", () => {
    it("parses CLI --out / --out= args and defaults to docs/github-pages/openapi.json", () => {
        expect(parseExportOpenApiCliArgs([])).toEqual({
            outputPath: DEFAULT_OPENAPI_OUTPUT_PATH,
        });
        expect(parseExportOpenApiCliArgs(["--out", "./tmp/spec.json"])).toEqual({
            outputPath: "./tmp/spec.json",
        });
        expect(parseExportOpenApiCliArgs(["--out=./tmp/spec2.json"])).toEqual({
            outputPath: "./tmp/spec2.json",
        });
        expect(() => parseExportOpenApiCliArgs(["--unknown"])).toThrow(/Unknown CLI argument/);
    });

    it("exports a valid OpenAPI 3.1.0 JSON file containing BearerAuth and all 24 operations", async () => {
        const tempDir = await mkdtemp(path.join(os.tmpdir(), "export-openapi-test-"));
        try {
            const outputFile = path.join(tempDir, "nested", "openapi.json");
            const result = await exportOpenApiDocument(outputFile);

            expect(result.outputPath).toBe(path.resolve(outputFile));
            expect(result.operationCount).toBe(24);
            expect(result.document.openapi).toBe("3.1.0");

            const raw = await readFile(outputFile, "utf-8");
            expect(raw.endsWith("\n")).toBe(true);

            const parsed = JSON.parse(raw) as {
                openapi: string;
                components?: { securitySchemes?: Record<string, unknown> };
                paths?: Record<string, Record<string, unknown>>;
            };
            expect(parsed.openapi).toBe("3.1.0");
            expect(parsed.components?.securitySchemes?.BearerAuth).toBeDefined();

            const expectedOperations: Array<[string, string]> = [
                ["/health", "get"],
                ["/api/v1/auth/signup", "post"],
                ["/api/v1/auth/login", "post"],
                ["/api/v1/auth/refresh", "post"],
                ["/api/v1/auth/logout", "post"],
                ["/api/v1/auth/logout-all", "post"],
                ["/api/v1/auth/password-reset/request", "post"],
                ["/api/v1/auth/password-reset/confirm", "post"],
                ["/api/v1/users/me", "get"],
                ["/api/v1/users/me/password", "patch"],
                ["/api/v1/users", "get"],
                ["/api/v1/users/{id}", "get"],
                ["/api/v1/users/{id}/approval", "patch"],
                ["/api/v1/users/{id}", "patch"],
                ["/api/v1/users/{id}", "delete"],
                ["/api/v1/users/{id}/roles", "post"],
                ["/api/v1/users/{id}/roles/{roleId}", "delete"],
                ["/api/v1/roles", "get"],
                ["/api/v1/roles/{id}", "get"],
                ["/api/v1/roles", "post"],
                ["/api/v1/roles/{id}", "patch"],
                ["/api/v1/roles/{id}", "delete"],
                ["/api/v1/permissions", "get"],
                ["/api/v1/permissions/snapshots", "get"],
            ];

            for (const [routePath, method] of expectedOperations) {
                expect(parsed.paths?.[routePath]?.[method]).toBeDefined();
            }
        } finally {
            await rm(tempDir, { recursive: true, force: true });
        }
    });
});

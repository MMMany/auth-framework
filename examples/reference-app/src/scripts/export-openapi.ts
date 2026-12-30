import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { OpenAPIObject } from "openapi3-ts/oas31";
import type { AppEnv } from "../config/env.js";
import { createLogger } from "../logger/winston-logger.js";
import { buildOpenApiDocument } from "../openapi/registry.js";
import "../openapi/routes.js";

export const DEFAULT_OPENAPI_OUTPUT_PATH = "docs/github-pages/openapi.json";

const HTTP_METHODS = new Set(["get", "post", "put", "patch", "delete", "options", "head", "trace"]);

export interface ExportOpenApiCliArgs {
    outputPath: string;
}

export interface ExportOpenApiResult {
    outputPath: string;
    operationCount: number;
    document: OpenAPIObject;
}

export function parseExportOpenApiCliArgs(argv: readonly string[]): ExportOpenApiCliArgs {
    let outputPath = DEFAULT_OPENAPI_OUTPUT_PATH;

    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === "--out") {
            const next = argv[i + 1];
            if (!next || next.startsWith("--")) {
                throw new Error("Missing value for --out option.");
            }
            outputPath = next.trim();
            i += 1;
            continue;
        }
        if (arg.startsWith("--out=")) {
            const value = arg.slice("--out=".length).trim();
            if (!value) {
                throw new Error("Missing value for --out= option.");
            }
            outputPath = value;
            continue;
        }
        throw new Error(`Unknown CLI argument for docs:openapi: ${arg}`);
    }

    return { outputPath };
}

function countOperations(document: OpenAPIObject): number {
    let count = 0;
    const paths = document.paths ?? {};
    for (const pathItem of Object.values(paths)) {
        if (!pathItem || typeof pathItem !== "object") {
            continue;
        }
        for (const key of Object.keys(pathItem)) {
            if (HTTP_METHODS.has(key.toLowerCase())) {
                count += 1;
            }
        }
    }
    return count;
}

export async function exportOpenApiDocument(
    outputPath: string = DEFAULT_OPENAPI_OUTPUT_PATH,
): Promise<ExportOpenApiResult> {
    const resolvedPath = path.resolve(outputPath);
    const document = buildOpenApiDocument();
    const operationCount = countOperations(document);

    await mkdir(path.dirname(resolvedPath), { recursive: true });
    await writeFile(resolvedPath, `${JSON.stringify(document, null, 2)}\n`, "utf-8");

    return {
        outputPath: resolvedPath,
        operationCount,
        document,
    };
}

function resolveNodeEnv(raw: string | undefined): AppEnv["NODE_ENV"] {
    if (raw === "development" || raw === "test" || raw === "stage" || raw === "production") {
        return raw;
    }
    return "development";
}

function isDirectExecution(metaUrl: string): boolean {
    const entry = process.argv[1];
    if (!entry) {
        return false;
    }
    return path.resolve(entry) === path.resolve(fileURLToPath(metaUrl));
}

async function runCli(): Promise<void> {
    const logger = createLogger({
        nodeEnv: resolveNodeEnv(process.env.NODE_ENV),
    }).child("script");

    try {
        const cliArgs = parseExportOpenApiCliArgs(process.argv.slice(2));
        const result = await exportOpenApiDocument(cliArgs.outputPath);
        logger.info("Exported OpenAPI document", {
            outputPath: result.outputPath,
            openapi: result.document.openapi,
            operationCount: result.operationCount,
        });
    } catch (error) {
        logger.error("Failed to export OpenAPI document", error);
        process.exitCode = 1;
    }
}

if (isDirectExecution(import.meta.url)) {
    void runCli();
}

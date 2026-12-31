import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import mongoose from "mongoose";
import {
    initPermissionSnapshot as initPermissionSnapshotCli,
    runAuthCli,
    type InitPermissionSnapshotResult,
} from "../../../../src/cli/index.js";
import type { PermissionItem } from "../../../../src/core/index.js";
import { connectDatabase, disconnectDatabase } from "../config/database.js";
import { loadEnv, type AppEnv } from "../config/env.js";
import { createLogger, type AppLogger } from "../logger/winston-logger.js";
import { PERMISSION_CATALOG } from "../permissions/catalog.js";
import { createReferenceRepositories } from "../users/reference-user.js";

export type { InitPermissionSnapshotResult };

export async function initPermissionSnapshot(
    items: readonly PermissionItem[] = PERMISSION_CATALOG,
    note = "Initial permission catalog snapshot",
): Promise<InitPermissionSnapshotResult> {
    const { permissionSnapshots } = createReferenceRepositories(mongoose.connection);
    return initPermissionSnapshotCli({ permissionSnapshots }, items, { note });
}

function resolveFallbackNodeEnv(raw: string | undefined): AppEnv["NODE_ENV"] {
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
    dotenv.config({ quiet: true });
    let logger: AppLogger = createLogger({
        nodeEnv: resolveFallbackNodeEnv(process.env.NODE_ENV),
    }).child("script");

    try {
        const env = loadEnv();
        logger = createLogger({
            nodeEnv: env.NODE_ENV,
            logLevel: env.LOG_LEVEL,
        }).child("script");

        const runResult = await runAuthCli({
            argv: ["permissions:init", ...process.argv.slice(2)],
            logger,
            connect: async () => {
                await connectDatabase(env.MONGODB_URI);
            },
            disconnect: disconnectDatabase,
            createDeps: () => createReferenceRepositories(mongoose.connection),
            permissions: PERMISSION_CATALOG,
        });

        if (runResult.exitCode !== 0) {
            process.exitCode = runResult.exitCode;
        }
    } catch (error) {
        logger.error("Failed to initialize permission snapshot", error);
        process.exitCode = 1;
    }
}

if (isDirectExecution(import.meta.url)) {
    void runCli();
}

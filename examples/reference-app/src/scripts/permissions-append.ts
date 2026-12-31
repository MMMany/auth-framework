import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import mongoose from "mongoose";
import {
    appendPermissionSnapshot as appendPermissionSnapshotCli,
    runAuthCli,
    type AppendPermissionSnapshotResult,
} from "../../../../src/cli/index.js";
import type { PermissionItem } from "../../../../src/core/index.js";
import { connectDatabase, disconnectDatabase } from "../config/database.js";
import { loadEnv, type AppEnv } from "../config/env.js";
import { createLogger, type AppLogger } from "../logger/winston-logger.js";
import { PERMISSION_CATALOG } from "../permissions/catalog.js";
import { createReferenceRepositories } from "../users/reference-user.js";

export type { AppendPermissionSnapshotResult };

const DEFAULT_APPEND_NOTE = "Update permission catalog snapshot";

export async function appendPermissionSnapshot(
    items: readonly PermissionItem[] = PERMISSION_CATALOG,
    note = DEFAULT_APPEND_NOTE,
): Promise<AppendPermissionSnapshotResult> {
    const { permissionSnapshots } = createReferenceRepositories(mongoose.connection);
    const resolvedNote = note.trim().length > 0 ? note : DEFAULT_APPEND_NOTE;
    return appendPermissionSnapshotCli({ permissionSnapshots }, items, { note: resolvedNote });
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

function buildAppendArgv(rawArgs: readonly string[]): string[] {
    const hasNoteFlag = rawArgs.some((arg) => arg === "--note" || arg.startsWith("--note="));
    return hasNoteFlag
        ? ["permissions:append", ...rawArgs]
        : ["permissions:append", "--note", DEFAULT_APPEND_NOTE, ...rawArgs];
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
            argv: buildAppendArgv(process.argv.slice(2)),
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
        logger.error("Failed to append permission snapshot", error);
        process.exitCode = 1;
    }
}

if (isDirectExecution(import.meta.url)) {
    void runCli();
}

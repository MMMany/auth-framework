import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import mongoose from "mongoose";
import {
    appendPermissionSnapshot as appendPermissionSnapshotCli,
    type AppendPermissionSnapshotResult,
} from "../../../../src/cli/index.js";
import type { PermissionItem } from "../../../../src/core/index.js";
import { createMongooseRepositories } from "../../../../src/mongoose/index.js";
import { connectDatabase, disconnectDatabase } from "../config/database.js";
import { loadEnv, type AppEnv } from "../config/env.js";
import { createLogger, type AppLogger } from "../logger/winston-logger.js";
import { PERMISSION_CATALOG } from "../permissions/catalog.js";

export type { AppendPermissionSnapshotResult };

export async function appendPermissionSnapshot(
    items: readonly PermissionItem[] = PERMISSION_CATALOG,
    note = "Update permission catalog snapshot",
): Promise<AppendPermissionSnapshotResult> {
    const { permissionSnapshots } = createMongooseRepositories({
        connection: mongoose.connection,
    });

    const resolvedNote = note.trim().length > 0 ? note : "Update permission catalog snapshot";
    return appendPermissionSnapshotCli({ permissionSnapshots }, items, { note: resolvedNote });
}

function parseNoteArg(argv: readonly string[]): string {
    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === "--note") {
            const next = argv[i + 1];
            if (next === undefined || next.startsWith("--")) {
                throw new Error("Missing value for --note argument");
            }
            return next;
        }
        if (arg.startsWith("--note=")) {
            return arg.slice("--note=".length);
        }
    }
    return "";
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
        const note = parseNoteArg(process.argv.slice(2));
        const env = loadEnv();
        logger = createLogger({
            nodeEnv: env.NODE_ENV,
            logLevel: env.LOG_LEVEL,
        }).child("script");

        await connectDatabase(env.MONGODB_URI);
        const result = await appendPermissionSnapshot(PERMISSION_CATALOG, note);

        if (result.appended) {
            logger.info("Appended new permission snapshot", {
                version: result.snapshot.version,
                count: result.snapshot.permissions.length,
                checksum: result.snapshot.checksum,
                note: result.snapshot.note,
            });
        } else {
            logger.info("No permission catalog changes detected; skipping append", {
                latestVersion: result.snapshot.version,
                checksum: result.snapshot.checksum,
            });
        }
    } catch (error) {
        logger.error("Failed to append permission snapshot", error);
        process.exitCode = 1;
    } finally {
        await disconnectDatabase();
    }
}

if (isDirectExecution(import.meta.url)) {
    void runCli();
}

import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import mongoose from "mongoose";
import { runAuthCli, seedRoles, type RolePreset, type SeedRolesResult } from "../../../../src/cli/index.js";
import { connectDatabase, disconnectDatabase } from "../config/database.js";
import { loadEnv, type AppEnv } from "../config/env.js";
import { createLogger, type AppLogger } from "../logger/winston-logger.js";
import { INITIAL_ROLE_PRESETS } from "../roles/presets.js";
import { createReferenceRepositories } from "../users/reference-user.js";

export type SeedInitialRolesResult = SeedRolesResult;

export async function seedInitialRoles(
    presets: readonly RolePreset[] = INITIAL_ROLE_PRESETS,
): Promise<SeedInitialRolesResult> {
    const { roles, permissionSnapshots } = createReferenceRepositories(mongoose.connection);
    return seedRoles({ roles, permissionSnapshots }, presets);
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
            argv: ["seed:roles", ...process.argv.slice(2)],
            logger,
            connect: async () => {
                await connectDatabase(env.MONGODB_URI);
            },
            disconnect: disconnectDatabase,
            createDeps: () => createReferenceRepositories(mongoose.connection),
            roles: INITIAL_ROLE_PRESETS,
        });

        if (runResult.exitCode !== 0) {
            process.exitCode = runResult.exitCode;
        }
    } catch (error) {
        logger.error("Failed to seed initial roles", error);
        process.exitCode = 1;
    }
}

if (isDirectExecution(import.meta.url)) {
    void runCli();
}

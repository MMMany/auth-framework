import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { createApp } from "./app.js";
import { connectDatabase, disconnectDatabase } from "./config/database.js";
import { loadEnv, type AppEnv } from "./config/env.js";
import { createLogger, type AppLogger } from "./logger/winston-logger.js";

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

export async function startServer(): Promise<void> {
    dotenv.config({ quiet: true });

    let rootLogger: AppLogger = createLogger({
        nodeEnv: resolveFallbackNodeEnv(process.env.NODE_ENV),
    });
    let serverLogger = rootLogger.child("server");

    try {
        const env = loadEnv();
        rootLogger = createLogger({
            nodeEnv: env.NODE_ENV,
            logLevel: env.LOG_LEVEL,
        });
        serverLogger = rootLogger.child("server");

        await connectDatabase(env.MONGODB_URI);
        serverLogger.info("Connected to MongoDB");

        const app = createApp({ env, logger: rootLogger });
        const server = app.listen(env.PORT, () => {
            serverLogger.info("HTTP server listening", {
                port: env.PORT,
                nodeEnv: env.NODE_ENV,
                swaggerEnabled: env.ENABLE_SWAGGER,
            });
        });

        let isShuttingDown = false;
        const shutdown = (signal: NodeJS.Signals): void => {
            if (isShuttingDown) {
                return;
            }
            isShuttingDown = true;
            serverLogger.info("Received shutdown signal, closing server", { signal });

            server.close(async (closeError) => {
                if (closeError) {
                    serverLogger.error("Error while closing HTTP server", closeError);
                }
                try {
                    await disconnectDatabase();
                    serverLogger.info("MongoDB disconnected; shutdown complete");
                    process.exit(closeError ? 1 : 0);
                } catch (dbError) {
                    serverLogger.error("Error while disconnecting MongoDB", dbError);
                    process.exit(1);
                }
            });
        };

        process.on("SIGINT", () => shutdown("SIGINT"));
        process.on("SIGTERM", () => shutdown("SIGTERM"));
    } catch (error) {
        serverLogger.error("Failed to start server", error);
        await disconnectDatabase().catch((dbError) => {
            serverLogger.error("Error while disconnecting MongoDB during startup failure", dbError);
        });
        process.exit(1);
    }
}

if (isDirectExecution(import.meta.url)) {
    void startServer();
}

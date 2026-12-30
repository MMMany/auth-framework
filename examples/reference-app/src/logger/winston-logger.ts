import { inspect } from "node:util";
import winston from "winston";
import { redactSensitiveData, type AuthLogger } from "../../../../src/core/index.js";
import type { AppEnv } from "../config/env.js";

export interface AppLogger extends AuthLogger {
    debug(...args: unknown[]): void;
    info(...args: unknown[]): void;
    warn(...args: unknown[]): void;
    error(...args: unknown[]): void;
    child(moduleName: string): AppLogger;
    readonly raw: winston.Logger;
}

export interface CreateLoggerOptions {
    nodeEnv: AppEnv["NODE_ENV"];
    logLevel?: AppEnv["LOG_LEVEL"];
    moduleName?: string;
    stream?: NodeJS.WritableStream;
}

const LOG_ARGS_SYMBOL = Symbol("logArgs");

const LEVEL_BADGE_MAP: Record<string, string> = {
    error: "[E]",
    warn: "[W]",
    info: "[I]",
    debug: "[D]",
};

function pad(value: number, width = 2): string {
    return String(value).padStart(width, "0");
}

function formatLocalTimestamp(date: Date = new Date()): string {
    const year = date.getFullYear();
    const month = pad(date.getMonth() + 1);
    const day = pad(date.getDate());
    const hours = pad(date.getHours());
    const minutes = pad(date.getMinutes());
    const seconds = pad(date.getSeconds());
    const millis = pad(date.getMilliseconds(), 3);
    return `${year}-${month}-${day} ${hours}:${minutes}:${seconds}.${millis}`;
}

function resolveDefaultLogLevel(nodeEnv: AppEnv["NODE_ENV"]): NonNullable<AppEnv["LOG_LEVEL"]> {
    switch (nodeEnv) {
        case "development":
            return "debug";
        case "test":
            return "silent";
        case "stage":
        case "production":
            return "info";
    }
}

function serializeArg(arg: unknown, useColor: boolean): string {
    if (typeof arg === "string") {
        return arg;
    }
    if (arg instanceof Error) {
        return arg.stack ?? `${arg.name}: ${arg.message}`;
    }
    const safeValue = redactSensitiveData(arg);
    if (useColor) {
        return inspect(safeValue, { colors: true, depth: 4, compact: false });
    }
    return inspect(safeValue, {
        colors: false,
        depth: 4,
        compact: true,
        breakLength: Infinity,
    });
}

function wrapWinstonLogger(raw: winston.Logger, moduleName: string): AppLogger {
    const emit = (level: "debug" | "info" | "warn" | "error", args: unknown[]): void => {
        raw.log({
            level,
            message: "",
            moduleName,
            [LOG_ARGS_SYMBOL]: args,
        });
    };

    return {
        debug: (...args: unknown[]) => emit("debug", args),
        info: (...args: unknown[]) => emit("info", args),
        warn: (...args: unknown[]) => emit("warn", args),
        error: (...args: unknown[]) => emit("error", args),
        child: (childModuleName: string) =>
            wrapWinstonLogger(raw.child({ moduleName: childModuleName }), childModuleName),
        raw,
    };
}

export function createLogger(options: CreateLoggerOptions): AppLogger {
    const { nodeEnv, logLevel, moduleName = "app", stream } = options;
    const effectiveLevel = logLevel ?? resolveDefaultLogLevel(nodeEnv);
    const isSilent = effectiveLevel === "silent";
    const useColor = nodeEnv === "development" || nodeEnv === "test";
    const colorizer = winston.format.colorize();

    const formatter = winston.format.printf((info) => {
        const rawLevel = typeof info.level === "string" ? info.level : "info";
        const rawBadge = LEVEL_BADGE_MAP[rawLevel] ?? `[${rawLevel.slice(0, 1).toUpperCase()}]`;
        const badge = useColor ? colorizer.colorize(rawLevel, rawBadge) : rawBadge;
        const mod = typeof info.moduleName === "string" && info.moduleName.length > 0 ? info.moduleName : moduleName;
        const timestamp = formatLocalTimestamp();

        const rawArgs = (info as unknown as Record<symbol, unknown>)[LOG_ARGS_SYMBOL];
        let serializedBody = "";
        if (Array.isArray(rawArgs)) {
            serializedBody = rawArgs.map((arg) => serializeArg(arg, useColor)).join(" ");
        } else if (typeof info.message === "string" && info.message.length > 0) {
            serializedBody = info.message;
        }

        const prefix = `[${timestamp}]${badge}[${mod}]`;
        return serializedBody.length > 0 ? `${prefix} ${serializedBody}` : prefix;
    });

    const transport = stream ? new winston.transports.Stream({ stream }) : new winston.transports.Console();

    const raw = winston.createLogger({
        level: isSilent ? "error" : effectiveLevel,
        silent: isSilent,
        format: formatter,
        transports: [transport],
    });

    return wrapWinstonLogger(raw, moduleName);
}

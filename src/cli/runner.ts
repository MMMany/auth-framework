import { noopLogger, type AuthLogger } from "../core/logger/logger.js";
import type { PermissionItem } from "../core/ports/permission-snapshot.repository.js";
import type { CoreUser } from "../core/ports/user.repository.js";
import { bootstrapAuth, type BootstrapAuthDeps, type BootstrapAuthResult } from "./bootstrap.js";
import {
    appendPermissionSnapshot,
    initPermissionSnapshot,
    type AppendPermissionSnapshotResult,
    type InitPermissionSnapshotResult,
} from "./permissions.js";
import { seedRoles, type RolePreset, type SeedRolesResult } from "./roles.js";
import { seedUsers, type SeedUserEntry, type SeedUsersOptions, type SeedUsersResult } from "./users.js";

const CMD_BOOTSTRAP = "bootstrap" as const;
const CMD_PERMISSIONS_INIT = "permissions:init" as const;
const CMD_PERMISSIONS_APPEND = "permissions:append" as const;
const CMD_SEED_ROLES = "seed:roles" as const;
const CMD_SEED_USERS = "seed:users" as const;

const SUPPORTED_COMMANDS = [
    CMD_BOOTSTRAP,
    CMD_PERMISSIONS_INIT,
    CMD_PERMISSIONS_APPEND,
    CMD_SEED_ROLES,
    CMD_SEED_USERS,
] as const;

export type AuthCliCommandName = (typeof SUPPORTED_COMMANDS)[number];

export type ParsedAuthCliCommand =
    | { command: typeof CMD_BOOTSTRAP; dryRun: boolean; note?: string }
    | { command: typeof CMD_PERMISSIONS_INIT; note?: string }
    | { command: typeof CMD_PERMISSIONS_APPEND; note: string }
    | { command: typeof CMD_SEED_ROLES }
    | { command: typeof CMD_SEED_USERS; filePath?: string; dryRun: boolean };

export interface AuthCliRunnerOptions<TUser extends CoreUser = CoreUser, TCreateExtra = Record<never, never>> {
    argv: readonly string[];
    logger?: AuthLogger;
    connect?: () => Promise<void>;
    disconnect?: () => Promise<void>;
    createDeps: () => BootstrapAuthDeps<TUser, TCreateExtra> | Promise<BootstrapAuthDeps<TUser, TCreateExtra>>;
    permissions?: readonly PermissionItem[];
    roles?: readonly RolePreset[];
    loadSeedUsers?: (
        filePath?: string,
    ) => Promise<readonly SeedUserEntry<TCreateExtra>[]> | readonly SeedUserEntry<TCreateExtra>[];
    seedUsersOptions?: Omit<SeedUsersOptions, "dryRun">;
}

export type AuthCliCommandResult =
    | BootstrapAuthResult
    | InitPermissionSnapshotResult
    | AppendPermissionSnapshotResult
    | SeedRolesResult
    | SeedUsersResult;

export interface AuthCliRunResult {
    command: AuthCliCommandName | "unknown";
    exitCode: 0 | 1;
    result?: AuthCliCommandResult;
    error?: unknown;
}

const OPT_PERMISSIONS = "options.permissions";
const OPT_ROLES = "options.roles";

const FLAG_NOTE = "--note";
const FLAG_NOTE_PREFIX = "--note=";
const FLAG_FILE = "--file";
const FLAG_FILE_PREFIX = "--file=";
const FLAG_DRY_RUN = "--dry-run";

function isAuthCliCommandName(value: string | undefined): value is AuthCliCommandName {
    return value !== undefined && (SUPPORTED_COMMANDS as readonly string[]).includes(value);
}

function parseValueFlag(
    args: readonly string[],
    index: number,
    flagName: string,
    flagPrefix: string,
): { matched: true; value: string; step: number } | { matched: false } {
    const arg = args[index];
    if (arg === flagName) {
        const next = args[index + 1];
        if (next === undefined || next.startsWith("--") || next.trim().length === 0) {
            throw new Error(`Missing value for ${flagName} option`);
        }
        return { matched: true, value: next.trim(), step: 2 };
    }
    if (arg.startsWith(flagPrefix)) {
        const value = arg.slice(flagPrefix.length).trim();
        if (value.length === 0) {
            throw new Error(`Missing value for ${flagPrefix} option`);
        }
        return { matched: true, value, step: 1 };
    }
    return { matched: false };
}

function parseBootstrapArgs(args: readonly string[]): Extract<ParsedAuthCliCommand, { command: typeof CMD_BOOTSTRAP }> {
    let dryRun = false;
    let note: string | undefined;
    let index = 0;

    while (index < args.length) {
        const arg = args[index];
        if (arg === FLAG_DRY_RUN) {
            dryRun = true;
            index += 1;
            continue;
        }
        const parsedNote = parseValueFlag(args, index, FLAG_NOTE, FLAG_NOTE_PREFIX);
        if (parsedNote.matched) {
            note = parsedNote.value;
            index += parsedNote.step;
            continue;
        }
        throw new Error(`Unknown CLI argument for ${CMD_BOOTSTRAP}: ${arg}`);
    }

    return { command: CMD_BOOTSTRAP, dryRun, ...(note !== undefined ? { note } : {}) };
}

function parseNoteOnlyArgs(args: readonly string[], command: AuthCliCommandName): string | undefined {
    let note: string | undefined;
    let index = 0;

    while (index < args.length) {
        const parsedNote = parseValueFlag(args, index, FLAG_NOTE, FLAG_NOTE_PREFIX);
        if (parsedNote.matched) {
            note = parsedNote.value;
            index += parsedNote.step;
            continue;
        }
        throw new Error(`Unknown CLI argument for ${command}: ${args[index]}`);
    }

    return note;
}

function parsePermissionsInitArgs(
    args: readonly string[],
): Extract<ParsedAuthCliCommand, { command: typeof CMD_PERMISSIONS_INIT }> {
    const note = parseNoteOnlyArgs(args, CMD_PERMISSIONS_INIT);
    return { command: CMD_PERMISSIONS_INIT, ...(note !== undefined ? { note } : {}) };
}

function parsePermissionsAppendArgs(
    args: readonly string[],
): Extract<ParsedAuthCliCommand, { command: typeof CMD_PERMISSIONS_APPEND }> {
    const note = parseNoteOnlyArgs(args, CMD_PERMISSIONS_APPEND);
    if (!note) {
        throw new Error(`Missing required --note option for ${CMD_PERMISSIONS_APPEND}`);
    }
    return { command: CMD_PERMISSIONS_APPEND, note };
}

function parseSeedRolesArgs(
    args: readonly string[],
): Extract<ParsedAuthCliCommand, { command: typeof CMD_SEED_ROLES }> {
    if (args.length > 0) {
        throw new Error(`Unknown CLI argument for ${CMD_SEED_ROLES}: ${args[0]}`);
    }
    return { command: CMD_SEED_ROLES };
}

function parseSeedUsersArgs(
    args: readonly string[],
): Extract<ParsedAuthCliCommand, { command: typeof CMD_SEED_USERS }> {
    let dryRun = false;
    let filePath: string | undefined;
    let index = 0;

    while (index < args.length) {
        const arg = args[index];
        if (arg === FLAG_DRY_RUN) {
            dryRun = true;
            index += 1;
            continue;
        }
        const parsedFile = parseValueFlag(args, index, FLAG_FILE, FLAG_FILE_PREFIX);
        if (parsedFile.matched) {
            filePath = parsedFile.value;
            index += parsedFile.step;
            continue;
        }
        throw new Error(`Unknown CLI argument for ${CMD_SEED_USERS}: ${arg}`);
    }

    return { command: CMD_SEED_USERS, dryRun, ...(filePath !== undefined ? { filePath } : {}) };
}

export function parseAuthCliCommand(argv: readonly string[]): ParsedAuthCliCommand {
    if (argv.length === 0) {
        throw new Error(`Missing CLI command. Supported commands: ${SUPPORTED_COMMANDS.join(", ")}`);
    }

    const [rawCommand, ...rest] = argv;
    switch (rawCommand) {
        case CMD_BOOTSTRAP:
            return parseBootstrapArgs(rest);
        case CMD_PERMISSIONS_INIT:
            return parsePermissionsInitArgs(rest);
        case CMD_PERMISSIONS_APPEND:
            return parsePermissionsAppendArgs(rest);
        case CMD_SEED_ROLES:
            return parseSeedRolesArgs(rest);
        case CMD_SEED_USERS:
            return parseSeedUsersArgs(rest);
        default:
            throw new Error(
                `Unknown CLI command "${rawCommand}". Supported commands: ${SUPPORTED_COMMANDS.join(", ")}`,
            );
    }
}

function requireProvided<T>(value: T | undefined, name: string, command: AuthCliCommandName): T {
    if (value === undefined) {
        throw new Error(`${name} is required for ${command}`);
    }
    return value;
}

async function runSeedUsersCommand<TUser extends CoreUser, TCreateExtra>(
    parsed: Extract<ParsedAuthCliCommand, { command: typeof CMD_SEED_USERS }>,
    deps: BootstrapAuthDeps<TUser, TCreateExtra>,
    options: AuthCliRunnerOptions<TUser, TCreateExtra>,
    logger: AuthLogger | undefined,
): Promise<SeedUsersResult> {
    const usersRepo = requireProvided(deps.users, "deps.users", CMD_SEED_USERS);
    const loadSeedUsers = requireProvided(options.loadSeedUsers, "options.loadSeedUsers", CMD_SEED_USERS);
    const entries = await loadSeedUsers(parsed.filePath);
    return seedUsers({ users: usersRepo, roles: deps.roles, logger }, entries, {
        ...options.seedUsersOptions,
        dryRun: parsed.dryRun,
    });
}

async function runBootstrapCommand<TUser extends CoreUser, TCreateExtra>(
    parsed: Extract<ParsedAuthCliCommand, { command: typeof CMD_BOOTSTRAP }>,
    deps: BootstrapAuthDeps<TUser, TCreateExtra>,
    options: AuthCliRunnerOptions<TUser, TCreateExtra>,
    logger: AuthLogger | undefined,
): Promise<BootstrapAuthResult> {
    const permissions = requireProvided(options.permissions, OPT_PERMISSIONS, CMD_BOOTSTRAP);
    const roles = requireProvided(options.roles, OPT_ROLES, CMD_BOOTSTRAP);
    const users = options.loadSeedUsers ? await options.loadSeedUsers() : undefined;
    return bootstrapAuth(
        { ...deps, logger },
        { permissions, roles, users },
        {
            initNote: parsed.note,
            appendNote: parsed.note,
            dryRunUsers: parsed.dryRun,
            userIdSchema: options.seedUsersOptions?.userIdSchema,
            passwordSchema: options.seedUsersOptions?.passwordSchema,
        },
    );
}

async function executeParsedCommand<TUser extends CoreUser, TCreateExtra>(
    parsed: ParsedAuthCliCommand,
    deps: BootstrapAuthDeps<TUser, TCreateExtra>,
    options: AuthCliRunnerOptions<TUser, TCreateExtra>,
): Promise<AuthCliCommandResult> {
    const logger = deps.logger ?? options.logger;

    switch (parsed.command) {
        case CMD_PERMISSIONS_INIT: {
            const permissions = requireProvided(options.permissions, OPT_PERMISSIONS, CMD_PERMISSIONS_INIT);
            return initPermissionSnapshot(
                { permissionSnapshots: deps.permissionSnapshots, cache: deps.cache, logger },
                permissions,
                { note: parsed.note },
            );
        }
        case CMD_PERMISSIONS_APPEND: {
            const permissions = requireProvided(options.permissions, OPT_PERMISSIONS, CMD_PERMISSIONS_APPEND);
            return appendPermissionSnapshot(
                { permissionSnapshots: deps.permissionSnapshots, cache: deps.cache, logger },
                permissions,
                { note: parsed.note },
            );
        }
        case CMD_SEED_ROLES: {
            const roles = requireProvided(options.roles, OPT_ROLES, CMD_SEED_ROLES);
            return seedRoles(
                { roles: deps.roles, permissionSnapshots: deps.permissionSnapshots, cache: deps.cache, logger },
                roles,
            );
        }
        case CMD_SEED_USERS:
            return runSeedUsersCommand(parsed, deps, options, logger);
        case CMD_BOOTSTRAP:
            return runBootstrapCommand(parsed, deps, options, logger);
    }
}

async function safeDisconnect(
    disconnect: (() => Promise<void>) | undefined,
    command: AuthCliCommandName,
    logger: AuthLogger,
): Promise<void> {
    if (!disconnect) {
        return;
    }
    try {
        await disconnect();
    } catch (disconnectError) {
        logger.error("Failed to disconnect after auth CLI command", {
            command,
            error: disconnectError,
        });
    }
}

export async function runAuthCli<TUser extends CoreUser = CoreUser, TCreateExtra = Record<never, never>>(
    options: AuthCliRunnerOptions<TUser, TCreateExtra>,
): Promise<AuthCliRunResult> {
    const logger = (options.logger ?? noopLogger).child("cli:runner");

    let parsed: ParsedAuthCliCommand;
    try {
        parsed = parseAuthCliCommand(options.argv);
    } catch (error) {
        const command = isAuthCliCommandName(options.argv[0]) ? options.argv[0] : "unknown";
        logger.error("Failed to parse auth CLI command", { command, error });
        return {
            command,
            exitCode: 1,
            error,
        };
    }

    let shouldDisconnect = false;
    try {
        if (options.connect) {
            shouldDisconnect = true;
            await options.connect();
        } else if (options.disconnect) {
            shouldDisconnect = true;
        }

        const deps = await options.createDeps();
        const result = await executeParsedCommand(parsed, deps, options);
        return {
            command: parsed.command,
            exitCode: 0,
            result,
        };
    } catch (error) {
        logger.error("Auth CLI command failed", { command: parsed.command, error });
        return {
            command: parsed.command,
            exitCode: 1,
            error,
        };
    } finally {
        if (shouldDisconnect) {
            await safeDisconnect(options.disconnect, parsed.command, logger);
        }
    }
}

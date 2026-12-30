export interface AuthLogger {
    debug(message: string, meta?: unknown): void;
    info(message: string, meta?: unknown): void;
    warn(message: string, meta?: unknown): void;
    error(message: string, meta?: unknown): void;
    child(moduleName: string): AuthLogger;
}

const noop = (): void => {};

export const noopLogger: AuthLogger = Object.freeze({
    debug: noop,
    info: noop,
    warn: noop,
    error: noop,
    child: (): AuthLogger => noopLogger,
});

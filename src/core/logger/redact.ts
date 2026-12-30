const SENSITIVE_KEYS = new Set([
    "password",
    "newpassword",
    "currentpassword",
    "passwordhash",
    "refreshtoken",
    "accesstoken",
    "token",
    "authorization",
    "cookie",
    "secret",
    "apikey",
]);

const REDACTED_VALUE = "[REDACTED]";
const CIRCULAR_VALUE = "[Circular]";

function redactInternal(value: unknown, ancestors: WeakSet<object>): unknown {
    if (value === null || typeof value !== "object") {
        return value;
    }

    if (value instanceof Date || value instanceof RegExp || value instanceof Error) {
        return value;
    }

    if (ancestors.has(value)) {
        return CIRCULAR_VALUE;
    }

    ancestors.add(value);
    try {
        if (Array.isArray(value)) {
            return value.map((item) => redactInternal(item, ancestors));
        }

        const result: Record<string, unknown> = {};
        for (const [key, entryValue] of Object.entries(value as Record<string, unknown>)) {
            if (SENSITIVE_KEYS.has(key.toLowerCase())) {
                result[key] = REDACTED_VALUE;
            } else {
                result[key] = redactInternal(entryValue, ancestors);
            }
        }
        return result;
    } finally {
        ancestors.delete(value);
    }
}

export function redactSensitiveData(value: unknown): unknown {
    return redactInternal(value, new WeakSet<object>());
}

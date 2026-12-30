import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";

const ALGORITHM = "scrypt";
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LENGTH = 64;
const SALT_BYTES = 16;

export const DUMMY_PASSWORD_HASH = `${ALGORITHM}$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${"0".repeat(SALT_BYTES * 2)}$${"0".repeat(KEY_LENGTH * 2)}`;

function deriveKey(
    password: string,
    salt: string,
    keyLength: number,
    options: { N: number; r: number; p: number },
): Promise<Buffer> {
    return new Promise((resolve, reject) => {
        scrypt(password, salt, keyLength, options, (err, derivedKey) => {
            if (err) {
                reject(err);
                return;
            }
            resolve(derivedKey);
        });
    });
}

export async function hashPassword(password: string): Promise<string> {
    const saltHex = randomBytes(SALT_BYTES).toString("hex");
    const derivedKey = await deriveKey(password, saltHex, KEY_LENGTH, {
        N: SCRYPT_N,
        r: SCRYPT_R,
        p: SCRYPT_P,
    });
    return `${ALGORITHM}$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${saltHex}$${derivedKey.toString("hex")}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
    const parts = storedHash.split("$");
    if (parts.length !== 6) {
        return false;
    }

    const [algorithm, nStr, rStr, pStr, saltHex, keyHex] = parts;
    if (algorithm !== ALGORITHM || !saltHex || !keyHex) {
        return false;
    }

    const N = Number(nStr);
    const r = Number(rStr);
    const p = Number(pStr);
    if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p) || N <= 0 || r <= 0 || p <= 0) {
        return false;
    }

    if (keyHex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(keyHex)) {
        return false;
    }

    const expectedKey = Buffer.from(keyHex, "hex");
    if (expectedKey.length === 0) {
        return false;
    }

    try {
        const actualKey = await deriveKey(password, saltHex, expectedKey.length, { N, r, p });
        if (actualKey.length !== expectedKey.length) {
            return false;
        }
        return timingSafeEqual(actualKey, expectedKey);
    } catch {
        return false;
    }
}

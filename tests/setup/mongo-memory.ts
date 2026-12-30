import mongoose from "mongoose";
import { MongoMemoryServer } from "mongodb-memory-server";
import { connectDatabase, disconnectDatabase } from "../../examples/reference-app/src/config/database.js";

let mongoServer: MongoMemoryServer | null = null;

export async function startMemoryMongo(): Promise<string> {
    if (!mongoServer) {
        mongoServer = await MongoMemoryServer.create();
    }
    const uri = mongoServer.getUri();
    await connectDatabase(uri);
    return uri;
}

export async function clearMemoryMongo(): Promise<void> {
    if (mongoose.connection.readyState !== 1) {
        return;
    }
    const collections = mongoose.connection.collections;
    await Promise.all(Object.values(collections).map((collection) => collection.deleteMany({})));
}

export async function stopMemoryMongo(): Promise<void> {
    await disconnectDatabase();
    if (mongoServer) {
        await mongoServer.stop();
        mongoServer = null;
    }
}

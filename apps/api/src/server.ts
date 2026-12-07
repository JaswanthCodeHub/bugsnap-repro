import { config } from "dotenv";
import { fileURLToPath } from "node:url";
import { buildApp } from "./app.js";
import { createPrisma } from "./lib/prisma.js";

config({ path: fileURLToPath(new URL("../../../.env", import.meta.url)) });
const prisma = createPrisma(process.env.DATABASE_URL);
const app = buildApp(prisma, process.env.JWT_SECRET ?? "", process.env.LOG_LEVEL ?? "info");

// ==========================================
// START SERVER
// ==========================================

const start = async (): Promise<void> => {
  try {
    const port = Number(process.env.PORT ?? 4000);
    const host = process.env.HOST ?? "127.0.0.1";

    await app.listen({
      port,
      host
    });

    app.log.info(
      `BugSnap API running on http://${host}:${port}`
    );
  } catch (error) {
    app.log.error(error);
    await app.close();
    process.exit(1);
  }
};

// ==========================================
// GRACEFUL SHUTDOWN
// ==========================================

const shutdown = async (signal: string): Promise<void> => {
  app.log.info(
    { signal },
    "Shutting down API"
  );

  try {
    await app.close();
    process.exit(0);
  } catch (error) {
    app.log.error(error);
    process.exit(1);
  }
};

process.once("SIGINT", () => void shutdown("SIGINT"));
process.once("SIGTERM", () => void shutdown("SIGTERM"));

void start();

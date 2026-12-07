import { defineConfig } from "prisma/config";
import { testDatabaseUrl } from "./apps/api/test/database-url.mjs";

export default defineConfig({
  schema: "prisma/schema.prisma",
  migrations: { path: "prisma/migrations" },
  datasource: { url: testDatabaseUrl() },
});

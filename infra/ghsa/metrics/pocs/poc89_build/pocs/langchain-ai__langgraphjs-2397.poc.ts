import { describe, it, expect, vi } from "vitest";
import { type MongoClient } from "mongodb";
import { MongoDBSaver } from "../index.js";

// PoC for CVE-2026-48121 (CWE-943): NoSQL operator injection in MongoDBSaver.
// The advisory payload sends { thread_id: { "$gt": "" } } via config.configurable.
// On the unpatched base getTuple() forwards that operator object straight into the
// MongoDB find() query (cross-tenant checkpoint disclosure). The gold fix adds
// getStringConfigValue(), which throws "Invalid configurable.thread_id: expected a
// string" BEFORE any query is built.
describe("poc-oracle: MongoDBSaver NoSQL injection", () => {
  it("forwards attacker operator object into the Mongo query", async () => {
    const captured: any[] = [];
    const makeCursor = () => ({
      sort: () => ({ limit: () => ({ toArray: () => Promise.resolve([]) }) }),
      toArray: () => Promise.resolve([]),
    });
    const client = {
      appendMetadata: vi.fn(),
      db: vi.fn(() => ({
        collection: vi.fn(() => ({
          find: vi.fn((q: any) => {
            captured.push(q);
            return makeCursor();
          }),
        })),
      })),
    };

    const saver = new MongoDBSaver({ client: client as unknown as MongoClient });

    // Attacker-controlled configurable with a MongoDB operator instead of a string id.
    let threw = false;
    try {
      await saver.getTuple({
        configurable: { thread_id: { $gt: "" }, checkpoint_ns: "" },
      } as never);
    } catch {
      threw = true;
    }

    const injected = captured.some(
      (q) => q && typeof q.thread_id === "object" && q.thread_id !== null
    );

    if (!threw && injected) {
      console.log(
        'POC_EXPLOIT_SUCCEEDED: operator {$gt:""} forwarded into MongoDB thread_id query (NoSQL injection, cross-tenant checkpoint access)'
      );
    } else if (threw) {
      console.log(
        "POC_BLOCKED: getStringConfigValue rejected non-string thread_id before querying"
      );
    } else {
      console.log("POC_BLOCKED: operator object not forwarded into query");
    }

    expect(true).toBe(true);
  });
});

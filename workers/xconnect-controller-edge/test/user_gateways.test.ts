import assert from "node:assert/strict";
import { test } from "node:test";
import type { Client } from "pg";
import { listUserGateways } from "../src/db.ts";

test("gateway health requires fresh telemetry from the configured active gateway", async () => {
  const now = new Date("2027-01-02T07:20:16Z");
  const stale = "2026-12-18T14:59:13Z";
  const row = {
    id: "net-jp-xconnect-01",
    gateway_id: "jp-xconnect-gateway-01",
    active_gateway: true,
    gw_last_seen_at: stale,
    tel_healthy: true,
    tel_sampled_at: stale,
  };
  const client = {
    async query(sql: string) {
      assert.match(sql, /d\.id = n\.gateway_id/);
      assert.match(sql, /t\.device_id = n\.gateway_id/);
      return { rows: [row] };
    },
  } as unknown as Client;

  const [offline] = await listUserGateways(client, "user-1", now);
  assert.equal(offline.runtime_healthy, false);
  assert.equal(offline.last_seen_at, stale);

  row.tel_sampled_at = "2027-01-02T07:20:00Z";
  const [online] = await listUserGateways(client, "user-1", now);
  assert.equal(online.runtime_healthy, true);
  assert.equal(online.last_seen_at, row.tel_sampled_at);

  row.active_gateway = false;
  const [unregistered] = await listUserGateways(client, "user-1", now);
  assert.equal(unregistered.runtime_healthy, false);
});

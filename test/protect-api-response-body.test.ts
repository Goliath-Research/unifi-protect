/**
 * Controller responses must not be able to pin the client until the process hangs, or to make bootstrap and snapshot reads retain an unbounded body.
 *
 * The controller under test is a local stand-in that speaks the HTTP paths ProtectApi actually requests. It is not a substitute for the client.
 * Run after `tsc`; these cases import the compiled library in dist/.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync } from "node:fs";
import https from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import type { AddressInfo } from "node:net";
import { ProtectApi, type ProtectCameraConfig, type ProtectLogging } from "../dist/index.js";
import { PROTECT_API_TIMEOUT } from "../dist/settings.js";

const MODEST_DOCUMENT = JSON.stringify({ cameras: [], lastUpdateId: "ok" });
const MODEST_SNAPSHOT = Buffer.from("modest-snapshot");
// Large enough that retaining it is the unbounded-body outcome, and larger than a few-megabyte controller payload.
const UNBOUNDED_BODY_BYTES = 32 * 1024 * 1024;
const PLACEHOLDER_USER = "placeholder-user";
const PLACEHOLDER_PASSWORD = "placeholder-password";

type ResponseMode = "modest" | "endless" | "unbounded";

interface Controller {
  chunksWritten: number;
  close(): Promise<void>;
  host: string;
  mode: ResponseMode;
}

const certificateDirectory = mkdtempSync(join(tmpdir(), "protect-api-response-"));
const certificatePath = join(certificateDirectory, "cert.pem");
const keyPath = join(certificateDirectory, "key.pem");

execFileSync("openssl", [
  "req", "-x509", "-newkey", "rsa:2048",
  "-keyout", keyPath,
  "-out", certificatePath,
  "-days", "1",
  "-nodes",
  "-subj", "/CN=localhost"
], { stdio: "ignore" });

function silentLog(): ProtectLogging {
  const write = (): void => {};

  return { debug: write, error: write, info: write, warn: write };
}

function camera(): ProtectCameraConfig {
  return {
    featureFlags: { hasPackageCamera: false },
    id: "camera-1",
    modelKey: "camera",
    name: "Front Door",
    type: "UVC G4"
  } as ProtectCameraConfig;
}

function drain(req: IncomingMessage): Promise<void> {
  return new Promise((resolve) => {
    req.on("error", () => resolve());
    req.on("end", () => resolve());
    req.resume();
  });
}

function stopWriting(res: ServerResponse, timer: NodeJS.Timeout | undefined): void {
  if(timer) {
    clearInterval(timer);
  }

  res.destroy();
}

function writeEndless(res: ServerResponse, controller: Controller): void {
  res.writeHead(200, { "content-type": "application/octet-stream" });
  res.socket?.setNoDelay(true);

  const timer = setInterval(() => {
    if(res.destroyed || res.writableEnded) {
      clearInterval(timer);

      return;
    }

    try {
      res.write("x");
      controller.chunksWritten++;
    } catch {
      clearInterval(timer);
    }
  }, 50);

  res.on("close", () => clearInterval(timer));
  res.on("error", () => clearInterval(timer));
}

function writeUnbounded(res: ServerResponse, head: string, tail: string): void {
  res.writeHead(200, { "content-type": "application/octet-stream" });
  res.on("error", () => {});

  const chunk = Buffer.alloc(64 * 1024, 0x41);
  let remaining = UNBOUNDED_BODY_BYTES;
  let started = false;

  const write = (): void => {
    if(res.destroyed) {
      return;
    }

    try {
      if(!started) {
        started = true;

        if(head.length > 0 && !res.write(head)) {
          res.once("drain", write);

          return;
        }
      }

      while(remaining > 0) {
        const slice = remaining >= chunk.length ? chunk : chunk.subarray(0, remaining);

        remaining -= slice.length;

        if(!res.write(slice)) {
          res.once("drain", write);

          return;
        }
      }

      res.end(tail);
    } catch {
      stopWriting(res, undefined);
    }
  };

  write();
}

async function startController(): Promise<Controller> {
  const controller: Controller = {
    chunksWritten: 0,
    close: async () => {},
    host: "",
    mode: "modest"
  };

  const server = https.createServer({
    cert: readFileSync(certificatePath),
    key: readFileSync(keyPath)
  }, (req, res) => {
    void handle(req, res, controller);
  });

  server.on("clientError", (_error, socket) => {
    socket.destroy();
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");

  const address = server.address() as AddressInfo;

  controller.host = "127.0.0.1:" + address.port.toString();
  controller.close = async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  };

  return controller;
}

async function handle(req: IncomingMessage, res: ServerResponse, controller: Controller): Promise<void> {
  const path = new URL(req.url ?? "/", "https://controller.local").pathname;

  res.on("error", () => {});
  await drain(req);

  if(req.headers.upgrade || path.startsWith("/proxy/protect/ws")) {
    res.writeHead(404);
    res.end();

    return;
  }

  if(req.method === "POST" && path === "/api/auth/login") {
    const body = JSON.stringify({ ok: true });

    res.writeHead(200, {
      "content-length": Buffer.byteLength(body),
      "content-type": "application/json",
      "set-cookie": "TOKEN=placeholder-session; Path=/",
      "x-csrf-token": "placeholder-csrf"
    });
    res.end(body);

    return;
  }

  if(path === "/proxy/protect/api/bootstrap") {
    if(controller.mode === "endless") {
      writeEndless(res, controller);

      return;
    }

    if(controller.mode === "unbounded") {
      writeUnbounded(res, "{\"cameras\":[],\"lastUpdateId\":\"", "\"}");

      return;
    }

    res.writeHead(200, {
      "content-length": Buffer.byteLength(MODEST_DOCUMENT),
      "content-type": "application/json"
    });
    res.end(MODEST_DOCUMENT);

    return;
  }

  if(path.endsWith("/snapshot")) {
    if(controller.mode === "endless") {
      writeEndless(res, controller);

      return;
    }

    if(controller.mode === "unbounded") {
      writeUnbounded(res, "", "");

      return;
    }

    res.writeHead(200, {
      "content-length": MODEST_SNAPSHOT.length,
      "content-type": "image/jpeg"
    });
    res.end(MODEST_SNAPSHOT);

    return;
  }

  res.writeHead(404);
  res.end();
}

async function loggedInClient(controller: Controller): Promise<ProtectApi> {
  const protect = new ProtectApi(silentLog());
  const loggedIn = await protect.login(controller.host, PLACEHOLDER_USER, PLACEHOLDER_PASSWORD);

  assert.equal(loggedIn, true);

  return protect;
}

describe("controller response bodies", { concurrency: 1 }, () => {
  test("bootstrap keeps a modest controller document", async () => {
    const controller = await startController();
    const protect = await loggedInClient(controller);

    try {
      await protect.getBootstrap();

      assert.equal(protect.bootstrap?.lastUpdateId, "ok");
    } finally {
      protect.reset();
      await controller.close();
    }
  });

  test("snapshot returns a modest controller image", async () => {
    const controller = await startController();
    const protect = await loggedInClient(controller);

    try {
      const snapshot = await protect.getSnapshot(camera());

      assert.deepEqual(snapshot, MODEST_SNAPSHOT);
    } finally {
      protect.reset();
      await controller.close();
    }
  });

  test("bootstrap does not retain an unbounded controller document", { timeout: 60_000 }, async () => {
    const controller = await startController();
    const protect = await loggedInClient(controller);

    controller.mode = "unbounded";

    try {
      const accepted = await protect.getBootstrap();
      const retained = protect.bootstrap?.lastUpdateId?.length ?? 0;

      assert.equal(accepted, false);

      if(retained > 0) {
        throw new Error("bootstrap retained a " + retained.toString() + "-byte controller document");
      }
    } finally {
      protect.reset();
      await controller.close();
    }
  });

  test("snapshot does not retain an unbounded controller image", { timeout: 60_000 }, async () => {
    const controller = await startController();
    const protect = await loggedInClient(controller);

    controller.mode = "unbounded";

    try {
      const snapshot = await protect.getSnapshot(camera());

      if(snapshot !== null) {
        throw new Error("snapshot retained " + snapshot.byteLength.toString() + " bytes from the controller body");
      }
    } finally {
      protect.reset();
      await controller.close();
    }
  });

  test("bootstrap stops waiting when the controller never finishes the document", { timeout: 30_000 }, async () => {
    const controller = await startController();
    const protect = await loggedInClient(controller);

    controller.mode = "endless";
    controller.chunksWritten = 0;

    let settled = false;
    const pending = protect.getBootstrap().then((accepted) => {
      settled = true;

      return accepted;
    }, () => {
      settled = true;

      return false;
    });

    try {
      // getBootstrap retries the controller once after a failed read, so a bounded client waits out two request timeouts.
      await new Promise((resolve) => setTimeout(resolve, (PROTECT_API_TIMEOUT * 2) + 2500));

      assert.ok(controller.chunksWritten > 0, "the controller kept sending a body after the response headers");
      assert.equal(settled, true, "bootstrap was still waiting on a body that never ends");
      assert.equal(await pending, false);
    } finally {
      protect.reset();
      await controller.close();
      await pending;
    }
  });

  test("snapshot stops waiting when the controller never finishes the image", { timeout: 20_000 }, async () => {
    const controller = await startController();
    const protect = await loggedInClient(controller);

    controller.mode = "endless";
    controller.chunksWritten = 0;

    let settled = false;
    const pending = protect.getSnapshot(camera()).then((snapshot) => {
      settled = true;

      return snapshot;
    }, () => {
      settled = true;

      return null;
    });

    try {
      await new Promise((resolve) => setTimeout(resolve, PROTECT_API_TIMEOUT + 2500));

      assert.ok(controller.chunksWritten > 0, "the controller kept sending a body after the response headers");
      assert.equal(settled, true, "snapshot was still waiting on a body that never ends");
      assert.equal(await pending, null);
    } finally {
      protect.reset();
      await controller.close();
      await pending;
    }
  });
});

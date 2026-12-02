#!/usr/bin/env bash
# Conformance suite wrapper for shyake-server-cf (conformance/suite/README.md).
# Starts wrangler dev on 127.0.0.1:<port> with persistence in data_dir, or
# executes SHYAKE_SUITE_ACTION=export|import against data_dir.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
CF_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
WRANGLER="$CF_DIR/node_modules/.bin/wrangler"

if [ -z "${SHYAKE_SUITE_CONFIG:-}" ] || [ ! -f "$SHYAKE_SUITE_CONFIG" ]; then
  echo "SHYAKE_SUITE_CONFIG is missing or unreadable" >&2
  exit 2
fi

export WRANGLER_SEND_METRICS=false
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy || true

eval "$(node -e '
const fs = require("fs");
const cfg = JSON.parse(fs.readFileSync(process.env.SHYAKE_SUITE_CONFIG, "utf8"));
console.log("PORT=" + JSON.stringify(String(cfg.port)));
console.log("HOST=" + JSON.stringify(String(cfg.host)));
console.log("DATA_DIR=" + JSON.stringify(String(cfg.data_dir)));
')"

ENV_FILE=$(mktemp /tmp/shyake-cf-env.XXXXXX)
CHILD_PID=""

cleanup() {
  if [ -n "$CHILD_PID" ]; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    wait "$CHILD_PID" 2>/dev/null || true
  fi
  rm -f "$ENV_FILE"
}
trap cleanup EXIT INT TERM

write_env_file() {
  local admin_token="${1:-}"
  node -e '
const fs = require("fs");
const cfg = JSON.parse(fs.readFileSync(process.env.SHYAKE_SUITE_CONFIG, "utf8"));
cfg.rate_limit_disabled = true;
const lines = [
  "SHYAKE_CONFIG_JSON=" + JSON.stringify(cfg),
  "SHYAKE_HOST=" + cfg.host,
  "SHYAKE_REGISTRATION=" + cfg.registration,
  "SHYAKE_FEDERATION=" + cfg.federation,
  "SHYAKE_POW_BITS=" + String(cfg.pow_bits),
  "SHYAKE_MAX_ENVELOPE_SIZE=" + String(cfg.max_envelope_size),
  "SHYAKE_RATE_LIMIT_DISABLED=true",
];
if (process.argv[2]) {
  lines.push("SHYAKE_ADMIN_TOKEN=" + process.argv[2]);
}
fs.writeFileSync(process.argv[1], lines.join("\n") + "\n", {mode: 0o600});
' "$ENV_FILE" "$admin_token"
}

ACTION="${SHYAKE_SUITE_ACTION:-}"

if [ -z "$ACTION" ]; then
  write_env_file ""
  # --log-level error suppresses wrangler dev request logs containing raw paths (SPEC.md §13.4).
  "$WRANGLER" dev \
    --config "$CF_DIR/wrangler.jsonc" \
    --local \
    --ip 127.0.0.1 \
    --port "$PORT" \
    --inspector-port 0 \
    --persist-to "$DATA_DIR" \
    --env-file "$ENV_FILE" \
    --log-level error \
    --show-interactive-dev-session=false &
  CHILD_PID=$!
  wait "$CHILD_PID"
  exit $?
fi

if [ "$ACTION" != "export" ] && [ "$ACTION" != "import" ]; then
  echo "unsupported SHYAKE_SUITE_ACTION: $ACTION" >&2
  exit 2
fi

if [ -z "${SHYAKE_SUITE_EXPORT:-}" ]; then
  echo "SHYAKE_SUITE_EXPORT is required for $ACTION" >&2
  exit 2
fi

ADMIN_TOKEN=$(node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))')
ACTION_PORT=$(node -e '
const net = require("net");
const s = net.createServer();
s.listen(0, "127.0.0.1", () => {
  process.stdout.write(String(s.address().port));
  s.close();
});
')

write_env_file "$ADMIN_TOKEN"

"$WRANGLER" dev \
  --config "$CF_DIR/wrangler.jsonc" \
  --local \
  --ip 127.0.0.1 \
  --port "$ACTION_PORT" \
  --inspector-port 0 \
  --persist-to "$DATA_DIR" \
  --env-file "$ENV_FILE" \
  --log-level error \
  --show-interactive-dev-session=false >/dev/null 2>&1 &
CHILD_PID=$!

# Wait for the ephemeral wrangler dev instance to become ready.
node -e '
const http = require("http");
const port = Number(process.argv[1]);
const host = process.argv[2];
const deadline = Date.now() + 25000;

function check() {
  const req = http.request(
    {hostname: "127.0.0.1", port, path: "/_shyake/v1/instance", method: "GET", headers: {Host: host}},
    res => {
      res.resume();
      if (res.statusCode === 200) {
        process.exit(0);
      }
      retry();
    },
  );
  req.on("error", retry);
  req.end();
}

function retry() {
  if (Date.now() > deadline) {
    process.exit(1);
  }
  setTimeout(check, 100);
}

check();
' "$ACTION_PORT" "$HOST"

RC=0
if [ "$ACTION" = "export" ]; then
  node -e '
const fs = require("fs");
const http = require("http");
const port = Number(process.argv[1]);
const token = process.argv[2];
const outPath = process.argv[3];
const req = http.request(
  {
    hostname: "127.0.0.1",
    port,
    path: "/_admin/export",
    method: "GET",
    headers: {Authorization: "Bearer " + token},
  },
  res => {
    const chunks = [];
    res.on("data", c => chunks.push(c));
    res.on("end", () => {
      if (res.statusCode !== 200) {
        process.exit(1);
      }
      fs.writeFileSync(outPath, Buffer.concat(chunks));
      process.exit(0);
    });
  },
);
req.on("error", () => process.exit(1));
req.end();
' "$ACTION_PORT" "$ADMIN_TOKEN" "$SHYAKE_SUITE_EXPORT" || RC=$?
else
  node -e '
const fs = require("fs");
const http = require("http");
const port = Number(process.argv[1]);
const token = process.argv[2];
const inPath = process.argv[3];
const data = fs.readFileSync(inPath);
const req = http.request(
  {
    hostname: "127.0.0.1",
    port,
    path: "/_admin/import",
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/octet-stream",
      "Content-Length": String(data.length),
    },
  },
  res => {
    res.resume();
    res.on("end", () => {
      process.exit(res.statusCode === 200 ? 0 : 1);
    });
  },
);
req.on("error", () => process.exit(1));
req.write(data);
req.end();
' "$ACTION_PORT" "$ADMIN_TOKEN" "$SHYAKE_SUITE_EXPORT" || RC=$?
fi

kill -TERM "$CHILD_PID" 2>/dev/null || true
wait "$CHILD_PID" 2>/dev/null || true
CHILD_PID=""
exit "$RC"

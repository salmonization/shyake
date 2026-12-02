# Self-hosted workerd configuration for shyake-server-cf (SPEC.md §10.5, DECISIONS.md D36).
# Build the bundle first with:
#   npx wrangler deploy --dry-run --outdir dist
# Run with:
#   workerd serve --directory-path storage=./data workerd.capnp

using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "shyake", worker = .shyakeWorker),
    (name = "internet", network = .publicInternet),
    (name = "storage", disk = (path = "./data", writable = true)),
  ],

  sockets = [
    (
      name = "http",
      address = "127.0.0.1:8787",
      http = (),
      service = "shyake",
    ),
  ],
);

# SPEC.md §10.5 outbound network filter: allow public addresses only and deny
# every special-purpose IPv4 and IPv6 block in the §10.5 table, including
# blocks outside 2000::/3 that workerd's "public" preset omits (64:ff9b::/96,
# 2002::/16, etc.).
const publicInternet :Workerd.Network = (
  allow = ["public"],
  deny = [
    # IPv4 blocks from SPEC.md §10.5
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    # All IPv6 outside 2000::/3 (::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96,
    # 5f00::/16, fc00::/7, fe80::/10, ff00::/8, etc.)
    "0000::/3",
    "4000::/2",
    "8000::/1",
    # Reserved IPv6 blocks inside 2000::/3 from SPEC.md §10.5
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
  ],
  tlsOptions = (trustBrowserCas = true),
);

const shyakeWorker :Workerd.Worker = (
  modules = [
    (name = "index.js", esModule = embed "dist/index.js"),
  ],
  compatibilityDate = "2026-04-01",
  compatibilityFlags = ["webcrypto_modern_algorithms"],
  globalOutbound = "internet",
  durableObjectStorage = (localDisk = "storage"),
  durableObjectNamespaces = [
    (
      className = "ShyakeInstance",
      uniqueKey = "shyake-server-cf-instance-v1",
      enableSql = true,
    ),
  ],
  bindings = [
    (name = "INSTANCE", durableObjectNamespace = "ShyakeInstance"),
    (name = "SHYAKE_HOST", text = "mail.example"),
    (name = "SHYAKE_REGISTRATION", text = "invite"),
    (name = "SHYAKE_FEDERATION", text = "open"),
    (name = "SHYAKE_POW_BITS", text = "22"),
    (name = "SHYAKE_MAX_ENVELOPE_SIZE", text = "262144"),
  ],
);

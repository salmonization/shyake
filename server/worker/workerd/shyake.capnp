# shyake-server-worker on self-hosted workerd. README.md explains each setting.
# Build the bundle first: npm run bundle (writes dist/index.js).
using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "shyake", worker = .shyake),
    (name = "storage", disk = (path = "/var/lib/shyake", writable = true)),
    (name = "internet", network = .internet),
  ],
  sockets = [
    (name = "http", address = "127.0.0.1:8080", http = (), service = "shyake"),
  ],
);

const shyake :Workerd.Worker = (
  modules = [(name = "index.js", esModule = embed "../dist/index.js")],
  compatibilityDate = "2026-11-01",
  compatibilityFlags = [
    "webcrypto_modern_algorithms", "global_fetch_strictly_public", "enable_request_signal",
  ],
  bindings = [
    (name = "SHYAKE_STORE", durableObjectNamespace = "InstanceStore"),
    (name = "SHYAKE_HOST", text = "eee.coffee"),
    (name = "SHYAKE_REGISTRATION", text = "invite"),
    (name = "SHYAKE_INVITES", text = "[]"),
    (name = "SHYAKE_RESERVED_LOCALS", text = "admin,postmaster"),
    (name = "SHYAKE_FEDERATION", text = "open"),
    (name = "SHYAKE_FEDERATION_ALLOWLIST", text = ""),
    (name = "SHYAKE_POW_BITS", text = "22"),
    (name = "SHYAKE_MAX_ENVELOPE_SIZE", text = "262144"),
    (name = "SHYAKE_MAX_MAILBOX_BYTES", text = "67108864"),
    (name = "SHYAKE_RATE_LIMIT", text = "600"),
    (name = "SHYAKE_ADMIN_SECRET", fromEnvironment = "SHYAKE_ADMIN_SECRET"),
  ],
  durableObjectNamespaces = [
    (className = "InstanceStore", uniqueKey = "shyake-instance-store", enableSql = true),
  ],
  durableObjectStorage = (localDisk = "storage"),
  globalOutbound = "internet",
);

# SPEC.md §10.5: public addresses only. workerd checks every address a
# lookup returns before it connects. Its "public" set misses some blocks of
# the §10.5 table, so the deny list names all of them, and every IPv6 block
# outside 2000::/3. That denies IPv4-mapped IPv6 addresses (::ffff:0:0/96)
# whole, which is stricter than §10.5.
const internet :Workerd.Network = (
  allow = ["public"],
  deny = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
    "::/3", "4000::/2", "8000::/1",
  ],
  tlsOptions = (trustBrowserCas = true),
);

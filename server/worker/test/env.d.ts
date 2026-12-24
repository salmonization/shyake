declare namespace Cloudflare {
  interface Env {
    SHYAKE_STORE: DurableObjectNamespace<import('../src/store').InstanceStore>;
  }
}

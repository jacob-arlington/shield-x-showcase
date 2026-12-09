import { strict as assert } from 'node:assert';
import test from 'node:test';
import { webcrypto } from 'node:crypto';
import { handleRequest } from '../src/worker.mjs';

if (!globalThis.crypto) globalThis.crypto = webcrypto;

class MemoryKv {
  constructor() {
    this.values = new Map();
  }

  async put(key, value) {
    this.values.set(key, value);
  }

  async get(key, type) {
    const value = this.values.get(key);
    return type === 'json' && value ? JSON.parse(value) : value || null;
  }

  async delete(key) {
    this.values.delete(key);
  }
}

function environment() {
  return {
    CLOUDFLARE_OAUTH_CLIENT_ID: 'shieldx-test-public-client',
    CLOUDFLARE_OAUTH_REDIRECT_URI: 'https://connect.example.test/cloudflare/callback',
    OAUTH_BROKER: new MemoryKv(),
  };
}

test('relays a PKCE-bound authorization code without retaining it after redemption', async () => {
  const env = environment();
  const pluginState = 'a'.repeat(43);
  const challenge = 'b'.repeat(43);
  const returnUrl = 'https://customer.example.test/wp-admin/admin-post.php?action=shieldx_cloudflare_oauth_callback';
  const startUrl = new URL('https://connect.example.test/cloudflare/start');
  startUrl.search = new URLSearchParams({
    state: pluginState,
    code_challenge: challenge,
    return_url: returnUrl,
    scope: 'zone.read zone-settings.read account-rulesets.read account-rulesets.write cache-settings.read cache-settings.write',
  }).toString();

  const started = await handleRequest(new Request(startUrl), env);
  assert.equal(started.status, 302);
  const authorization = new URL(started.headers.get('location'));
  assert.equal(authorization.origin, 'https://dash.cloudflare.com');
  assert.equal(authorization.searchParams.get('code_challenge'), challenge);
  assert.equal(authorization.searchParams.get('redirect_uri'), env.CLOUDFLARE_OAUTH_REDIRECT_URI);
  assert.equal(authorization.searchParams.get('scope'), 'zone.read zone-settings.read account-rulesets.read account-rulesets.write cache-settings.read cache-settings.write');
  const brokerState = authorization.searchParams.get('state');

  const completed = await handleRequest(new Request(`https://connect.example.test/cloudflare/callback?state=${brokerState}&code=cloudflare-auth-code`), env);
  assert.equal(completed.status, 302);
  const localCallback = new URL(completed.headers.get('location'));
  assert.equal(localCallback.origin, 'https://customer.example.test');
  assert.equal(localCallback.searchParams.get('state'), pluginState);
  const ticket = localCallback.searchParams.get('handoff');

  const redeemed = await handleRequest(new Request(`https://connect.example.test/cloudflare/redeem?ticket=${ticket}&state=${pluginState}`), env);
  assert.equal(redeemed.status, 200);
  assert.deepEqual(await redeemed.json(), { code: 'cloudflare-auth-code' });

  const replayed = await handleRequest(new Request(`https://connect.example.test/cloudflare/redeem?ticket=${ticket}&state=${pluginState}`), env);
  assert.equal(replayed.status, 400);
});

test('rejects a broker start request that would redirect to an arbitrary page', async () => {
  const env = environment();
  const response = await handleRequest(new Request('https://connect.example.test/cloudflare/start?state=' + 'a'.repeat(43) + '&code_challenge=' + 'b'.repeat(43) + '&return_url=https%3A%2F%2Fevil.example%2F&scope=zone.read'), env);

  assert.equal(response.status, 400);
});

const AUTHORIZATION_ENDPOINT = 'https://dash.cloudflare.com/oauth2/auth';
const CALLBACK_PATH = '/cloudflare/callback';
const START_PATH = '/cloudflare/start';
const REDEEM_PATH = '/cloudflare/redeem';
const TRANSACTION_TTL_SECONDS = 600;
const HANDOFF_TTL_SECONDS = 120;
const ALLOWED_SCOPES = new Set([
  'zone.read',
  'zone-settings.read',
  'zone-settings.write',
  'zone-waf.read',
  'zone-waf.write',
  'account-rulesets.read',
  'account-rulesets.write',
  'cache-settings.read',
  'cache-settings.write',
]);

export default {
  fetch(request, env) {
    return handleRequest(request, env);
  },
};

export async function handleRequest(request, env) {
  const url = new URL(request.url);
  if (request.method !== 'GET') {
    return json({ error: 'method_not_allowed' }, 405);
  }
  if (url.pathname === '/health') {
    return json({ ok: true }, 200);
  }
  if (url.pathname === START_PATH) {
    return start(request, env);
  }
  if (url.pathname === CALLBACK_PATH) {
    return callback(request, env);
  }
  if (url.pathname === REDEEM_PATH) {
    return redeem(request, env);
  }
  return json({ error: 'not_found' }, 404);
}

async function start(request, env) {
  const url = new URL(request.url);
  const state = url.searchParams.get('state') || '';
  const challenge = url.searchParams.get('code_challenge') || '';
  const returnUrl = url.searchParams.get('return_url') || '';
  const scopes = normalizeScopes(url.searchParams.get('scope') || '');
  const redirectUri = configuredRedirectUri(env);
  if (!validState(state) || !validChallenge(challenge) || !validSiteCallback(returnUrl) || scopes.length === 0 || !redirectUri || !validClientId(env.CLOUDFLARE_OAUTH_CLIENT_ID) || !env.OAUTH_BROKER) {
    return json({ error: 'invalid_authorization_request' }, 400);
  }

  const brokerState = randomToken();
  await env.OAUTH_BROKER.put(`transaction:${brokerState}`, JSON.stringify({
    plugin_state: state,
    code_challenge: challenge,
    return_url: returnUrl,
    scope: scopes.join(' '),
  }), { expirationTtl: TRANSACTION_TTL_SECONDS });

  const authorizationUrl = new URL(AUTHORIZATION_ENDPOINT);
  authorizationUrl.search = new URLSearchParams({
    response_type: 'code',
    client_id: env.CLOUDFLARE_OAUTH_CLIENT_ID,
    redirect_uri: redirectUri,
    scope: scopes.join(' '),
    state: brokerState,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  }).toString();

  return redirect(authorizationUrl.toString());
}

async function callback(request, env) {
  const url = new URL(request.url);
  const brokerState = url.searchParams.get('state') || '';
  const record = validState(brokerState) && env.OAUTH_BROKER
    ? await env.OAUTH_BROKER.get(`transaction:${brokerState}`, 'json')
    : null;
  if (!record || !validSiteCallback(record.return_url)) {
    return json({ error: 'authorization_expired' }, 400);
  }
  await env.OAUTH_BROKER.delete(`transaction:${brokerState}`);

  const localCallback = new URL(record.return_url);
  localCallback.searchParams.set('state', record.plugin_state);
  const denied = url.searchParams.get('error');
  if (denied) {
    localCallback.searchParams.set('error', 'access_denied');
    return redirect(localCallback.toString());
  }
  const code = url.searchParams.get('code') || '';
  if (!validCode(code)) {
    localCallback.searchParams.set('error', 'authorization_failed');
    return redirect(localCallback.toString());
  }

  const ticket = randomToken();
  await env.OAUTH_BROKER.put(`handoff:${ticket}`, JSON.stringify({
    code,
    state_hash: await sha256(record.plugin_state),
  }), { expirationTtl: HANDOFF_TTL_SECONDS });
  localCallback.searchParams.set('handoff', ticket);

  return redirect(localCallback.toString());
}

async function redeem(request, env) {
  const url = new URL(request.url);
  const ticket = url.searchParams.get('ticket') || '';
  const state = url.searchParams.get('state') || '';
  if (!validTicket(ticket) || !validState(state) || !env.OAUTH_BROKER) {
    return json({ error: 'invalid_handoff' }, 400);
  }
  const record = await env.OAUTH_BROKER.get(`handoff:${ticket}`, 'json');
  if (!record || !validCode(record.code) || record.state_hash !== await sha256(state)) {
    return json({ error: 'invalid_handoff' }, 400);
  }
  await env.OAUTH_BROKER.delete(`handoff:${ticket}`);

  return json({ code: record.code }, 200);
}

function configuredRedirectUri(env) {
  const value = typeof env.CLOUDFLARE_OAUTH_REDIRECT_URI === 'string' ? env.CLOUDFLARE_OAUTH_REDIRECT_URI.trim() : '';
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.pathname === CALLBACK_PATH && !url.search && !url.hash ? url.toString() : '';
  } catch {
    return '';
  }
}

function normalizeScopes(value) {
  const scopes = [...new Set(value.trim().split(/\s+/).filter((scope) => ALLOWED_SCOPES.has(scope)))];
  return scopes.length > 0 && scopes.join(' ') === value.trim() ? scopes : [];
}

function validSiteCallback(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:'
      && !url.username
      && !url.password
      && !url.hash
      && url.pathname.endsWith('/wp-admin/admin-post.php')
      && url.searchParams.getAll('action').length === 1
      && url.searchParams.get('action') === 'shieldx_cloudflare_oauth_callback';
  } catch {
    return false;
  }
}

function validState(value) {
  return /^[A-Za-z0-9_-]{32,128}$/.test(value);
}

function validChallenge(value) {
  return /^[A-Za-z0-9_-]{43,128}$/.test(value);
}

function validTicket(value) {
  return /^[A-Za-z0-9_-]{43,128}$/.test(value);
}

function validCode(value) {
  return typeof value === 'string' && value.length >= 8 && value.length <= 2048 && !/[\x00-\x1F\x7F]/.test(value);
}

function validClientId(value) {
  return typeof value === 'string' && /^[A-Za-z0-9._~-]{8,300}$/.test(value);
}

function randomToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

function redirect(location) {
  return new Response(null, {
    status: 302,
    headers: {
      Location: location,
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
    },
  });
}

function json(payload, status) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
    },
  });
}

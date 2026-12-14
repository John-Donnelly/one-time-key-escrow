// Minimal Cloudflare Workers surface over the escrow.
//
// Deliberately small: this repository demonstrates the escrow mechanism, not a
// product. There is no billing, no accounts and no delivery.
//
// NOT SAFE TO EXPOSE AS-IS. Every route here is unauthenticated, so anyone who
// knows a record id can read its status and metadata or burn its key. A real
// deployment must put sender authentication in front of /seal, /burn and
// /status, and rate limiting in front of /claim.

import { Escrow, EscrowError } from './escrow.js';

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const [, action, id] = url.pathname.split('/');
    if (!id) return json({ error: 'missing id' }, 400);

    const stub = env.ESCROW.get(env.ESCROW.idFromName(id));
    return stub.fetch(new Request(`https://escrow/${action}`, {
      method: req.method,
      headers: req.headers,
      body: req.method === 'GET' ? undefined : await req.text(),
    }));
  },
};

export class EscrowDO {
  constructor(state, env) {
    this.state = state;
    this.escrow = new Escrow({ storage: state.storage, masterKeyB64: env.MASTER_KEY });
  }

  async fetch(req) {
    const action = new URL(req.url).pathname.slice(1);
    // A body that is not JSON is the caller's error, not a server fault.
    const body = async () => {
      try { return await req.json(); } catch { throw new EscrowError('invalid', 400, { field: 'body' }); }
    };
    try {
      switch (action) {
        case 'seal': {
          const { id, key_b64, token, pin, ttl_seconds, meta } = await body();
          let key;
          try { key = Uint8Array.from(atob(key_b64), (c) => c.charCodeAt(0)); } catch {
            throw new EscrowError('invalid', 400, { field: 'key' });
          }
          return json(await this.escrow.seal({
            id,
            key,
            token, pin, ttlSeconds: ttl_seconds, meta,
          }));
        }
        case 'claim': {
          const { token, pin } = await body();
          const { key, meta } = await this.escrow.claim({ token, pin });
          return json({ key_b64: btoa(String.fromCharCode(...key)), meta });
        }
        case 'burn':
          return json(await this.escrow.burn('cancelled'));
        case 'status':
          return json(await this.escrow.status());
        default:
          return json({ error: 'not found' }, 404);
      }
    } catch (err) {
      if (err instanceof EscrowError) return json({ error: err.code, ...err.detail }, err.status);
      throw err;
    }
  }

  async alarm() {
    await this.escrow.onAlarm();
  }
}

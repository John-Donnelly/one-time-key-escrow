import { describe, it, expect } from 'vitest';
import { seal, open, generateKey, sha256Hex, FORMAT } from '../src/crypto.js';

const blobOf = (bytes) => new Blob([bytes]);
// crypto.getRandomValues refuses more than 65,536 bytes per call.
const rand = (n) => {
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65536) {
    crypto.getRandomValues(out.subarray(o, Math.min(o + 65536, n)));
  }
  return out;
};

describe('chunked AES-256-GCM', () => {
  it('round-trips a small payload', async () => {
    const key = generateKey();
    const plain = rand(1024);
    const sealed = await seal(blobOf(plain), key);
    const opened = await open(sealed, key);
    expect(new Uint8Array(await opened.arrayBuffer())).toEqual(plain);
  });

  it('round-trips a payload spanning several chunks', async () => {
    const key = generateKey();
    const plain = rand(FORMAT.CHUNK_BYTES * 2 + 17);
    const sealed = await seal(blobOf(plain), key);
    const opened = await open(sealed, key);
    expect(new Uint8Array(await opened.arrayBuffer())).toEqual(plain);
  });

  it('round-trips an empty payload', async () => {
    const key = generateKey();
    const sealed = await seal(blobOf(new Uint8Array(0)), key);
    expect(sealed.size).toBe(FORMAT.HEADER_LEN + 4 + 16);
    expect((await open(sealed, key)).size).toBe(0);
  });

  it('authenticates empty files', async () => {
    const sealed = await seal(blobOf(new Uint8Array(0)), generateKey());
    await expect(open(sealed, generateKey())).rejects.toThrow();
  });

  it('rejects the wrong key', async () => {
    const sealed = await seal(blobOf(rand(512)), generateKey());
    await expect(open(sealed, generateKey())).rejects.toThrow();
  });

  it('rejects a single flipped ciphertext byte', async () => {
    const key = generateKey();
    const sealed = await seal(blobOf(rand(4096)), key);
    const bytes = new Uint8Array(await sealed.arrayBuffer());
    bytes[bytes.length - 1] ^= 0x01;            // last byte is inside the GCM tag
    await expect(open(new Blob([bytes]), key)).rejects.toThrow();
  });

  it('rejects a truncated payload', async () => {
    const key = generateKey();
    const sealed = await seal(blobOf(rand(4096)), key);
    const bytes = new Uint8Array(await sealed.arrayBuffer());
    await expect(open(new Blob([bytes.slice(0, bytes.length - 8)]), key)).rejects.toThrow();
  });

  it('round-trips an exact chunk boundary', async () => {
    const key = generateKey();
    const plain = rand(FORMAT.CHUNK_BYTES);
    const sealed = await seal(blobOf(plain), key);
    expect(await sha256Hex(await open(sealed, key))).toBe(await sha256Hex(plain));
  });

  // Walk the record framing so tests can cut a sealed file on exact record
  // boundaries, which is where an unauthenticated end of file would hide.
  const records = (bytes) => {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const out = [];
    for (let off = FORMAT.HEADER_LEN; off < bytes.length;) {
      const len = view.getUint32(off);
      out.push({ start: off, end: off + 4 + len });
      off += 4 + len;
    }
    return out;
  };
  const sealedBytes = async (plain, key) => new Uint8Array(await (await seal(blobOf(plain), key)).arrayBuffer());

  it('rejects a file cut on a chunk boundary (tail truncation)', async () => {
    const key = generateKey();
    const bytes = await sealedBytes(rand(FORMAT.CHUNK_BYTES * 2 + 1000), key);
    const recs = records(bytes);
    expect(recs.length).toBe(4);                 // three data records + the final record
    // Every data record that survives is individually valid, so only the
    // missing final record can reveal that the tail is gone.
    for (const keep of [1, 2, 3]) {
      await expect(open(new Blob([bytes.slice(0, recs[keep - 1].end)]), key))
        .rejects.toThrow(/integrity verification failed/);
    }
  });

  it('rejects a dropped tail even when the original final record is re-attached', async () => {
    const key = generateKey();
    const bytes = await sealedBytes(rand(FORMAT.CHUNK_BYTES * 2 + 1000), key);
    const recs = records(bytes);
    const final = bytes.slice(recs[3].start, recs[3].end);
    const forged = new Blob([bytes.slice(0, recs[1].end), final]);   // chunks 0,1 + final
    await expect(open(forged, key)).rejects.toThrow();
  });

  it('rejects reordered chunks', async () => {
    const key = generateKey();
    const bytes = await sealedBytes(rand(FORMAT.CHUNK_BYTES * 2), key);
    const recs = records(bytes);
    const swapped = new Blob([
      bytes.slice(0, FORMAT.HEADER_LEN),
      bytes.slice(recs[1].start, recs[1].end),
      bytes.slice(recs[0].start, recs[0].end),
      bytes.slice(recs[2].start),
    ]);
    await expect(open(swapped, key)).rejects.toThrow();
  });

  it('rejects bytes appended after the final record', async () => {
    const key = generateKey();
    const bytes = await sealedBytes(rand(2048), key);
    await expect(open(new Blob([bytes, new Uint8Array(4)]), key)).rejects.toThrow(/Invalid sealed file/);
    await expect(open(new Blob([bytes, bytes.slice(FORMAT.HEADER_LEN)]), key)).rejects.toThrow();
  });

  it('rejects a header with no records at all', async () => {
    const key = generateKey();
    const bytes = await sealedBytes(rand(64), key);
    await expect(open(new Blob([bytes.slice(0, FORMAT.HEADER_LEN)]), key))
      .rejects.toThrow(/integrity verification failed/);
  });

  it('does not silently accept the unauthenticated OTK1 format', async () => {
    const legacy = new Uint8Array(FORMAT.HEADER_LEN);
    legacy.set(new TextEncoder().encode('OTK1'));
    await expect(open(new Blob([legacy]), generateKey())).rejects.toThrow(/bad header/);
  });

  it('refuses keys that are not 256 bits', async () => {
    await expect(seal(blobOf(rand(16)), new Uint8Array(16))).rejects.toThrow(/256-bit/);
    const sealed = await seal(blobOf(rand(16)), generateKey());
    await expect(open(sealed, new Uint8Array(16))).rejects.toThrow(/256-bit/);
  });

  it('rejects a foreign header', async () => {
    await expect(open(new Blob([rand(64)]), generateKey()))
      .rejects.toThrow(/bad header/);
  });

  it('never reuses an IV prefix across seals', async () => {
    const key = generateKey();
    const prefixOf = async (b) =>
      [...new Uint8Array(await b.slice(FORMAT.MAGIC_LEN, FORMAT.HEADER_LEN).arrayBuffer())].join();
    const seen = new Set();
    for (let i = 0; i < 32; i++) seen.add(await prefixOf(await seal(blobOf(rand(64)), key)));
    expect(seen.size).toBe(32);
  });

  it('produces different ciphertext for identical plaintext and key', async () => {
    const key = generateKey();
    const plain = blobOf(rand(2048));
    const a = new Uint8Array(await (await seal(plain, key)).arrayBuffer());
    const b = new Uint8Array(await (await seal(plain, key)).arrayBuffer());
    expect(a).not.toEqual(b);
  });

  it('reports progress monotonically up to the total', async () => {
    const key = generateKey();
    const seen = [];
    await seal(blobOf(rand(FORMAT.CHUNK_BYTES * 2)), key, (done, total) => seen.push([done, total]));
    expect(seen.at(-1)).toEqual([FORMAT.CHUNK_BYTES * 2, FORMAT.CHUNK_BYTES * 2]);
    expect(seen.map(([d]) => d)).toEqual([...seen.map(([d]) => d)].sort((x, y) => x - y));
  });

  it('hashes blobs and byte arrays identically', async () => {
    const bytes = rand(256);
    expect(await sha256Hex(blobOf(bytes))).toBe(await sha256Hex(bytes));
  });
});

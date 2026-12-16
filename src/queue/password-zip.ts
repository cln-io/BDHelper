/**
 * Minimal ZIP writer with traditional PKWARE ("ZipCrypto") encryption, one stored (uncompressed) entry.
 *
 * Used by the dashboard download: the console's remote-shell archive is fetched WITHOUT a console-side
 * password (the console UI requires a 12+ character complex password, so "infected" is refused there),
 * and wrapped here with DOWNLOAD_ARCHIVE_PASSWORD (default "infected", the IR convention that keeps
 * mail gateways and AV from touching samples). ZipCrypto is weak crypto by design: it is a handling
 * convention, not a confidentiality control; every unzip / 7-Zip / Windows Explorer opens it.
 */
import crypto from 'crypto';

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(buf: Buffer, crc = 0): number {
  let c = (crc ^ 0xffffffff) >>> 0;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** One-byte CRC step used by the ZipCrypto key schedule. */
const crcByte = (crc: number, b: number): number => (CRC_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8)) >>> 0;

/** Traditional PKWARE key schedule (also used to verify the console's quarantine archives, src/dashboard/quarantine.ts). */
export class ZipCryptoKeys {
  private k0 = 0x12345678;
  private k1 = 0x23456789;
  private k2 = 0x34567890;
  constructor(password: Buffer) {
    for (const b of password) this.update(b);
  }
  update(b: number): void {
    this.k0 = crcByte(this.k0, b);
    this.k1 = (Math.imul((this.k1 + (this.k0 & 0xff)) >>> 0, 134775813) + 1) >>> 0;
    this.k2 = crcByte(this.k2, this.k1 >>> 24);
  }
  streamByte(): number {
    const t = (this.k2 | 2) & 0xffff;
    return (Math.imul(t, t ^ 1) >>> 8) & 0xff;
  }
  encrypt(data: Buffer): Buffer {
    const out = Buffer.allocUnsafe(data.length);
    for (let i = 0; i < data.length; i++) {
      out[i] = data[i] ^ this.streamByte();
      this.update(data[i]);
    }
    return out;
  }
  decrypt(data: Buffer): Buffer {
    const out = Buffer.allocUnsafe(data.length);
    for (let i = 0; i < data.length; i++) {
      out[i] = data[i] ^ this.streamByte();
      this.update(out[i]);
    }
    return out;
  }
}

function dosTime(d: Date): { time: number; date: number } {
  return {
    time: (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | Math.floor(d.getUTCSeconds() / 2),
    date: ((Math.max(d.getUTCFullYear(), 1980) - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate(),
  };
}

/** A ZIP holding `content` as `entryName` (stored), encrypted with `password` when it is non-empty. */
export function buildZip(content: Buffer, entryName: string, password: string, now: Date = new Date()): Buffer {
  // No Zip64: 32-bit size fields (DOWNLOAD_MAX_BYTES defaults to 512 MiB, far below)
  if (content.length > 0xffffffff - 4096) throw new Error('Content too large for the download ZIP (over 4 GiB, Zip64 is not supported)');
  const name = Buffer.from(entryName.replace(/[\\/]+/g, '_') || 'file', 'utf8');
  const crc = crc32(content);
  const { time, date } = dosTime(now);
  let data = content;
  let flags = 0x0800; // UTF-8 name
  if (password) {
    flags |= 0x0001;
    const keys = new ZipCryptoKeys(Buffer.from(password, 'utf8'));
    const header = crypto.randomBytes(12);
    header[11] = crc >>> 24; // check byte (no data descriptor)
    data = Buffer.concat([keys.encrypt(header), keys.encrypt(content)]);
  }
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(flags, 6);
  local.writeUInt16LE(0, 8); // stored
  local.writeUInt16LE(time, 10);
  local.writeUInt16LE(date, 12);
  local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(content.length, 22);
  local.writeUInt16LE(name.length, 26);
  local.writeUInt16LE(0, 28);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(flags, 8);
  central.writeUInt16LE(0, 10);
  central.writeUInt16LE(time, 12);
  central.writeUInt16LE(date, 14);
  central.writeUInt32LE(crc, 16);
  central.writeUInt32LE(data.length, 20);
  central.writeUInt32LE(content.length, 24);
  central.writeUInt16LE(name.length, 28);
  central.writeUInt32LE(0, 42); // local header offset
  const centralOffset = local.length + name.length + data.length;
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + name.length, 12);
  end.writeUInt32LE(centralOffset, 16);
  return Buffer.concat([local, name, data, central, name, end]);
}

/** Read back a single-entry archive written by buildZip (tests). */
export function readZip(zip: Buffer, password: string): { name: string; content: Buffer } {
  if (zip.readUInt32LE(0) !== 0x04034b50) throw new Error('not a zip');
  const flags = zip.readUInt16LE(6);
  const crc = zip.readUInt32LE(14);
  const size = zip.readUInt32LE(18);
  const nameLen = zip.readUInt16LE(26);
  const extraLen = zip.readUInt16LE(28);
  const name = zip.subarray(30, 30 + nameLen).toString('utf8');
  let data = zip.subarray(30 + nameLen + extraLen, 30 + nameLen + extraLen + size);
  const encrypted = (flags & 1) !== 0;
  if (encrypted) {
    const keys = new ZipCryptoKeys(Buffer.from(password, 'utf8'));
    const plain = keys.decrypt(Buffer.from(data));
    if (plain[11] !== crc >>> 24) throw new Error('wrong password');
    data = plain.subarray(12);
  }
  // ZipCrypto's check byte is one byte of the CRC: a wrong password passes it 1 time in 256 (the header is random),
  // and only the CRC of the decrypted data tells. For an encrypted entry that is the wrong password.
  if (crc32(Buffer.from(data)) !== crc) throw new Error(encrypted ? 'wrong password (crc mismatch after decryption)' : 'crc mismatch');
  return { name, content: Buffer.from(data) };
}

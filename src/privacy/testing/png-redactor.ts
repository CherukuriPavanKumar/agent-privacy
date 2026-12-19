// Pure-TypeScript PNG encoder/decoder and pixel-level redactor for deterministic Node/Vitest tests.
// Uses only node:zlib (zero external dependencies). Never imported in extension bundles.
import { deflateSync, inflateSync } from 'node:zlib';
import type { ImageRedactor, PixelRedactionRect } from '../screenshot-sanitizer';

const PNG_SIG = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

export interface RgbaImage {
  width: number;
  height: number;
  /** Row-major RGBA pixels (length = width * height * 4). */
  data: Uint8Array;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type: string, data: Uint8Array): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcInput = Buffer.concat([typeBuf, Buffer.from(data)]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([len, typeBuf, Buffer.from(data), crcBuf]);
}

export function encodePng(img: RgbaImage): string {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(img.width, 0);
  ihdr.writeUInt32BE(img.height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = img.width * 4;
  const raw = Buffer.alloc((stride + 1) * img.height);
  for (let y = 0; y < img.height; y++) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0; // filter type None
    raw.set(img.data.subarray(y * stride, (y + 1) * stride), rowStart + 1);
  }
  const idat = deflateSync(raw);
  const out = Buffer.concat([PNG_SIG, makeChunk('IHDR', ihdr), makeChunk('IDAT', idat), makeChunk('IEND', Buffer.alloc(0))]);
  return out.toString('base64');
}

export function decodePng(base64: string): RgbaImage {
  const buf = Buffer.from(base64, 'base64');
  if (buf.length < 8 || !buf.subarray(0, 8).equals(PNG_SIG)) {
    throw new Error('Not a valid PNG image');
  }
  let offset = 8;
  let width = 0;
  let height = 0;
  let colorType = 6;
  const idatParts: Buffer[] = [];
  while (offset + 8 <= buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const data = buf.subarray(offset + 8, offset + 8 + len);
    offset += 12 + len;
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      colorType = data[9];
    } else if (type === 'IDAT') {
      idatParts.push(data);
    } else if (type === 'IEND') {
      break;
    }
  }
  if (!width || !height || colorType !== 6) {
    throw new Error(`Unsupported PNG format: ${width}x${height} colorType=${colorType}`);
  }
  const raw = inflateSync(Buffer.concat(idatParts));
  const stride = width * 4;
  const pixels = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1);
    const filter = raw[rowStart];
    const row = raw.subarray(rowStart + 1, rowStart + 1 + stride);
    if (filter !== 0) {
      throw new Error(`Unsupported PNG filter type ${filter}`);
    }
    pixels.set(row, y * stride);
  }
  return { width, height, data: pixels };
}

export function createSolidPng(
  width: number,
  height: number,
  color: [number, number, number, number] = [255, 255, 255, 255],
): RgbaImage {
  const data = new Uint8Array(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    data[i * 4] = color[0];
    data[i * 4 + 1] = color[1];
    data[i * 4 + 2] = color[2];
    data[i * 4 + 3] = color[3];
  }
  return { width, height, data };
}

export function paintRect(
  img: RgbaImage,
  x: number,
  y: number,
  width: number,
  height: number,
  color: [number, number, number, number],
): void {
  const x0 = Math.max(0, Math.floor(x));
  const y0 = Math.max(0, Math.floor(y));
  const x1 = Math.min(img.width, Math.ceil(x + width));
  const y1 = Math.min(img.height, Math.ceil(y + height));
  for (let py = y0; py < y1; py++) {
    for (let px = x0; px < x1; px++) {
      const idx = (py * img.width + px) * 4;
      img.data[idx] = color[0];
      img.data[idx + 1] = color[1];
      img.data[idx + 2] = color[2];
      img.data[idx + 3] = color[3];
    }
  }
}

export function getPixel(img: RgbaImage, x: number, y: number): [number, number, number, number] {
  const idx = (y * img.width + x) * 4;
  return [img.data[idx], img.data[idx + 1], img.data[idx + 2], img.data[idx + 3]];
}

/** Opaque pixel-level mask color matching OffscreenCanvasRedactor (`#111827`). */
export const OPAQUE_MASK_RGBA: [number, number, number, number] = [0x11, 0x18, 0x27, 0xff];

/** Deterministic Node-compatible ImageRedactor for Vitest screenshot verification. */
export class NodePngRedactor implements ImageRedactor {
  readonly paintedRects: PixelRedactionRect[] = [];

  async redact(
    base64: string,
    _mimeType: 'image/png' | 'image/jpeg' | 'image/webp',
    rects: PixelRedactionRect[],
    expectedSize: { width: number; height: number },
  ): Promise<{ base64: string; width: number; height: number }> {
    const img = decodePng(base64);
    if (img.width !== expectedSize.width || img.height !== expectedSize.height) {
      throw new Error('PNG dimensions mismatch');
    }
    for (const rect of rects) {
      this.paintedRects.push(rect);
      paintRect(img, rect.x, rect.y, rect.width, rect.height, OPAQUE_MASK_RGBA);
    }
    return { base64: encodePng(img), width: img.width, height: img.height };
  }
}

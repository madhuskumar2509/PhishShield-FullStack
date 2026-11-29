import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

export const ALLOWED_ML_PACKAGE_FILES = [
  'datasets/README.md',
  'datasets/phishing_urls.csv',
  'ml-service/Dockerfile',
  'ml-service/app.py',
  'ml-service/evaluate_model.py',
  'ml-service/feature_extractor.py',
  'ml-service/features.py',
  'ml-service/fetch_public_dataset.py',
  'ml-service/main.py',
  'ml-service/requirements.txt',
  'ml-service/tests/test_ml.py',
  'ml-service/tests/test_ml_service.py',
  'ml-service/train.py',
  'ml-service/train_model.py',
] as const;

const FORBIDDEN_SECRET_PATTERNS = [
  /sb_secret_[A-Za-z0-9_-]+/,
  /sb_publishable_[A-Za-z0-9_-]+/,
  /AIza[0-9A-Za-z_-]{20,}/,
  /eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}/,
  /(?:^|\n)\s*(?:SUPABASE_SECRET_KEY|VIRUSTOTAL_API_KEY|GEMINI_API_KEY|ML_SERVICE_API_KEY)\s*=\s*["']?[A-Za-z0-9_-]{8,}/m,
];

interface ZipEntryRecord {
  nameBuf: Buffer;
  crc: number;
  compressed: Buffer;
  uncompressedSize: number;
  offset: number;
  dosTime: number;
  dosDate: number;
}

function toDosDateTime(date: Date): { dosTime: number; dosDate: number } {
  const year = Math.max(1980, date.getUTCFullYear());
  const dosDate = ((year - 1980) << 9) | ((date.getUTCMonth() + 1) << 5) | date.getUTCDate();
  const dosTime =
    (date.getUTCHours() << 11) | (date.getUTCMinutes() << 5) | Math.floor(date.getUTCSeconds() / 2);
  return { dosTime, dosDate };
}

export function buildMlTrainingPackageZip(workspaceRoot = process.cwd()): {
  buffer: Buffer;
  fileList: string[];
} {
  const resolvedRoot = path.resolve(workspaceRoot);
  const localChunks: Buffer[] = [];
  const entries: ZipEntryRecord[] = [];
  const fileList: string[] = [];
  let offset = 0;

  for (const relPath of ALLOWED_ML_PACKAGE_FILES) {
    // Reject any env, secret, or traversal path even if allowlist is ever edited
    if (
      relPath.includes('..') ||
      path.basename(relPath).startsWith('.env') ||
      relPath.includes('artifacts')
    ) {
      continue;
    }

    const absPath = path.resolve(resolvedRoot, relPath);
    if (!absPath.startsWith(resolvedRoot + path.sep)) {
      throw new Error(`Unsafe path outside workspace rejected: ${relPath}`);
    }
    if (!fs.existsSync(absPath) || !fs.statSync(absPath).isFile()) {
      throw new Error(`Required ML training file missing: ${relPath}`);
    }

    const rawData = fs.readFileSync(absPath);
    const textPreview = rawData.toString('utf8');
    for (const pattern of FORBIDDEN_SECRET_PATTERNS) {
      if (pattern.test(textPreview)) {
        throw new Error(`Refusing to package file containing secret pattern: ${relPath}`);
      }
    }

    const stats = fs.statSync(absPath);
    const { dosTime, dosDate } = toDosDateTime(stats.mtime);
    const nameBuf = Buffer.from(relPath.replace(/\\/g, '/'), 'utf8');
    const crc = zlib.crc32(rawData) >>> 0;
    const compressed = zlib.deflateRawSync(rawData, { level: 6 });

    // Local File Header (30 bytes + filename)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0); // signature
    lfh.writeUInt16LE(20, 4); // version needed (2.0)
    lfh.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    lfh.writeUInt16LE(8, 8); // compression method: deflate
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(rawData.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28); // extra length

    localChunks.push(lfh, nameBuf, compressed);
    entries.push({
      nameBuf,
      crc,
      compressed,
      uncompressedSize: rawData.length,
      offset,
      dosTime,
      dosDate,
    });
    fileList.push(relPath);
    offset += lfh.length + nameBuf.length + compressed.length;
  }

  // Central Directory Headers
  const centralChunks: Buffer[] = [];
  let centralSize = 0;

  for (const entry of entries) {
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0); // central dir signature
    cdh.writeUInt16LE(20, 4); // version made by
    cdh.writeUInt16LE(20, 6); // version needed
    cdh.writeUInt16LE(0x0800, 8); // UTF-8 flag
    cdh.writeUInt16LE(8, 10); // deflate
    cdh.writeUInt16LE(entry.dosTime, 12);
    cdh.writeUInt16LE(entry.dosDate, 14);
    cdh.writeUInt32LE(entry.crc, 16);
    cdh.writeUInt32LE(entry.compressed.length, 20);
    cdh.writeUInt32LE(entry.uncompressedSize, 24);
    cdh.writeUInt16LE(entry.nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30); // extra len
    cdh.writeUInt16LE(0, 32); // comment len
    cdh.writeUInt16LE(0, 34); // disk number
    cdh.writeUInt16LE(0, 36); // internal attrs
    cdh.writeUInt32LE(0, 38); // external attrs
    cdh.writeUInt32LE(entry.offset, 42);

    centralChunks.push(cdh, entry.nameBuf);
    centralSize += cdh.length + entry.nameBuf.length;
  }

  // End of Central Directory (22 bytes)
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return {
    buffer: Buffer.concat([...localChunks, ...centralChunks, eocd]),
    fileList,
  };
}

import jpeg from 'jpeg-js';
import jsQR from 'jsqr';
import { PNG } from 'pngjs';
import { db } from '../db/repository.ts';
import { analyzeUrl } from './urlAnalyzer.ts';

function isPngBuffer(buf: Buffer): boolean {
  return (
    buf.length > 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47
  );
}

function isJpegBuffer(buf: Buffer): boolean {
  return buf.length > 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
}

export function decodeQrFromImageBuffer(buffer: Buffer, mimeType: string): {
  ok: boolean;
  error?: string;
  payload?: string;
} {
  try {
    let width = 0;
    let height = 0;
    let rgba: Uint8ClampedArray;

    if (mimeType === 'image/png' || isPngBuffer(buffer)) {
      if (!isPngBuffer(buffer)) {
        return { ok: false, error: 'File signature does not match a valid PNG image.' };
      }
      const parsed = PNG.sync.read(buffer);
      width = parsed.width;
      height = parsed.height;
      rgba = new Uint8ClampedArray(parsed.data);
    } else if (mimeType === 'image/jpeg' || mimeType === 'image/jpg' || isJpegBuffer(buffer)) {
      if (!isJpegBuffer(buffer)) {
        return { ok: false, error: 'File signature does not match a valid JPEG image.' };
      }
      const parsed = jpeg.decode(buffer, { useTArray: true });
      width = parsed.width;
      height = parsed.height;
      rgba = new Uint8ClampedArray(parsed.data);
    } else {
      return { ok: false, error: 'Unsupported image format. Only PNG and JPEG QR code images are accepted.' };
    }

    const code = jsQR(rgba, width, height, { inversionAttempts: 'attemptBoth' });
    if (!code || !code.data) {
      return {
        ok: false,
        error: 'No readable QR code payload was found in the uploaded image. Ensure the QR code is crisp and uncropped.',
      };
    }
    return { ok: true, payload: code.data };
  } catch (err) {
    return { ok: false, error: `Failed to decode QR image: ${(err as Error).message}` };
  }
}

export async function scanQrBuffer(params: {
  buffer: Buffer;
  filename: string;
  mimeType: string;
  userId?: string;
  accessToken?: string;
}) {
  const decoded = decodeQrFromImageBuffer(params.buffer, params.mimeType);
  if (!decoded.ok || !decoded.payload) {
    return { ok: false, error: decoded.error || 'Could not decode QR payload.' };
  }

  const payload = decoded.payload.trim();
  const looksLikeUrl = /^https?:\/\//i.test(payload) || /^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(payload);

  if (looksLikeUrl) {
    const urlRes = await analyzeUrl({
      rawUrl: payload,
      userId: params.userId,
      accessToken: params.accessToken,
      scanMode: 'qr',
      persist: Boolean(params.userId),
      includeReputation: true,
      includeAiExplanation: true,
    });

    if (!urlRes.ok || !urlRes.scan) {
      return {
        ok: true,
        payload,
        payloadType: 'text' as const,
        riskScore: 45,
        classification: 'suspicious' as const,
        warning: urlRes.error || 'QR contained an unsafe or blocked URL target.',
        urlAssessment: null,
      };
    }

    const savedUrlScan = urlRes.scan as { _id?: string; riskScore: number; classification: 'low-risk' | 'suspicious' | 'high-risk' | 'inconclusive' };

    if (params.userId) {
      await db.createQrScan(
        {
          userId: params.userId,
          filename: params.filename,
          fileSize: params.buffer.length,
          mimeType: params.mimeType,
          decodedPayloadPreview: payload.slice(0, 2048),
          payloadType: 'url',
          riskScore: savedUrlScan.riskScore,
          classification: savedUrlScan.classification,
          linkedUrlScanId: savedUrlScan._id,
        },
        params.accessToken
      );
    }

    return {
      ok: true,
      payload,
      payloadType: 'url' as const,
      riskScore: savedUrlScan.riskScore,
      classification: savedUrlScan.classification,
      urlAssessment: urlRes.scan,
    };
  }

  // Non-URL QR payload (e.g. UPI/text/WiFi)
  const suspiciousText = /(password|otp|login|verify|transfer|urgent)/i.test(payload);
  const riskScore = suspiciousText ? 48 : 12;
  const classification = suspiciousText ? ('suspicious' as const) : ('low-risk' as const);

  if (params.userId) {
    await db.createQrScan(
      {
        userId: params.userId,
        filename: params.filename,
        fileSize: params.buffer.length,
        mimeType: params.mimeType,
        decodedPayloadPreview: payload.slice(0, 2048),
        payloadType: 'text',
        riskScore,
        classification,
      },
      params.accessToken
    );
  }

  return {
    ok: true,
    payload,
    payloadType: 'text' as const,
    riskScore,
    classification,
    urlAssessment: null,
  };
}
